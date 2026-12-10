"""Bounded, local text/PDF/FAQ extraction and public website ingestion."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.request import getproxies

import aiohttp
from aiohttp.helpers import get_env_proxy_for_url
from aiohttp.resolver import ThreadedResolver
from yarl import URL

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_WEB_BYTES = 2 * 1024 * 1024
MAX_TEXT = 1_000_000
MAX_PAGES = 200


@dataclass(frozen=True)
class Source:
    """Extracted content with a public citation origin and section locations."""

    title: str
    kind: str
    origin: str
    sections: list[tuple[str, str]]


def validate_source(source: Source) -> Source:
    """Reject empty or oversized content before replacing an existing source."""
    if not source.title.strip() or len(source.title) > 200:
        raise ValueError("Source title must contain 1–200 characters")
    if sum(len(text) for _, text in source.sections) > MAX_TEXT:
        raise ValueError("Extracted source exceeds one million characters")
    if not any(text.strip() for _, text in source.sections):
        raise ValueError("No extractable text; scanned PDFs require OCR first")
    return source


def read_file(path: str | Path, *, kind: str = "auto", title: str = "") -> Source:
    """Read a UTF-8 text/Markdown file, FAQ JSON, or a text-bearing PDF."""
    path = Path(path)
    if not path.is_file():
        raise ValueError("Upload must be a regular file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("Upload exceeds the 10 MiB file limit")
    with path.open("rb") as uploaded:
        raw = uploaded.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("Upload exceeds the 10 MiB file limit")
    if kind == "auto":
        kind = {".pdf": "pdf", ".json": "faq", ".txt": "text", ".md": "text"}.get(
            path.suffix.lower(), ""
        )
    if kind == "pdf":
        import io

        from pypdf import PdfReader
        from pypdf.errors import PyPdfError

        try:
            reader = PdfReader(io.BytesIO(raw))
            if reader.is_encrypted:
                raise ValueError(
                    "Encrypted PDFs are unsupported; upload a decrypted copy"
                )
            if len(reader.pages) > MAX_PAGES:
                raise ValueError("PDF exceeds the 200-page limit")
            sections = []
            total = 0
            for number, page in enumerate(reader.pages, start=1):
                text = page.extract_text() or ""
                total += len(text)
                if total > MAX_TEXT:
                    raise ValueError("Extracted source exceeds one million characters")
                sections.append((f"page {number}", text))
        except PyPdfError as error:
            raise ValueError("Unable to parse PDF") from error
    elif kind == "faq":
        entries = json.loads(raw.decode("utf-8-sig"))
        if isinstance(entries, dict):
            entries = entries.get("faqs")
        if not isinstance(entries, list) or len(entries) > 2000:
            raise ValueError(
                "FAQ JSON must be a list of at most 2000 question/answer objects"
            )
        sections = []
        for number, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict) or any(
                not isinstance(entry.get(key), str) or not entry[key].strip()
                for key in ("question", "answer")
            ):
                raise ValueError(
                    "Every FAQ must contain nonempty question and answer strings"
                )
            sections.append(
                (
                    f"FAQ {number}",
                    f"Question: {entry['question']}\nAnswer: {entry['answer']}",
                )
            )
    elif kind == "text":
        sections = [("text", raw.decode("utf-8-sig"))]
    else:
        raise ValueError("Supported formats are .pdf, .json FAQ, .txt, and .md")
    return validate_source(Source(title or path.stem, kind, path.name, sections))


class WebsiteText(HTMLParser):
    """Collect visible text without executing scripts or following document links."""

    SKIP = {"script", "style", "template", "noscript", "svg", "iframe", "object"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.title = []
        self.in_title = False
        self.skipping = 0
        self.size = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skipping += 1
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skipping:
            self.skipping -= 1
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.skipping:
            return
        self.size += len(data)
        if self.size > MAX_TEXT:
            raise ValueError("Website text exceeds one million characters")
        if self.in_title:
            self.title.append(data)
        else:
            self.parts.append(data)


def is_public_ip(address: str) -> bool:
    """Reject private, loopback, link-local, and other non-global destinations."""
    try:
        parsed = ipaddress.ip_address(address)
        return (
            parsed.is_global
            and not parsed.is_multicast
            and not parsed.is_reserved
            and not getattr(parsed, "is_site_local", False)
        )
    except ValueError:
        return False


class PublicResolver(ThreadedResolver):
    """Validate destination DNS results and pin direct connections to approved IPs."""

    def __init__(self):
        super().__init__()
        self.proxy_hosts = {
            urlsplit(value).hostname
            for value in getproxies().values()
            if "://" in value
        }

    async def resolve(self, host, port=0, family=socket.AF_INET):
        records = await super().resolve(host, port, family)
        if host not in self.proxy_hosts:
            self.check(records)
        return records

    @staticmethod
    def check(records):
        if not records or any(not is_public_ip(record["host"]) for record in records):
            raise ValueError("Website must resolve exclusively to public IP addresses")

    async def validate_target(self, url: str) -> None:
        parsed = urlsplit(url)
        host = parsed.hostname
        if (
            parsed.scheme not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in {None, 80, 443}
            or host.lower().rstrip(".").endswith((".localhost", ".local", ".internal"))
            or host.lower().rstrip(".") == "localhost"
        ):
            raise ValueError(
                "Website must be a public HTTP(S) URL on port 80 or 443 without credentials"
            )
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if not is_public_ip(host):
                raise ValueError("Website must use a public unicast IP address")
            return
        records = await super().resolve(
            host,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            socket.AF_UNSPEC,
        )
        self.check(records)


async def read_website(url: str, *, title: str = "") -> Source:
    """Fetch one public HTML/text page with bounded redirects, time, and body size."""
    async with asyncio.timeout(30):
        return await _read_website(url, title=title)


async def _read_website(url: str, *, title: str) -> Source:
    resolver = PublicResolver()
    current = urldefrag(url.strip())[0]
    try:
        connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=aiohttp.ClientTimeout(total=15),
            cookie_jar=aiohttp.DummyCookieJar(),
            headers={
                "User-Agent": "Live-Call-Knowledge/1.0",
                "Accept": "text/html,text/plain,application/xhtml+xml",
            },
        ) as session:
            for redirect in range(4):
                await resolver.validate_target(current)
                try:
                    proxy, proxy_auth = get_env_proxy_for_url(URL(current))
                except LookupError:
                    proxy = proxy_auth = None
                async with session.get(
                    current, allow_redirects=False, proxy=proxy, proxy_auth=proxy_auth
                ) as response:
                    if response.status in {301, 302, 303, 307, 308}:
                        if redirect == 3 or not response.headers.get("Location"):
                            raise ValueError(
                                "Website exceeded three redirects or omitted Location"
                            )
                        current = urldefrag(
                            urljoin(current, response.headers["Location"])
                        )[0]
                        continue
                    if response.status != 200:
                        raise ValueError(f"Website returned HTTP {response.status}")
                    if response.content_type not in {
                        "text/html",
                        "application/xhtml+xml",
                        "text/plain",
                    }:
                        raise ValueError("Website must return HTML or plain text")
                    raw = bytearray()
                    async for part in response.content.iter_chunked(65536):
                        raw.extend(part)
                        if len(raw) > MAX_WEB_BYTES:
                            raise ValueError("Website exceeds the 2 MiB download limit")
                    try:
                        text = raw.decode(response.charset or "utf-8")
                    except (LookupError, UnicodeError) as error:
                        raise ValueError(
                            "Website has an unsupported or invalid text encoding"
                        ) from error
                    if response.content_type != "text/plain":
                        parser = WebsiteText()
                        parser.feed(text)
                        text = "\n".join(parser.parts)
                        page_title = " ".join(" ".join(parser.title).split())[:200]
                    else:
                        page_title = ""
                    return validate_source(
                        Source(
                            title or page_title or urlsplit(current).hostname,
                            "website",
                            current,
                            [("web page", text)],
                        )
                    )
        raise ValueError("Website did not return content")
    finally:
        await resolver.close()
