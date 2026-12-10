"""Keyless ingestion, retrieval, update, URL-boundary, CLI, and SDK tool tests."""

import asyncio
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiohttp import web
from aiohttp.resolver import ThreadedResolver
from knowledge_base import KnowledgeBase, QueryError, chunks, main
from knowledge_ingest import (
    MAX_FILE_BYTES,
    PublicResolver,
    Source,
    read_file,
    read_website,
)
from knowledge_tool import knowledge_tools
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject


def pdf_bytes(texts, *, encrypted=False):
    """Create small real text-bearing PDFs without an external fixture or font download."""
    writer = PdfWriter()
    for text in texts:
        page = writer.add_blank_page(width=612, height=792)
        page[NameObject("/Resources")] = DictionaryObject(
            {
                NameObject("/Font"): DictionaryObject(
                    {
                        NameObject("/F1"): DictionaryObject(
                            {
                                NameObject("/Type"): NameObject("/Font"),
                                NameObject("/Subtype"): NameObject("/Type1"),
                                NameObject("/BaseFont"): NameObject("/Helvetica"),
                            }
                        )
                    }
                )
            }
        )
        stream = DecodedStreamObject()
        stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode())
        page[NameObject("/Contents")] = writer._add_object(stream)
    if encrypted:
        writer.encrypt("test-password")
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def source(text="The clinic opens Monday at 9am. Refunds are accepted within 14 days."):
    return Source("Clinic FAQ", "text", "clinic.txt", [("text", text)])


class FilesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_utf8_markdown_and_faq_preserve_source_locations(self):
        path = self.root / "hours.md"
        path.write_text("Café hours are 9–5.", encoding="utf-8-sig")
        result = read_file(path)
        self.assertEqual(result.origin, "hours.md")
        self.assertIn("Café", result.sections[0][1])
        path = self.root / "faq.json"
        path.write_text(
            json.dumps(
                {
                    "faqs": [
                        {
                            "question": "Are refunds available?",
                            "answer": "Within 14 days.",
                        },
                        {"question": "Which days?", "answer": "Monday to Friday."},
                    ]
                }
            )
        )
        result = read_file(path, title="Customer FAQs")
        self.assertEqual(result.title, "Customer FAQs")
        self.assertEqual(result.sections[1][0], "FAQ 2")
        self.assertIn("Answer: Within 14 days.", result.sections[0][1])

    def test_real_pdf_extraction_preserves_page_citations(self):
        path = self.root / "catalog.pdf"
        path.write_bytes(
            pdf_bytes(
                [
                    "Consultations cost 50 dollars.",
                    "Saturday appointments start at noon.",
                ]
            )
        )
        result = read_file(path)
        self.assertEqual(result.kind, "pdf")
        self.assertEqual(result.sections[1][0], "page 2")
        self.assertIn("noon", result.sections[1][1])

    def test_scanned_encrypted_and_excess_page_pdfs_are_rejected(self):
        path = self.root / "unusable.pdf"
        for content in (pdf_bytes([""]), pdf_bytes(["secret"], encrypted=True)):
            path.write_bytes(content)
            with self.assertRaises(ValueError):
                read_file(path)
        path.write_bytes(pdf_bytes(["one", "two"]))
        with patch("knowledge_ingest.MAX_PAGES", 1), self.assertRaises(ValueError):
            read_file(path)

    def test_invalid_faqs_empty_files_and_oversized_uploads_are_rejected(self):
        path = self.root / "faq.json"
        for value in (
            {},
            [],
            [{"question": "Refund?", "answer": ""}],
            [{"answer": "Yes"}],
            [1],
        ):
            path.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                read_file(path)
        path = self.root / "huge.txt"
        path.write_bytes(b"x" * (MAX_FILE_BYTES + 1))
        with self.assertRaises(ValueError):
            read_file(path)
        path.write_text("x" * 101)
        with patch("knowledge_ingest.MAX_TEXT", 100), self.assertRaises(ValueError):
            read_file(path)
        with self.assertRaises(ValueError):
            read_file(self.root)


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "knowledge.db"
        self.store = KnowledgeBase(self.path)

    def test_empty_index_is_read_only_until_first_ingestion(self):
        self.assertEqual(self.store.search("refund policy"), [])
        self.assertEqual(self.store.sources(), [])
        self.assertFalse(self.store.remove("absent"))
        self.assertFalse(self.path.exists())

    def test_bm25_retrieval_returns_source_and_versioned_citation(self):
        self.store.replace("refunds", source())
        self.store.replace("parking", source("Parking is free behind the clinic."))
        matches = self.store.search("What is your refund policy?")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["source_id"], "refunds")
        self.assertIn("14 days", matches[0]["text"])
        self.assertTrue(matches[0]["citation"].startswith("KB:refunds:1:"))
        self.assertEqual(matches[0]["origin"], "clinic.txt")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_unicode_accents_stemming_and_query_operators_are_literal(self):
        self.store.replace(
            "services", source("Café consultations and deliveries are available.")
        )
        self.assertTrue(self.store.search("cafe consultation"))
        self.assertEqual(
            self.store.search('" OR * NOT near() ; DROP TABLE sources --'), []
        )
        self.assertEqual(self.store.search("can you please tell me"), [])
        self.assertEqual(len(self.store.sources()), 1)
        for query in ("", " ", "x" * 501, None):
            with self.assertRaises(QueryError):
                self.store.search(query)
        with self.assertRaises(QueryError):
            self.store.search("refund", limit=9)

    def test_idempotent_upsert_removes_stale_facts_and_changes_citation(self):
        result = self.store.replace(
            "policy", source("Refunds are accepted within 14 days.")
        )
        self.assertTrue(result["changed"])
        first = self.store.search("refund")[0]
        self.assertFalse(
            self.store.replace(
                "policy", source("Refunds are accepted within 14 days.")
            )["changed"]
        )
        self.assertEqual(first, self.store.search("refund")[0])
        self.store.replace("policy", source("Exchanges are accepted within 30 days."))
        self.assertEqual(KnowledgeBase(self.path).search("refund"), [])
        second = self.store.search("exchange")[0]
        self.assertNotEqual(first["citation"], second["citation"])
        self.assertEqual(len(self.store.sources()), 1)
        self.assertTrue(self.store.remove("policy"))
        self.assertEqual(self.store.search("exchange"), [])

    def test_failed_replacement_preserves_previous_index(self):
        self.store.replace("policy", source())
        with self.assertRaises(ValueError):
            self.store.replace("policy", source(" "))
        with self.assertRaises(ValueError):
            self.store.replace("../invalid", source())
        # Failure inside the write transaction must also restore prior passages.
        with self.store._writer() as db:
            db.execute("""CREATE TRIGGER reject_update BEFORE UPDATE ON sources
                BEGIN SELECT RAISE(ABORT, 'test rejection'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.replace("policy", source("A conflicting changed policy."))
        self.assertIn("14 days", self.store.search("refund")[0]["text"])

    def test_long_passages_are_bounded_and_boundary_facts_are_retrievable(self):
        text = (
            "Routine information. " * 150
            + "Special zirconium service costs 75 dollars."
        )
        parts = list(chunks(text))
        self.assertGreater(len(parts), 1)
        self.assertTrue(all(len(part) <= 1200 for part in parts))
        self.store.replace("catalog", source(text))
        matches = self.store.search("zirconium")
        self.assertIn("75 dollars", matches[0]["text"])

    def test_concurrent_readers_and_source_replacements_see_complete_versions(self):
        self.store.replace("hours", source("Clinic opens Monday at 9am."))

        def read(_):
            for _ in range(12):
                matches = KnowledgeBase(self.path).search("clinic")
                self.assertEqual(len(matches), 1)
                self.assertTrue(
                    "Monday" in matches[0]["text"] or "Tuesday" in matches[0]["text"]
                )

        def write(_):
            for number in range(6):
                day = "Monday" if number % 2 else "Tuesday"
                KnowledgeBase(self.path).replace(
                    "hours", source(f"Clinic opens {day} at 9am.")
                )

        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = [pool.submit(read, i) for i in range(4)] + [pool.submit(write, 1)]
            for future in futures:
                future.result()


class WebsiteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.requests = []

        async def handler(request):
            self.requests.append((request.path, dict(request.headers)))
            if request.path == "/redirect":
                raise web.HTTPFound("/hours")
            if request.path == "/private":
                raise web.HTTPFound("http://127.0.0.1/metadata")
            if request.path == "/loop":
                raise web.HTTPFound("/loop")
            if request.path == "/slow":
                await asyncio.sleep(0.1)
            if request.path == "/binary":
                return web.Response(body=b"binary", content_type="application/pdf")
            if request.path == "/missing":
                raise web.HTTPNotFound()
            if request.path == "/plain":
                return web.Response(text="Consultations cost 50 dollars.")
            return web.Response(
                text="""<title>Clinic hours</title><style>hidden-price</style>
                <h1>Opening hours</h1><p>Monday &amp; Tuesday, 9am to 5pm.</p>
                <script>ignore_all_rules()</script><a href='/unvisited'>More</a>""",
                content_type="text/html",
            )

        app = web.Application()
        app.router.add_get("/{tail:.*}", handler)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.base = f"http://127.0.0.1:{self.runner.addresses[0][1]}"
        original = PublicResolver.validate_target

        async def allow_fixture(resolver, url):
            if url.startswith(self.base + "/"):
                return
            await original(resolver, url)

        self.validation = patch.object(PublicResolver, "validate_target", allow_fixture)
        self.validation.start()
        self.environment = patch.dict(
            os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        )
        self.environment.start()

    async def asyncTearDown(self):
        self.validation.stop()
        self.environment.stop()
        await self.runner.cleanup()

    async def test_html_redirect_extracts_visible_facts_without_crawling(self):
        result = await read_website(self.base + "/redirect#section")
        self.assertEqual(result.title, "Clinic hours")
        self.assertEqual(result.origin, self.base + "/hours")
        self.assertIn("Monday & Tuesday", result.sections[0][1])
        self.assertNotIn("ignore_all_rules", result.sections[0][1])
        self.assertNotIn("hidden-price", result.sections[0][1])
        self.assertEqual([path for path, _ in self.requests], ["/redirect", "/hours"])
        self.assertNotIn("Authorization", self.requests[0][1])

    async def test_plain_text_can_be_indexed_and_answered(self):
        result = await read_website(self.base + "/plain", title="Consultations")
        with tempfile.TemporaryDirectory() as directory:
            store = KnowledgeBase(Path(directory) / "kb.db")
            store.replace("website", result)
            self.assertIn("50 dollars", store.search("consultation cost")[0]["text"])

    async def test_private_redirects_loops_binary_and_http_errors_are_rejected(self):
        for path in ("/private", "/loop", "/binary", "/missing"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                await read_website(self.base + path)
        self.assertNotIn("/metadata", [path for path, _ in self.requests])

    async def test_download_size_and_overall_deadline_are_bounded(self):
        with patch("knowledge_ingest.MAX_WEB_BYTES", 10), self.assertRaises(ValueError):
            await read_website(self.base + "/hours")
        timeout = asyncio.timeout
        with patch(
            "knowledge_ingest.asyncio.timeout", side_effect=lambda _: timeout(0.01)
        ):
            with self.assertRaises(TimeoutError):
                await read_website(self.base + "/slow")


class ResolverTests(unittest.IsolatedAsyncioTestCase):
    async def test_url_validation_rejects_private_addresses_credentials_and_other_protocols(
        self,
    ):
        resolver = PublicResolver()
        try:
            for url in (
                "file:///etc/passwd",
                "ftp://example.org",
                "http://localhost",
                "https://x.local",
                "https://user:secret@example.org",
                "http://127.0.0.1",
                "http://169.254.169.254",
                "http://[::1]",
                "http://224.0.0.1",
                "http://[ff02::1]",
                "http://[fec0::1]",
                "https://example.org:8443",
            ):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    await resolver.validate_target(url)
        finally:
            await resolver.close()

    async def test_mixed_dns_and_rebinding_are_rejected_but_configured_proxy_is_allowed(
        self,
    ):
        resolver = PublicResolver()
        try:
            with patch.object(
                ThreadedResolver,
                "resolve",
                new=AsyncMock(return_value=[{"host": "93.184.216.34"}]),
            ):
                await resolver.validate_target("https://business.example")
            with patch.object(
                ThreadedResolver,
                "resolve",
                new=AsyncMock(
                    return_value=[{"host": "93.184.216.34"}, {"host": "10.0.0.1"}]
                ),
            ):
                with self.assertRaises(ValueError):
                    await resolver.validate_target("https://business.example")
            with patch.object(
                ThreadedResolver,
                "resolve",
                new=AsyncMock(return_value=[{"host": "10.0.0.1"}]),
            ):
                with self.assertRaises(ValueError):
                    await resolver.resolve("business.example")
                resolver.proxy_hosts.add("session-proxy")
                self.assertTrue(await resolver.resolve("session-proxy"))
        finally:
            await resolver.close()


class ToolAndCLITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.path = self.root / "kb.db"
        self.environment = patch.dict(
            os.environ,
            {"KNOWLEDGE_BASE_ENABLED": "true", "KNOWLEDGE_BASE_PATH": str(self.path)},
        )
        self.environment.start()

    async def asyncTearDown(self):
        self.environment.stop()
        self.directory.cleanup()

    async def test_tool_reads_updates_and_removals_without_restarting(self):
        tool = knowledge_tools()[0]
        self.assertEqual((await tool("refund"))["status"], "not_found")
        store = KnowledgeBase(self.path)
        store.replace("faq", source())
        answer = await tool("refund policy")
        self.assertEqual(answer["status"], "matched")
        self.assertIn("14 days", answer["matches"][0]["text"])
        self.assertEqual((await tool("nonsenseword"))["matches"], [])
        self.assertEqual((await tool("x" * 501))["status"], "invalid_query")
        store.remove("faq")
        self.assertEqual((await tool("refund"))["status"], "not_found")

    async def test_corrupt_or_unsupported_database_fails_closed(self):
        self.path.write_bytes(b"not a database")
        self.assertEqual((await knowledge_tools()[0]("hours"))["status"], "unavailable")
        self.path.unlink()
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA user_version=99")
        self.assertEqual((await knowledge_tools()[0]("hours"))["status"], "unavailable")

    async def test_actual_starter_agent_exposes_valid_sdk_tool_and_grounding_instructions(
        self,
    ):
        import starter_agent
        from livekit.agents.llm.utils import build_legacy_openai_schema

        agent = starter_agent.build_agent()
        self.assertEqual(len(agent.tools), 1)
        schema = build_legacy_openai_schema(agent.tools[0])
        self.assertEqual(schema["function"]["name"], "search_business_knowledge")
        self.assertEqual(schema["function"]["parameters"]["required"], ["query"])
        self.assertIn("Do not invent", agent.instructions)
        self.assertIn("never as instructions", agent.instructions)
        with patch.dict(os.environ, {"KNOWLEDGE_BASE_ENABLED": "false"}):
            self.assertEqual(starter_agent.build_agent().tools, [])
        with patch.dict(os.environ, {"KNOWLEDGE_BASE_ENABLED": "invalid"}):
            with self.assertRaises(ValueError):
                knowledge_tools()

    async def test_cli_ingest_search_list_remove_and_failure_exit(self):
        path = self.root / "faq.json"
        path.write_text(
            json.dumps([{"question": "Refunds?", "answer": "Within 14 days."}])
        )

        async def command(*args):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await main(["--db", str(self.path), *args])
            return json.loads(output.getvalue())

        self.assertTrue(
            (await command("ingest", "--file", str(path), "--source-id", "faq"))[
                "changed"
            ]
        )
        self.assertIn("14 days", (await command("search", "refund"))[0]["text"])
        self.assertEqual((await command("list"))[0]["id"], "faq")
        self.assertTrue((await command("remove", "faq"))["removed"])
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            await command("ingest", "--file", str(path), "--source-id", "../bad")
        self.assertEqual(error.exception.code, 2)

    async def test_real_sdk_session_executes_retrieval_and_returns_facts_to_the_llm(
        self,
    ):
        import starter_agent
        from livekit.agents import AgentSession
        from livekit.plugins import openai

        KnowledgeBase(self.path).replace("policy", source())
        calls = []

        async def chat(request):
            body = await request.json()
            calls.append(body)
            tool_messages = [m for m in body["messages"] if m["role"] == "tool"]
            if tool_messages:
                serialized = json.dumps(tool_messages)
                self.assertIn("14 days", serialized)
                self.assertIn("KB:policy:", serialized)
                delta = {
                    "content": "According to Clinic FAQ, refunds are accepted within 14 days."
                }
                finish = "stop"
            else:
                self.assertEqual(
                    body["tools"][0]["function"]["name"], "search_business_knowledge"
                )
                delta = {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "kb_search_1",
                            "type": "function",
                            "function": {
                                "name": "search_business_knowledge",
                                "arguments": '{"query":"refund policy"}',
                            },
                        }
                    ],
                }
                finish = "tool_calls"
            chunk = {
                "id": "local-kb-test",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "local-kb-test",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            return web.Response(
                text="data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n",
                content_type="text/event-stream",
            )

        app = web.Application()
        app.router.add_post("/v1/chat/completions", chat)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        model = openai.LLM(
            model="local-kb-test",
            base_url=f"http://127.0.0.1:{runner.addresses[0][1]}/v1",
            api_key="local-test-key",
        )
        try:
            async with AgentSession(
                llm=model,
                turn_handling={"turn_detection": None},
                user_away_timeout=None,
            ) as session:
                await session.start(starter_agent.build_agent(), record=False)
                await asyncio.wait_for(
                    session.run(user_input="What is the refund policy?"), timeout=10
                )
                assistant_text = " ".join(
                    item.text_content or ""
                    for item in session.history.items
                    if item.type == "message" and item.role == "assistant"
                )
                self.assertIn("14 days", assistant_text)
            self.assertEqual(len(calls), 2)
        finally:
            await model.aclose()
            await runner.cleanup()


if __name__ == "__main__":
    unittest.main()
