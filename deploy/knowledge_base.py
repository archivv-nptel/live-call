"""Persistent, source-aware SQLite FTS5 search and knowledge ingestion CLI."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path

import aiohttp

if __package__:
    from .knowledge_ingest import Source, read_file, read_website, validate_source
else:
    from knowledge_ingest import Source, read_file, read_website, validate_source

STOP_WORDS = set(
    "a an and are as at be business can could do does for from how i in is it me my of on or our please tell that the their this to us was we what when where which who why will with would you your".split()
)


class QueryError(ValueError):
    """A caller supplied an empty or oversized search query."""


def chunks(text: str, size: int = 1200, overlap: int = 120):
    """Split normalized text into bounded, overlapping passages on word boundaries."""
    text = " ".join(text.replace("\0", "").split())
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            boundary = text.rfind(" ", start + size // 2, end)
            if boundary > start:
                end = boundary
        yield text[start:end]
        if end == len(text):
            break
        start = max(start + 1, end - overlap)
        boundary = text.find(" ", start, end)
        if boundary != -1:
            start = boundary + 1


class KnowledgeBase:
    """One business's local index, atomically updated by trusted administrators."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    @contextlib.contextmanager
    def _writer(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            os.chmod(self.path, 0o600)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1}:
                raise ValueError("Unsupported knowledge database version")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS sources (
                id TEXT PRIMARY KEY, title TEXT NOT NULL, kind TEXT NOT NULL,
                origin TEXT NOT NULL, fingerprint TEXT NOT NULL,
                updated_at REAL NOT NULL, chunks INTEGER NOT NULL
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS passages USING fts5(
                source_id UNINDEXED, ordinal UNINDEXED, location UNINDEXED,
                text, title, tokenize='porter unicode61 remove_diacritics 2'
            );
            PRAGMA user_version=1;
            """)
            with db:
                yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def _reader(self):
        db = sqlite3.connect(
            self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2
        )
        try:
            db.row_factory = sqlite3.Row
            if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise ValueError("Unsupported knowledge database version")
            yield db
        finally:
            db.close()

    def replace(self, source_id: str, source: Source) -> dict:
        """Replace a source completely, preserving the prior version on any failure."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", source_id):
            raise ValueError(
                "Source ID must be 1–80 letters/digits/dots/underscores/hyphens"
            )
        validate_source(source)
        passages = [
            (source_id, number, location, text, source.title)
            for number, (location, text) in enumerate(
                (
                    (location, part)
                    for location, text in source.sections
                    for part in chunks(text)
                ),
                start=1,
            )
        ]
        if not passages or len(passages) > 1500:
            raise ValueError("Source must produce 1–1500 searchable passages")
        digest = hashlib.sha256(
            json.dumps(
                [source.title, source.kind, source.origin, source.sections],
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        with self._writer() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute(
                "SELECT fingerprint FROM sources WHERE id=?", (source_id,)
            ).fetchone()
            changed = old is None or old[0] != digest
            if changed:
                db.execute("DELETE FROM passages WHERE source_id=?", (source_id,))
                db.executemany("INSERT INTO passages VALUES (?, ?, ?, ?, ?)", passages)
                db.execute(
                    """INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET title=excluded.title, kind=excluded.kind,
                    origin=excluded.origin, fingerprint=excluded.fingerprint,
                    updated_at=excluded.updated_at, chunks=excluded.chunks""",
                    (
                        source_id,
                        source.title,
                        source.kind,
                        source.origin,
                        digest,
                        time.time(),
                        len(passages),
                    ),
                )
        return {"id": source_id, "passages": len(passages), "changed": changed}

    def sources(self) -> list[dict]:
        """List source metadata without exporting indexed text."""
        if not self.path.exists():
            return []
        with self._reader() as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT id, title, kind, origin, updated_at, chunks FROM sources ORDER BY id"
                )
            ]

    def remove(self, source_id: str) -> bool:
        """Remove a source and all its passages in a single transaction."""
        if not self.path.exists():
            return False
        with self._writer() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM passages WHERE source_id=?", (source_id,))
            return bool(
                db.execute("DELETE FROM sources WHERE id=?", (source_id,)).rowcount
            )

    def search(self, query: str, limit: int = 4) -> list[dict]:
        """Search plain language terms without accepting FTS query operators or SQL."""
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= 500:
            raise QueryError("Search query must contain 1–500 characters")
        if not 1 <= limit <= 8:
            raise QueryError("Search limit must be between 1 and 8")
        words = list(
            dict.fromkeys(
                word.lower()
                for word in re.findall(r"[^\W_]+", query, re.UNICODE)
                if len(word) > 1 and word.lower() not in STOP_WORDS
            )
        )[:20]
        if not words or not self.path.exists():
            return []
        expression = " OR ".join('"' + word + '"' for word in words)
        with self._reader() as db:
            rows = db.execute(
                """
                SELECT passages.source_id, passages.ordinal, passages.location,
                    passages.text, sources.title, sources.kind, sources.origin,
                    sources.fingerprint, sources.updated_at,
                    bm25(passages, 0, 0, 0, 1, 2) AS rank
                FROM passages JOIN sources ON sources.id=passages.source_id
                WHERE passages MATCH ? ORDER BY rank, passages.rowid LIMIT ?
            """,
                (expression, limit),
            ).fetchall()
            return [
                {
                    "citation": f"KB:{row['source_id']}:{row['ordinal']}:{row['fingerprint'][:8]}",
                    "source_id": row["source_id"],
                    "title": row["title"],
                    "kind": row["kind"],
                    "origin": row["origin"],
                    "location": row["location"],
                    "text": row["text"],
                    "updated_at": row["updated_at"],
                }
                for row in rows
            ]


async def main(argv=None):
    """Admin-only upload, search, list, and removal commands."""
    parser = argparse.ArgumentParser(
        description="Manage Live Call's local business knowledge"
    )
    parser.add_argument(
        "--db",
        default=os.getenv("KNOWLEDGE_BASE_PATH", "data/knowledge/knowledge.sqlite3"),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="Upload or replace one source")
    inputs = ingest.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--file")
    inputs.add_argument("--url")
    ingest.add_argument("--source-id", required=True)
    ingest.add_argument("--title", default="")
    ingest.add_argument(
        "--format", choices=("auto", "text", "pdf", "faq"), default="auto"
    )
    commands.add_parser("list")
    remove = commands.add_parser("remove")
    remove.add_argument("source_id")
    search = commands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=4)
    args = parser.parse_args(argv)
    store = KnowledgeBase(args.db)
    try:
        if args.command == "ingest":
            source = (
                await read_website(args.url, title=args.title)
                if args.url
                else read_file(args.file, kind=args.format, title=args.title)
            )
            result = store.replace(args.source_id, source)
        elif args.command == "search":
            result = store.search(args.query, args.limit)
        elif args.command == "remove":
            result = {"removed": store.remove(args.source_id)}
        else:
            result = store.sources()
    except (
        ValueError,
        OSError,
        sqlite3.Error,
        aiohttp.ClientError,
        TimeoutError,
    ) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
