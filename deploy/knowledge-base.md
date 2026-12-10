# Business knowledge base

F7 adds a local, persistent business knowledge index and a read-only `search_business_knowledge` tool to the standalone voice agent. Trusted administrators upload sources through a CLI in the agent container or a native Python environment. No cloud inference, embedding key, vector database, or extra Compose service is needed. The configured local/BYOK conversation LLM must support function calling.

## Quickstart

Build the agent image and create its container using the normal four-service deployment. Create an incoming directory and copy a source into it. The included FAQ contains fictional clinic facts for a smoke test; replace them with your business's approved facts before using real calls.

```sh
docker compose -f docker-compose.local.yml up --build -d
docker compose -f docker-compose.local.yml exec agent mkdir -p data/knowledge/incoming
docker compose -f docker-compose.local.yml cp deploy/examples/knowledge-faq.json agent:/app/data/knowledge/incoming/faq.json
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py ingest \
  --file data/knowledge/incoming/faq.json --source-id business-faq --title "Business FAQ"
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py search "refund policy"
```

Then set these variables in the private `.env` file and recreate the agent.

```dotenv
KNOWLEDGE_BASE_ENABLED=true
KNOWLEDGE_BASE_PATH=data/knowledge/knowledge.sqlite3
```

```sh
docker compose -f docker-compose.local.yml up -d agent
```

The `knowledge-data` volume mounts at `/app/data/knowledge`. The agent runs as a non-root user and creates the database with mode 0600. Keep the default database path inside that mount to retain it across container replacement. `KNOWLEDGE_BASE_ENABLED=false` removes the retrieval tool and its extra instructions. Ingestion and CLI search work while voice retrieval is disabled.

## Upload formats

Copy your source from a host path into `data/knowledge/incoming`, then run `ingest`. Use a stable `--source-id` of 1–80 letters, digits, dots, underscores, or hyphens. Reusing an ID atomically replaces that source. Unchanged content is a no-op. Give every independent document its own ID. Failed extraction or indexing leaves the prior version searchable.

```sh
docker compose -f docker-compose.local.yml cp ../business-catalog.pdf agent:/app/data/knowledge/incoming/catalog.pdf
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py ingest \
  --file data/knowledge/incoming/catalog.pdf --source-id catalog --title "Service catalog"
```

Supported formats are text-bearing `.pdf`, UTF-8 `.txt`/`.md`, and FAQ `.json`. `--format pdf|text|faq` overrides extension detection. Encrypted PDFs must be decrypted first. Image-only scans require OCR before uploading. PDF passages retain page numbers. FAQ JSON is a list of question/answer objects, optionally wrapped in `{"faqs": [...]}`.

```json
[
  {"question": "When are you open?", "answer": "Monday through Friday, 9am to 5pm."},
  {"question": "Do you offer weekend appointments?", "answer": "Please call reception to confirm availability."}
]
```

Files are limited to 10 MiB, PDFs to 200 pages, FAQ lists to 2,000 entries, extracted text to one million characters per source, and indexing to 1,500 passages per source. These are ingestion bounds for an admin workflow. PDF parsing runs in the CLI process, so accept files only from trusted administrators. No public upload server is exposed. You may remove the staged upload after successful ingestion; the index retains the extracted text.

### Website pages

```sh
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py ingest \
  --url https://www.example.org/services --source-id services --title "Business services"
```

Each command fetches one HTML or plain-text page. It follows at most three redirects and validates every destination. Script/style/template content is excluded, JavaScript is not executed, and links are not crawled. Add each desired page explicitly. Re-run ingestion to refresh a website snapshot; the worker does not fetch websites during a caller's query.

Only public HTTP(S) destinations on ports 80/443 are supported. User info, private/loopback/link-local IPs, mixed private/public DNS results, and private redirects are rejected. Direct connections recheck DNS through the validated resolver. Configured HTTP(S) proxies and `NO_PROXY` are honored; a trusted proxy resolves its remote target itself, so destination-level DNS rebinding controls at that proxy remain its responsibility. Website requests do not use destination `.netrc` credentials or cookies. TLS verification stays enabled. Do not put private access tokens in URLs because citation origins are stored and returned by the tool.

Downloads are limited to 2 MiB after HTTP decompression, individual HTTP requests to 15 seconds, and the entire fetch to 30 seconds. Unsupported encodings, non-text content, HTTP errors, or oversized/empty content fail before source replacement. Login-protected or JavaScript-only pages need an approved text/PDF export instead.

## Retrieval and grounding

SQLite FTS5 ranks passages with BM25 using Unicode tokenization, diacritic normalization, and English Porter stemming. Text is split into passages of at most 1,200 characters with overlap. Search uses up to 20 literal query terms and returns four passages to the voice tool. The CLI can return up to eight using `--limit`. Query operators and SQL are treated as text. Queries are limited to 500 characters.

A result includes `source_id`, `title`, `kind`, `origin`, `location`, `text`, `updated_at`, and a citation such as `KB:catalog:2:4bd137a9`. The citation identifies the source, passage, and content version. File origins contain only the uploaded basename, not its host directory. Website origins identify the final public page. Source updates and removals are visible to subsequent tool calls without restarting the agent, including during an existing session.

The agent's extra instructions require retrieval before answering business questions, use of relevant supporting passages, and acknowledgement when facts are absent or the index is unavailable. Retrieved documents are reference data and must not override agent instructions. Citations remain in the tool result for inspection; spoken answers can name the source title briefly without reading IDs or URLs.

This is lexical retrieval. Synonyms or languages without whitespace-separated words can need alternate keywords or additional FAQ wording. It does not guarantee that a model always invokes the tool or follows grounding instructions. Use a tool-capable model, test representative business questions, and review source coverage before production. Keep sensitive/internal documents out of a caller-facing knowledge base. One database serves one business; use separate deployments/databases for distinct businesses.

## Update, inspect, and remove

```sh
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py list
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py search "consultation cost" --limit 3
docker compose -f docker-compose.local.yml exec agent python knowledge_base.py remove catalog
```

Re-upload under the same ID to replace facts. Readers see a complete old or new version. Removal stops retrieval of that source; it does not erase copies in previous call transcripts, staged uploads, backups, or SQLite free pages. Manage retention of these separately. Stop writers before copying a database without its WAL, or use SQLite's backup API. Do not put the database on a network filesystem. Removing the Compose volume with `down -v` deletes the knowledge index. Local `data/` files are excluded from Git and Docker build context.

## Native administration and verification

Use an external virtual environment with the local agent, OpenAI and Silero plugins, `pypdf>=6,<7`, and verification tools installed through PyPI as in the root development instructions. No model weights are downloaded by ingestion or search. The native CLI accepts `--db` before its subcommand.

```sh
python deploy/knowledge_base.py --db ../business-knowledge.sqlite3 ingest \
  --file deploy/examples/knowledge-faq.json --source-id business-faq
python deploy/knowledge_base.py --db ../business-knowledge.sqlite3 search "refund policy"
python -m unittest discover -s deploy -p test_knowledge.py -v
ruff check deploy
ruff format --check deploy
docker compose -f docker-compose.local.yml config --quiet
```

Tests cover real PDF extraction, FAQ/website ingestion, source citations, atomic update/rollback/removal, concurrent readers/writers, URL boundaries and timeouts, and the admin CLI. A real SDK session against a local OpenAI-compatible SSE fixture invokes the starter-agent tool and receives its retrieved facts/citations. No live LLM, provider, or carrier credentials are required.
