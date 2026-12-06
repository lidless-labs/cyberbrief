# CyberBRIEF

## What it does

CyberBRIEF turns a threat topic or supplied URLs, pasted text, and PDFs into a threat intelligence report. The report opens with a Bottom Line Up Front (BLUF) assessment and includes confidence ratings, Traffic Light Protocol (TLP) markings, indicators of compromise, MITRE ATT&CK techniques, and Chicago Notes and Bibliography citations. Export the report as Markdown or HTML, or download its ATT&CK Navigator layer as JSON. Report history is stored in the browser.

This README describes the current source on `main`. The latest tagged release is `v0.1.0`.

## Run locally

Use Python 3.12 and Node.js 20, the versions used in CI. From the repository root, start the FastAPI backend in one terminal.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
cd backend
uvicorn main:app --reload --port 8000
```

From the repository root in a second terminal, start the React 18 frontend. It uses TypeScript, Tailwind CSS, Zustand, and Vite.

```bash
cd frontend
npm ci
npm run dev
```

Open the local URL printed by Vite. By default it listens on port 5188 and proxies `/api` to the backend on port 8000.

## Configure

Supply provider keys in the app's Settings page or set the corresponding environment variables before starting the backend. Settings keys take precedence for requests that include them.

| Research mode | Provider and key |
| --- | --- |
| Topic, Free | Perplexity Sonar with `PERPLEXITY_API_KEY` when available. Otherwise, Brave Search with `BRAVE_API_KEY` and Gemini Flash with `GEMINI_API_KEY`. |
| Topic, Standard | Perplexity Sonar with `PERPLEXITY_API_KEY`. |
| Topic, Deep | Perplexity Deep Research with `PERPLEXITY_API_KEY`. |
| Supplied sources | Perplexity Sonar with `PERPLEXITY_API_KEY` when available, or Gemini Flash with `GEMINI_API_KEY`. |

The backend can start without provider keys. Each research mode needs the keys for its provider path. For deployments, `CORS_ORIGINS` sets comma-separated allowed origins. `RATE_LIMIT_PER_HOUR` and `RATE_LIMIT_PER_DAY` default to 3 and 5 research requests per client. The container entry points read `PORT` for the listen port and `FORWARDED_ALLOW_IPS` for trusted proxy peers.

## Deploy

| Target | Repository configuration |
| --- | --- |
| Docker | [Dockerfile](Dockerfile) builds the frontend and bundles it with FastAPI in one image. |
| Railway | [railway.json](railway.json) uses the bundled image and checks `/api/health`. |
| Render | [render.yaml](render.yaml) uses the bundled image and checks `/api/health`. |
| Fly.io | [fly.toml](fly.toml) uses the bundled image and checks `/api/health`. |
| Firebase Hosting and Cloud Run | [firebase.json](firebase.json) serves the frontend build and forwards `/api/**` to the backend built with [Dockerfile.cloudrun](Dockerfile.cloudrun). |

See the [deployment guide](DEPLOYMENT.md) for platform-specific steps and proxy settings.

## How it works

```mermaid
flowchart LR
    Topic["Topic and research tier"] --> Search["Provider search and synthesis"]
    Sources["URLs, text, or PDFs"] --> Extract["Fetch or extract source text"]
    Extract --> Synthesize["Synthesize supplied sources"]
    Search --> Bundle["Research bundle"]
    Synthesize --> Bundle
    Bundle --> Generate["Assemble BLUF, citations, IOCs, and ATT&CK mapping"]
    Generate --> Report["Structured report"]
```

The browser makes a research request and passes the returned bundle to `/api/report/generate`. Source research records skipped inputs in the bundle. [Browser flow](frontend/src/pages/HomePage.tsx), [API routes](backend/main.py), [research engine](backend/research/engine.py), [source extraction](backend/research/sources.py).

The report generator validates technique IDs against the bundled Enterprise ATT&CK dataset. It builds the BLUF assessment, full and shortened notes, and bibliography from the research bundle. [Report generator](backend/report/generator.py), [BLUF style guide](BLUF_STYLE_GUIDE.md), [citation style guide](CITATION_STYLE.md).

## Why not generic LLM chat summaries or manual CTI newsletters?

| Approach | BLUF structure | MITRE ATT&CK & IOC extraction | Repeatable exports |
| --- | --- | --- | --- |
| **CyberBRIEF** | Enforced Bottom-Line-Up-Front intelligence style guide | Built-in ATT&CK mapping and structured IOC extraction | Markdown and HTML export |
| Ad-hoc ChatGPT / Claude prompts | Drift between runs | Inconsistent formatting | Copy-paste per report |
| Commercial CTI feeds | Vendor-written | Fixed scope | Subscription-gated |

Use commercial CTI feeds for proprietary telemetry. Use CyberBRIEF when you want a self-hosted web tool that turns raw advisories, URLs, and PDFs into consistent BLUF briefings with ATT&CK mapping and extracted IOCs.

## FAQ

**Can I self-host CyberBRIEF on my own machine or container?**
Yes. It ships with Docker, Fly.io, Render, and Railway deployment configs alongside local dev scripts.

**What formats can CyberBRIEF export?**
Clean Markdown and HTML briefings ready for Slack, email, wikis, or incident tickets.

**Does CyberBRIEF pair with structured analytic techniques?**
Yes. Pair CyberBRIEF briefings with [intel-workbench](https://github.com/lidless-labs/intel-workbench) for ACH matrices and [mitre-mcp](https://github.com/lidless-labs/mitre-mcp) for local ATT&CK lookups.

## Part of Lidless Labs

`cyberbrief` is maintained by [Lidless Labs](https://lidless.dev) ([GitHub](https://github.com/lidless-labs)). Related CTI and SOC tools:

- [intel-workbench](https://github.com/lidless-labs/intel-workbench) - offline-first browser ACH workbench with ATT&CK tagging and ICD 203 scoring
- [mitre-mcp](https://github.com/lidless-labs/mitre-mcp) - local MITRE ATT&CK MCP server and CLI
- [misp-mcp](https://github.com/lidless-labs/misp-mcp) - MISP threat intelligence search and IOC correlation over MCP
- [maltego-mcp](https://github.com/lidless-labs/maltego-mcp) - Maltego `.mtgx` graph authoring and OSINT lookups over MCP

## Development

Run the same commands as CI from the repository root.

```bash
scripts/verify frontend
scripts/verify backend
```

The frontend check installs from the lockfile with `npm ci` and runs `npm run build` (Vite). The backend check creates a temporary virtual environment, installs the development requirements, compiles and imports the modules, and runs pytest. GitHub Actions runs both jobs on pull requests and pushes to `main`. [CI workflow](.github/workflows/ci.yml), [verification script](scripts/verify).

CyberBRIEF is licensed under the [MIT License](LICENSE).
