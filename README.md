# VERIQ — SEARCH. INVESTIGATE. VERIFY.

**VERIQ** is a bilingual (**Bangla & English**) AI Information, Web Search, and Evidence Investigation Platform built around a strict editorial principle: **Evidence before conclusions.**

Instead of acting as an ungrounded chatbot, VERIQ separates **live multi-channel retrieval** from **structured analytical synthesis**, preserves original source titles and URLs verbatim, surfaces supporting and contradicting evidence side by side, flags snippet-only or syndicated news clusters, and guards against fabricated dates or unsupported certainty.

---

## Core Capabilities & Features

- **Dual Modes (`Search` + `Investigate`)**:
  - **Web Search**: Fast grounded overview, 3–5 factual takeaways, categorized sources, and publication date verification.
  - **8-Step Evidence Investigation**: Structured report covering Question Analysis, Qualitative Assessment, Supporting Evidence vs. Contradicting Evidence/Limitations, Per-Source Authority & Methodology Evaluation, Evidence Strength & Independence Audit, Interactive Evidence Map, and Follow-Up Investigation Assistant.
- **Bilingual Support (`বাংলা` / `English`)**:
  - Automatic language detection, Bangla-first default UI, and one-click report translation (`/api/investigate/translate`) that preserves original URLs, titles, and source IDs unchanged.
- **Deterministic Relevance & Anti-Noise Pipeline (Phase 2A)**:
  - Query intent classification (`policy_governance`, `health_biomed`, `environment_energy`, `economy_finance`, `science_tech`, `current_events`), deterministic topic/country scoring, DOI + normalized URL + fuzzy headline deduplication, adaptive counter-evidence queries, SSRF host blocking (`isValidPublicHttpUrl`), and **Raw Source Reuse** across Search and Investigation modes.
- **Intent-Routed Institutional Retrieval & Epistemic Calibration (Phase 2B)**:
  - Routes queries dynamically across **OpenAlex**, **CrossRef**, **World Bank WDS & Indicators**, **PubMed / NCBI E-utilities**, **DOAJ**, **Scoped Bangladesh Government (`.gov.bd`) & International Organization RSS**, **Google News RSS**, and **Wikipedia**.
  - Audits shared-story syndication clusters, snippet-only RSS boundaries, missing dates, and deterministic assessment ceiling calibration (`calibrateAssessmentLabel`).
- **Quota & Security Hardening**:
  - Request coalescing, multi-tier TTL caching, rate-paced queues, zero/daily-quota skip guards, fallback model handling, strict origin CORS allowlisting (`ALLOWED_ORIGIN`), per-IP HTTP rate limiting, and secret/path redaction on errors.

---

## Repository Structure

```text
.
├── .github/workflows/
│   ├── ci.yml                  # TypeScript, unit/security tests & root/subpath build checks
│   └── deploy-pages.yml        # GitHub Pages static frontend build & deploy workflow
├── public/
│   └── favicon.svg
├── server/
│   ├── cache.ts                # Smart TTL caches, in-flight coalescing & request queues
│   ├── gemini.ts               # Server-side Gemini client, retry/fallback & error redaction
│   ├── institutionalSources.ts # World Bank, PubMed, DOAJ & scoped institutional RSS clients
│   ├── investigator.ts         # 8-step investigation engine, translation & assistant
│   ├── search.ts               # Multi-channel grounded search & Raw Source Reuse
│   ├── searchQuality.ts        # Intent classification, relevance scoring, dedup & SSRF guard
│   └── security.ts             # CORS origin allowlist & sliding-window HTTP rate limiter
├── src/
│   ├── components/             # React UI modules (Search, Report, Evidence Map, Assistant)
│   ├── i18n/translations.ts    # Bilingual Bangla / English UI dictionary
│   ├── types/veriq.ts          # Shared TypeScript interfaces
│   └── utils/                  # API URL helper (VITE_API_BASE_URL) & local history storage
├── tests/
│   ├── searchQuality.test.ts   # Phase 2A relevance, intent, dedup & SSRF unit tests
│   ├── phase2bSecurity.test.ts # Phase 2B routing, integrity, CORS & security unit tests
│   └── searchIntegration.test.ts # Live retrieval integration tests (0 extra Gemini calls)
├── .env.example                # Safe placeholder template for environment variables
├── .gitignore                  # Excludes secrets, build artifacts, logs & node_modules
├── index.html
├── metadata.json
├── package.json
├── render.yaml                 # Optional Node.js PaaS backend blueprint (Render)
├── server.ts                   # Express + Vite server entry point (port 3000 default)
├── tsconfig.json
└── vite.config.ts              # Supports configurable VITE_BASE_PATH for subpath hosting
```

---

## Local Installation & Development

### Prerequisites
- **Node.js 20+** (or **Node.js 22**) and `npm` (or `bun`)
- A server-side **Gemini API Key**

### Setup

1. **Install dependencies**:
   ```bash
   npm install
   # or: bun install --frozen-lockfile
   ```

2. **Configure environment variables**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` locally (never commit `.env`) and set your `GEMINI_API_KEY`.

3. **Start the development server** (Express API + Vite middleware on port `3000`):
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000`.

---

## Environment Variables

> **Security Rule:** Private credentials (`GEMINI_API_KEY`, `NCBI_API_KEY`, `NCBI_CONTACT_EMAIL`) must **only** be configured on the backend server. Never prefix private keys with `VITE_`.

| Variable | Scope | Required | Default | Description |
|---|---|---|---|---|
| `GEMINI_API_KEY` | Backend (Private) | **Yes** | — | Server-side API key for Gemini Search & Investigation synthesis |
| `ALLOWED_ORIGIN` | Backend (Private) | Split hosting | `""` | Comma-separated allowed frontend origins for CORS (e.g. `https://<user>.github.io`). Use scheme + host only, no path |
| `APP_URL` | Backend (Private) | No | `""` | Public URL of the deployed backend/unified app (also accepted by CORS allowlist) |
| `ENABLE_GEMINI_GROUNDING` | Backend (Private) | No | `false` | Set `"true"` to enable Gemini Google Search Grounding (off by default to protect free-tier quota) |
| `NCBI_API_KEY` | Backend (Private) | No | `""` | Optional PubMed E-utilities key (raises limit from 3 to 10 req/s) |
| `NCBI_CONTACT_EMAIL` | Backend (Private) | No | `""` | Optional maintainer email sent server-side to NCBI E-utilities |
| `PORT` | Backend (Server) | No | `3000` | HTTP listen port |
| `NODE_ENV` | Backend (Server) | Production | `development` | Set `"production"` to serve prebuilt `dist/` assets |
| `VITE_API_BASE_URL` | Frontend (Public) | Split hosting | `""` | Public backend origin URL baked into static frontend (e.g. `https://veriq-api.onrender.com`). Leave empty for unified hosting |
| `VITE_BASE_PATH` | Frontend (Public) | Subpath hosting | `"/"` | Public asset base path (e.g. `"/veriq/"` for GitHub Pages project sites) |

---

## Testing & Verification

```bash
# 1. TypeScript type check
npm run lint

# 2. Unit & security tests (offline / deterministic)
npx tsx --test tests/searchQuality.test.ts tests/phase2bSecurity.test.ts

# 3. Live institutional & grounded search integration tests (requires internet; 0 Gemini calls)
npx tsx --test tests/searchIntegration.test.ts

# 4. Production frontend build (root hosting)
npm run build

# 5. Production server start (after npm run build)
npm start
```

---

## Production Deployment

Because **GitHub Pages** hosts static files only and cannot run Express or protect `GEMINI_API_KEY`, production deployment uses a **split architecture** (or a single unified Node.js host):

### Option 1: Unified Node.js Deployment (Single Server)
Deploy the full repository to any Node.js host (Cloud Run, Render, Railway, Fly.io, VPS):
- Build command: `npm install && npm run build`
- Start command: `npm start`
- Environment variables: `NODE_ENV=production`, `GEMINI_API_KEY=<your-key>`
- Leave `VITE_API_BASE_URL` empty and `VITE_BASE_PATH=/`.

### Option 2: GitHub Pages (Frontend) + Independent Node.js Backend
1. **Deploy the Express Backend** (e.g., via `render.yaml` on Render, or Railway / Cloud Run / Fly.io):
   - Build command: `npm install && npm run build`
   - Start command: `npm start`
   - Health check path: `/api/health`
   - Set environment variables:
     - `NODE_ENV=production`
     - `GEMINI_API_KEY=<your-server-key>`
     - `ALLOWED_ORIGIN=https://<your-github-username>.github.io` *(origin only — do NOT include `/<repo-name>/`)*
2. **Configure GitHub Pages for the Frontend**:
   - In your GitHub repository, open **Settings > Pages** and set **Source** to **GitHub Actions**.
   - Open **Settings > Secrets and variables > Actions > Variables** and add:
     - `VITE_API_BASE_URL` = `https://<your-backend-domain>`
     - *(Optional)* `VITE_BASE_PATH` = `/` only if deploying to a custom root domain; otherwise `.github/workflows/deploy-pages.yml` automatically uses `/<repo-name>/`.
   - Push to `main` (or trigger **Deploy VERIQ Frontend to GitHub Pages** manually from the Actions tab).
