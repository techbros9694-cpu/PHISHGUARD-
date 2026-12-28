# PHISHGUARD

**Phishing Detection & Security Analysis Platform**

PHISHGUARD is a modular security-analysis project for assessing URLs, uploaded files, and Android APKs. It is being developed as a demonstrable academic MVP first, with a longer-term goal of Android and Windows applications.

## MVP scope

- URL risk assessment with explainable indicators.
- File metadata and hash analysis, with optional antivirus-engine integration.
- Android APK static analysis.
- Quick Scan and Deep Scan workflows.
- A transparent 0–100 Safety Score (higher means safer).
- Evidence-based reports and safe remediation guidance.

> Important: a score is an assessment based on available evidence, not a guarantee that an item is safe. Unsupported or inconclusive checks must be reported as unknown.

## Repository structure

- `backend/` — Python API and analysis modules.
- `frontend/` — user interface (to be added).
- `tests/` — automated tests.
- `docs/` — architecture and project documentation.

## Backend quick start

Requires Python 3.11+.

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open the API docs at http://127.0.0.1:8000/docs.

## Frontend quick start

Requires Node.js 20+.

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. During development, Vite proxies `/api` and `/health`
requests to the backend at `http://127.0.0.1:8000`, so start the backend in a
separate terminal first.

```powershell
npm test      # frontend tests (Vitest)
npm run build # type-check and production build
```

The frontend currently includes the security dashboard, working URL Scanner
connected to `POST /api/v1/scan/url`, local scan history and detailed reports.
Deep Scan, File Scanner, and Android APK Scanner are present as clearly labeled
"Coming soon" pages until their backend analyzers exist.

## Development principles

- Never execute uploaded files or visit submitted URLs automatically.
- Validate and limit uploaded content.
- Do not claim malware detection unless a real detection engine produced evidence.
- Keep findings explainable and distinguish clean, suspicious, malicious, and inconclusive results.
- Do not delete or modify user files without explicit authorization.

## Status

- Backend: URL phishing detection engine, explainable 0–100 scoring, and `POST /api/v1/scan/url` are implemented and covered by pytest.
- Frontend: dark security dashboard, working URL Scanner, local scan history, and detailed reports are implemented and covered by Vitest. Deep Scan, File Scanner, and Android APK Scanner are clearly labeled as coming soon.
