# BoundaryGuard — AI Security Scanner

BoundaryGuard is a React dashboard and FastAPI service for static analysis of individual Python source files. It reports potential security issues with severity labels and remediation guidance, and can export a PDF report.

## Features

- Upload and scan Python (`.py`) files up to 1 MB.
- Detect likely hardcoded credentials and recognizable API key formats.
- Check for dynamic SQL, `eval()` / `exec()`, unsafe deserialization, risky archive/temp-file handling, command execution, subprocess shell usage, path traversal patterns, and weak MD5/SHA-1 hashing.
- Classify findings as Critical, High, Medium, or Low and provide a description and suggested fix.
- Store multiple scan results in browser `localStorage`, including individual and clear-all deletion.
- Download a paginated PDF report with scan date, filename, severity totals, and findings.

## Architecture

- `frontend/`: React 19 + Vite single-page application. Uses `jsPDF` for client-side reports and browser `localStorage` for history.
- `backend/main.py`: FastAPI app with `/`, `/health`, `/scan`, and `/scan-file` endpoints. The scanner uses Python's built-in `ast` module and targeted pattern checks; uploaded source is analyzed in memory and is not saved by the API.
- `backend/test_scanner.py`: focused standard-library `unittest` cases for scanner rules, upload validation, empty files, size limits, and clean scans.

## Setup (Windows PowerShell)

From the project root:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

In a second terminal, install and start the frontend:

```powershell
cd frontend
npm install
npm run dev
```

Start the backend from the project root in the first terminal:

```powershell
python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Open the Vite URL shown in the frontend terminal (normally `http://localhost:5173`). The frontend calls `http://127.0.0.1:8000` by default. To use another backend address, set `VITE_API_URL` before starting Vite, for example:

```powershell
$env:VITE_API_URL = "http://127.0.0.1:8000"
npm run dev
```

The API is also available at `http://127.0.0.1:8000/docs`. CORS is configured for the default Vite `localhost` and `127.0.0.1` origins.

## Validation

From the project root:

```powershell
python -m unittest backend.test_scanner
```

From `frontend/`:

```powershell
npm run lint
npm run build
```

## API

- `GET /` — service welcome message.
- `GET /health` — health status.
- `POST /scan` — JSON body `{ "filename": "example.py", "code": "..." }`.
- `POST /scan-file` — multipart upload with a `file` field; accepts UTF-8 `.py` files up to 1 MB and rejects empty files.

Scan responses include `filename`, UTC `scan_date`, `total_issues`, `severity_counts`, legacy-compatible `high_risk_count` and `medium_risk_count` fields, and findings containing `issue`, `line`, `severity`, `description`, and `suggested_fix`.

## Limitations

This is a heuristic static analyzer, not an AI model, sandbox, or proof of exploitability. AST and pattern checks can miss vulnerabilities or report false positives; findings should be reviewed by a developer. The current rules are designed for common patterns, not full data-flow analysis, framework-specific semantics, dependency scanning, or whole-project analysis. A clean scan does not guarantee that code is secure.

Uploads are analyzed in memory by the backend, but browser history stores filenames, finding details, and timestamps in local storage on the user's device. Avoid scanning or retaining sensitive source on shared devices. The development server's CORS allow-list and API address should be reviewed before deployment; this project is not configured as a production service.
