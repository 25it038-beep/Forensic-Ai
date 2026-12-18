# Forensic AI

Phishing detection and email forensics web app built with FastAPI, React, and scikit-learn. It analyzes email text, `.eml`/`.msg` files, URLs, and QR codes/images, then combines a TF-IDF + ML classifier with WHOIS, DNS, GeoIP, and optional LLM/VirusTotal checks.

## What's inside

- `backend/` — FastAPI server, SQLAlchemy models (SQLite by default, Postgres supported), ML inference (`model.pkl` / `vectorizer.pkl`), email header/IOC parsing, OCR (`pytesseract`), QR decoding (`pyzbar`), and training script (`training/train.py`).
- `frontend/` — React 19 + TypeScript + Vite dashboard (Tailwind CSS, Recharts, Leaflet/MapLibre, Clerk auth).
- `static/extension/` — Chrome/Chromium Manifest V3 extension for scanning selected text, links, and Gmail/Outlook emails.
- `Dockerfile` & `docker-compose.yml` — single-container build serving both the API and built frontend on port `10000`.

## Prerequisites

- Python 3.10+
- Node.js 18+ and npm
- Optional system packages if you want local OCR and QR code scanning to work outside Docker: `tesseract-ocr` and `libzbar0`

## Running locally

### 1. Backend

```bash
cd backend
python -m venv venv

# Windows
.\venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Start the API from `backend/`:

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs are available at `http://127.0.0.1:8000/docs`.

### 2. Frontend

In a separate terminal:

```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` and `/health` requests to the backend on port `8000`.

## Running with Docker

To build and run the full stack together:

```bash
docker compose up --build
```

The app and API will be served at `http://localhost:10000`.

## Retraining the model

Pre-trained model artifacts are included in `backend/models/`. If you update the dataset in `backend/dataset/`, retrain from `backend/`:

```bash
python training/train.py
```

This regenerates `model.pkl` and `vectorizer.pkl` inside `backend/models/`.

## Environment variables

Backend (`backend/.env` — see `backend/.env.example`):

- `DATABASE_URL` — defaults to `sqlite:///./phishing_detector.db`
- `CORS_ORIGINS` — comma-separated allowed origins
- `SECRET_KEY` — JWT signing secret
- `MAX_FILE_SIZE` — max upload size in bytes (default `10485760`)
- `VIRUSTOTAL_API_KEY`, `IPINFO_API_KEY` — optional threat intel lookups (falls back to local heuristics if unset)
- `GEMINI_API_KEY`, `OPENAI_API_KEY`, `NVIDIA_API_KEY` — optional LLM providers for `/api/chat`
- `REDIS_URL` — optional Redis cache

Frontend (`frontend/.env` — see `frontend/.env.example`):

- `VITE_API_URL` — backend URL for production builds
- `VITE_CLERK_PUBLISHABLE_KEY` — Clerk publishable key

## Main API routes

- `POST /api/predict` — classify raw email text and extract indicators
- `POST /api/upload` — analyze uploaded `.eml`, `.msg`, or image/QR files
- `POST /api/analyze-url` — inspect a URL (WHOIS, DNS, SSL, reputation)
- `POST /api/bulk/predict` — batch scan multiple items
- `GET /api/history`, `GET /api/history/{scan_id}`, `DELETE /api/history/{scan_id}`, `GET /api/history/export` — scan history management and export
- `GET /api/stats` — aggregate scan stats
- `POST /api/chat`, `POST /api/chat/recommend` — AI assistant endpoints
- `GET /api/extension/download` — download the browser extension package
- `GET /health` — health check

## Browser extension

Load `static/extension/` as an unpacked extension in Chrome/Edge (`chrome://extensions` -> Enable Developer mode -> Load unpacked) to scan selected text or emails directly in Gmail and Outlook.

## License

MIT — see [LICENSE](LICENSE).
