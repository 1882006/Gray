# GRAY — Advanced Security Assessment & Penetration Testing Platform

> **"See Beyond the Surface."**

GRAY is a modular, authorized security assessment, reconnaissance, vulnerability management, and reporting platform built for security engineers, ethical hackers, developers, and AppSec teams assessing systems they own or have explicit written authorization to test.

---

## Key Capabilities

- **Reconnaissance**: DNS (`A/AAAA/MX/NS/TXT/CNAME/SOA`, SPF/DMARC), RDAP/WHOIS registration lookup, SSL/TLS certificate inspection, HTTP header & passive stack fingerprinting, and Certificate Transparency (`crt.sh`) subdomain discovery.
- **Asset Discovery & Inventory**: Centralized database of discovered domains, subdomains, IPs, open ports, technologies, and computed risk scores.
- **Vulnerability Assessment**: Missing security headers, TLS configuration checks, DNS spoofing gaps, OWASP Top 10 posture mapping, and CVE intelligence matching.
- **Web Security Posture Assessment**: Non-destructive checks for cookie security flags (`HttpOnly`, `Secure`, `SameSite`), CORS policy, CSRF form token posture, authentication transport, directory listing, sensitive metadata exposure, and an external OWASP ZAP DAST adapter interface.
- **Network Security Assessment**: Rate-limited authorized port reachability & banner inspection, interactive Firewall Configuration Reviewer, Nmap XML ingestion, and external Nmap connector status.
- **CVE Intelligence**: Local searchable CVE catalog + live NIST NVD API v2.0 lookup with CVSS v3.1 scoring.
- **Scan Management & Safety Gate**: Explicit target authorization confirmation, authorization reference tracking, scope exclusions, rate limiting, progress tracking, real-time logs, cancellation, and scheduled scan records.
- **Reporting**: Executive & technical reports exportable to **PDF**, **HTML**, and **JSON**.
- **Security & Governance**: JWT access/refresh auth, bcrypt password hashing, RBAC (`admin`, `analyst`, `viewer`), and security audit logging.

---

## Local Development Setup (Windows / macOS / Linux)

### 1. Backend (FastAPI)

```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> On Windows environments with strict Application Control policies, install pure-Python SQLAlchemy if needed:
> `pip install "sqlalchemy>=2.0.35,<2.1.0" --no-binary sqlalchemy`

### 2. Frontend (React + TypeScript + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173** in your browser.
On first launch (when zero users exist), GRAY presents the **Initialize GRAY Administrator** setup screen to create your primary admin account without needing hardcoded credentials.

---

## Docker Production Deployment (PostgreSQL + Redis + Celery + Nginx)

```bash
cp .env.example .env
# Edit .env and set strong POSTGRES_PASSWORD and JWT_SECRET_KEY
docker compose up --build -d
```

- **Frontend UI**: http://localhost:3000
- **Backend API & Swagger Docs**: http://localhost:8000/docs

---

## Running Tests

### Backend (`pytest`)
```bash
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend (`tsc` + `vite build`)
```bash
cd frontend
npm run build
```

---

## Authorized Use & Safety Defaults
GRAY strictly enforces **authorized, non-destructive** testing:
1. Active assessments cannot start unless `authorization_confirmed` is enabled with an authorization reference and per-launch attestation.
2. Private/loopback/reserved IP ranges are blocked by default (`ALLOW_PRIVATE_NETWORK_SCANS=false`).
3. Requests are rate-limited (`DEFAULT_RATE_LIMIT_RPS=5.0`) and do not execute autonomous exploitation, credential brute-forcing, persistence, or destructive payloads.
