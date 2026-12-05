# Secured_Environment

A fail-closed security control plane and isolated Docker execution environment for autonomous AI agents.

> **Core Principle:** The AI agent decides what it wants to do. **Secured_Environment** independently decides whether it is allowed to do it. The agent never controls its own permissions and defaults to **fail-closed**.

---

## Architecture Overview

![Secured_Environment Architecture Flowchart](./flowchart.png)

### Core Modules

1. **Permission Engine (`security/permission_engine/`, `security/policies/`)**
   - Deterministic rule evaluation (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`) with strict deny-overrides-allow precedence.
   - Path canonicalization and traversal protection blocking host filesystem paths, credential files (`.env`, `.ssh`, `/etc/shadow`), privilege escalation, shell chaining, and unauthorized network targets.

2. **Isolated Sandbox (`sandbox/`)**
   - Ephemeral non-root Docker containers (`10001:10001`) with `--read-only` root filesystem, `--cap-drop=ALL`, `no-new-privileges`, seccomp syscall filtering (`security/policies/seccomp_agent.json`), `--network=none`, and CPU/RAM/PID/timeout limits.
   - Scoped per-agent host workspaces isolated from the host OS and control-plane files.

3. **Runtime Activity Monitoring (`security/monitoring/`)**
   - Independent control-plane telemetry with before/after host-side workspace diffing to detect unauthorized file creations, modifications, or deletions.
   - Tracks timeouts and `SIGKILL`/OOM events (`exit_code == 137`), enforcing fail-closed behavior if monitoring becomes unavailable.

4. **Persistent Audit & Incident System (`audit/`)**
   - SQLite WAL database stored outside agent sandboxes with SHA-256 hash chaining (`prev_hash` → `record_hash`) and integrity verification (`/api/v1/audit/integrity`).
   - Automatic classification (`ORDINARY`, `POLICY_VIOLATION`, `SECURITY_INCIDENT`) and security incident lifecycle tracking.

5. **Host-Authenticated Approval Gateway (`security/approval_gateway/`)**
   - PBKDF2-HMAC-SHA256 host password verification (never exposed to agents).
   - Enforces approval eligibility, TTL expiration, attempt lockouts, single-use scoped tokens (replay protection), and revocation.

6. **Security Hardening & Emergency Controls (`sandbox/isolation/hardening.py`, `backend/services/emergency_service.py`)**
   - Output secret scrubbing, host capability probing (Docker, gVisor `runsc`, `/dev/kvm`), and instant emergency agent termination + container kill switch.

7. **Control Room Dashboard (`dashboard/`)**
   - Web UI served at `/dashboard` with real-time metrics, compliance gauge, category/timeline charts, action evaluator, sandbox runner, approval queue, alert/incident management, and audit log viewer.

---

## Project Structure

```text
Secured_Environment/
├── audit/                  # SQLite WAL event store, SHA-256 hash chain, incident manager
├── backend/                # FastAPI entrypoint, config, API routers, and control-plane services
├── dashboard/              # Control Room web UI (HTML, CSS, JS)
├── docs/                   # Architecture & phase documentation
├── sandbox/                # Hardened Dockerfile, Docker runner, resource limits, workspace manager
├── security/               # Permission engine, policies, seccomp profile, monitoring, approval gateway
├── tests/                  # Unit, service, HTTP API, and Docker container isolation tests
├── .env.example            # Example environment configuration
├── flowchart.png           # High-level vertical architecture diagram
├── pytest.ini
└── requirements.txt
```

---

## Setup & Quick Start (Linux / WSL2 + Docker)

1. **Clone the repository and create a virtual environment:**
   ```bash
   git clone https://github.com/Priyanka-0210/Secured-Environment.git
   cd Secured-Environment
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set a strong host approval password:
   ```env
   SECURED_ENV_APPROVAL_PASSWORD=your-strong-host-password
   ```
   *(If `SECURED_ENV_APPROVAL_PASSWORD` is left unset, host-password approvals fail closed.)*

3. **Start the control plane:**
   ```bash
   uvicorn backend.main:app --reload
   ```

4. **Open in your browser:**
   - **Control Room Dashboard:** `http://127.0.0.1:8000/dashboard`
   - **API Documentation (Swagger):** `http://127.0.0.1:8000/docs`
   - **Health Check:** `http://127.0.0.1:8000/health`

---

## Running Tests

Run the full test suite (unit, HTTP API, and real Docker container isolation tests):

```bash
pytest -v
```

Run only non-Docker / non-socket unit and service tests:

```bash
pytest -m "not http and not docker" -v
```
