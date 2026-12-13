# TrustVault

Zero-trust document-sharing web application built with **FastAPI**, **SQLite**, and a responsive vanilla JS frontend.

## Security Guarantees
- **G1 (Server-side authorization):** Every document metadata, view, download, share, revoke, and audit endpoint enforces session authentication and document-level authorization on the server.
- **G2 (Immediate revocation):** Revoking a share updates `revoked_at` in SQLite; the next request to any endpoint immediately returns `403 Forbidden`.
- **G3 (Permission levels):** `view` grants page-image previews for PDFs; view-only users cannot retrieve the original PDF through the view or download endpoints. The download endpoint returns `403` for view-only users. Screenshots cannot be prevented.
- **G4 (Owner-only control):** Only the document owner (or an admin) can share, revoke, delete, or view a document's audit trail.
- **G5 (Tamper-evident audit trail):** All security events (`SIGNUP`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, `ACCESS_DENIED`) are appended to a SHA-256 hash-chained `audit_logs` table protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers.

## Run Locally
```bash
cd trustvault
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000`.

## Run Security Tests
```bash
cd trustvault
python3 -m unittest discover -s tests -v
```

## Deploying to Render (Free Tier)
1. Push this project to a **private** GitHub repository (commit incrementally as you work, then make it public after the deadline as instructed).
2. Create a new **Web Service** on [Render](https://render.com) connected to your GitHub repo.
3. Set:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. (Optional) Mount a persistent disk or set `TRUSTVAULT_DB_PATH` / `TRUSTVAULT_STORAGE_DIR` to a persistent path so uploaded files and SQLite data survive restarts.
