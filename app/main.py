from pathlib import Path
from typing import Literal, Optional
import uuid

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import pymupdf

from app.audit import record_audit, verify_audit_chain
from app.auth import (
    SESSION_COOKIE_NAME,
    create_session,
    delete_session,
    hash_password,
    require_user,
    utc_now_iso,
    verify_password,
)
from app.db import get_connection, init_db
from app.storage import (
    MAX_UPLOAD_BYTES,
    delete_file_bytes,
    read_file_bytes,
    sanitize_filename,
    save_file_bytes,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="TrustVault", version="1.0.0")


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# --- Schemas ---


class SignupRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ShareRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    permission: Literal["view", "download"]


# --- Authorization Helpers ---


def _get_document_or_404(conn, doc_id: str):
    doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    return doc


def _document_media_type(doc):
    content_type = doc["content_type"] or "application/octet-stream"
    normalized_type = content_type.split(";", 1)[0].strip().lower()
    if doc["filename"].lower().endswith(".pdf") or normalized_type in {
        "application/pdf",
        "application/x-pdf",
    }:
        return "application/pdf"
    return content_type


def _is_pdf_document(doc):
    return _document_media_type(doc) == "application/pdf"


def _require_owner_or_admin(conn, doc_id: str, user: dict):
    doc = _get_document_or_404(conn, doc_id)
    if doc["owner_id"] != user["id"] and user["role"] != "admin":
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="ACCESS_DENIED",
            document_id=doc_id,
            details="Owner-only action attempted by non-owner",
        )
        conn.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner or an admin can perform this action",
        )
    return doc


def _authorize_document(conn, doc_id: str, user: dict, required_level: Literal["view", "download"]):
    doc = _get_document_or_404(conn, doc_id)
    if doc["owner_id"] == user["id"]:
        return doc, "owner"
    if user["role"] == "admin":
        return doc, "admin"

    share = conn.execute(
        """
        SELECT permission
        FROM document_shares
        WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (doc_id, user["id"]),
    ).fetchone()

    if not share:
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="ACCESS_DENIED",
            document_id=doc_id,
            details=f"Unauthorized {required_level} attempt (no active share)",
        )
        conn.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this document",
        )

    perm = share["permission"]
    if required_level == "download" and perm != "download":
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="ACCESS_DENIED",
            document_id=doc_id,
            details="Download attempted with view-only permission",
        )
        conn.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your permission level is view-only; downloading is not permitted",
        )

    return doc, perm


# --- Routes: UI & Health ---


@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>TrustVault</h1><p>UI not found.</p>", status_code=200)
    return HTMLResponse(index_path.read_text(encoding="utf-8"))


@app.get("/health")
def health():
    return {"status": "ok"}


# --- Routes: Auth ---


@app.post("/api/auth/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: SignupRequest, response: Response):
    email = payload.email.strip().lower()
    name = payload.name.strip()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email address")

    conn = get_connection()
    try:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with this email already exists")

        user_id = str(uuid.uuid4())
        pw_hash = hash_password(payload.password)
        now = utc_now_iso()
        conn.execute(
            "INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, 'user', ?)",
            (user_id, email, name, pw_hash, now),
        )
        token = create_session(conn, user_id)
        record_audit(
            conn,
            actor_id=user_id,
            actor_email=email,
            action="SIGNUP",
            details="User account created",
        )
        conn.commit()

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            path="/",
            max_age=60 * 60 * 24,
        )
        return {"id": user_id, "email": email, "name": name, "role": "user"}
    finally:
        conn.close()


@app.post("/api/auth/login")
def login(payload: LoginRequest, response: Response):
    email = payload.email.strip().lower()
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT id, email, name, password_hash, role FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            record_audit(
                conn,
                actor_id=user["id"] if user else None,
                actor_email=email,
                action="LOGIN_FAILED",
                details="Invalid credentials",
            )
            conn.commit()
            raise HTTPException(status_code=401, detail="Invalid email or password")

        token = create_session(conn, user["id"])
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="LOGIN",
            details="User logged in",
        )
        conn.commit()

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            path="/",
            max_age=60 * 60 * 24,
        )
        return {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "role": user["role"],
        }
    finally:
        conn.close()


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user: dict = Depends(require_user)):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    conn = get_connection()
    try:
        if token:
            delete_session(conn, token)
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="LOGOUT",
            details="User logged out",
        )
        conn.commit()
    finally:
        conn.close()
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def me(user: dict = Depends(require_user)):
    return user


# --- Routes: Documents ---


@app.get("/api/documents")
def list_documents(user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        owned_rows = conn.execute(
            """
            SELECT id, filename, content_type, size_bytes, sha256, created_at
            FROM documents
            WHERE owner_id = ?
            ORDER BY created_at DESC
            """,
            (user["id"],),
        ).fetchall()

        owned = []
        for row in owned_rows:
            shares = conn.execute(
                """
                SELECT s.user_id, u.email, u.name, s.permission, s.created_at
                FROM document_shares s
                JOIN users u ON u.id = s.user_id
                WHERE s.document_id = ? AND s.revoked_at IS NULL
                ORDER BY s.created_at DESC
                """,
                (row["id"],),
            ).fetchall()
            owned.append(
                {
                    "id": row["id"],
                    "filename": row["filename"],
                    "content_type": row["content_type"],
                    "size_bytes": row["size_bytes"],
                    "sha256": row["sha256"],
                    "created_at": row["created_at"],
                    "shares": [dict(s) for s in shares],
                }
            )

        shared_rows = conn.execute(
            """
            SELECT d.id, d.filename, d.content_type, d.size_bytes, d.sha256, d.created_at,
                   s.permission, s.created_at AS shared_at,
                   owner.email AS owner_email, owner.name AS owner_name
            FROM document_shares s
            JOIN documents d ON d.id = s.document_id
            JOIN users owner ON owner.id = d.owner_id
            WHERE s.user_id = ? AND s.revoked_at IS NULL
            ORDER BY s.created_at DESC
            """,
            (user["id"],),
        ).fetchall()

        return {
            "owned": owned,
            "shared_with_me": [dict(r) for r in shared_rows],
        }
    finally:
        conn.close()


@app.post("/api/documents", status_code=status.HTTP_201_CREATED)
async def upload_document(file: UploadFile = File(...), user: dict = Depends(require_user)):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 15 MB size limit")

    safe_name = sanitize_filename(file.filename or "document")
    content_type = file.content_type or "application/octet-stream"
    storage_key, sha256 = save_file_bytes(data)

    doc_id = str(uuid.uuid4())
    now = utc_now_iso()

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO documents (id, owner_id, filename, content_type, size_bytes, storage_key, sha256, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (doc_id, user["id"], safe_name, content_type, len(data), storage_key, sha256, now),
        )
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="UPLOAD",
            document_id=doc_id,
            details=f"Uploaded '{safe_name}' ({len(data)} bytes, private by default)",
        )
        conn.commit()
    except Exception:
        delete_file_bytes(storage_key)
        raise
    finally:
        conn.close()

    return {
        "id": doc_id,
        "filename": safe_name,
        "content_type": content_type,
        "size_bytes": len(data),
        "sha256": sha256,
        "created_at": now,
    }


@app.get("/api/documents/{doc_id}")
def get_document_metadata(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc, effective_perm = _authorize_document(conn, doc_id, user, required_level="view")
        return {
            "id": doc["id"],
            "filename": doc["filename"],
            "content_type": doc["content_type"],
            "size_bytes": doc["size_bytes"],
            "sha256": doc["sha256"],
            "created_at": doc["created_at"],
            "effective_permission": effective_perm,
        }
    finally:
        conn.close()


@app.get("/api/documents/{doc_id}/view")
def view_document(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc, effective_perm = _authorize_document(conn, doc_id, user, required_level="view")
        if _is_pdf_document(doc) and effective_perm == "view":
            doc, _ = _authorize_document(conn, doc_id, user, required_level="download")
        data = read_file_bytes(doc["storage_key"])
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="VIEW",
            document_id=doc_id,
            details=f"Viewed '{doc['filename']}'",
        )
        conn.commit()
        return Response(
            content=data,
            media_type=_document_media_type(doc),
            headers={
                "Content-Disposition": f'inline; filename="{doc["filename"]}"',
                "Cache-Control": "no-store",
                "X-Frame-Options": "SAMEORIGIN",
            },
        )
    finally:
        conn.close()


@app.get("/api/documents/{doc_id}/preview")
def get_pdf_preview_info(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc, _ = _authorize_document(conn, doc_id, user, required_level="view")
        if not _is_pdf_document(doc):
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Rendered previews are only available for PDF documents",
            )
        data = read_file_bytes(doc["storage_key"])
        try:
            with pymupdf.open(stream=data, filetype="pdf") as pdf:
                page_count = pdf.page_count
        except pymupdf.FileDataError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="This PDF cannot be previewed",
            ) from exc
        if page_count < 1:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="This PDF has no pages to preview",
            )
        return {"page_count": page_count}
    finally:
        conn.close()


@app.get("/api/documents/{doc_id}/preview/{page_number}")
def get_pdf_preview_page(doc_id: str, page_number: int, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc, _ = _authorize_document(conn, doc_id, user, required_level="view")
        if not _is_pdf_document(doc):
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Rendered previews are only available for PDF documents",
            )
        data = read_file_bytes(doc["storage_key"])
        try:
            with pymupdf.open(stream=data, filetype="pdf") as pdf:
                if page_number < 1 or page_number > pdf.page_count:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="PDF page not found",
                    )
                page = pdf.load_page(page_number - 1)
                page_rect = page.rect
                if page_rect.width <= 0 or page_rect.height <= 0:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="This PDF page cannot be previewed",
                    )
                scale = min(1.5, 4096 / max(page_rect.width, page_rect.height))
                image = page.get_pixmap(
                    matrix=pymupdf.Matrix(scale, scale),
                    alpha=False,
                ).tobytes("png")
        except pymupdf.FileDataError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="This PDF cannot be previewed",
            ) from exc
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="VIEW",
            document_id=doc_id,
            details=f"Viewed page {page_number} of '{doc['filename']}'",
        )
        conn.commit()
        return Response(
            content=image,
            media_type="image/png",
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Options": "SAMEORIGIN",
            },
        )
    finally:
        conn.close()


@app.get("/api/documents/{doc_id}/download")
def download_document(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc, _ = _authorize_document(conn, doc_id, user, required_level="download")
        data = read_file_bytes(doc["storage_key"])
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="DOWNLOAD",
            document_id=doc_id,
            details=f"Downloaded '{doc['filename']}'",
        )
        conn.commit()
        return Response(
            content=data,
            media_type=_document_media_type(doc),
            headers={
                "Content-Disposition": f'attachment; filename="{doc["filename"]}"',
                "Cache-Control": "no-store",
            },
        )
    finally:
        conn.close()


@app.delete("/api/documents/{doc_id}")
def delete_document(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        doc = _require_owner_or_admin(conn, doc_id, user)
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="DELETE",
            document_id=doc_id,
            details=f"Deleted '{doc['filename']}'",
        )
        conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        conn.commit()
        delete_file_bytes(doc["storage_key"])
        return {"status": "deleted", "id": doc_id}
    finally:
        conn.close()


# --- Routes: Sharing & Revocation ---


@app.post("/api/documents/{doc_id}/shares", status_code=status.HTTP_201_CREATED)
def share_document(doc_id: str, payload: ShareRequest, user: dict = Depends(require_user)):
    target_email = payload.email.strip().lower()
    conn = get_connection()
    try:
        doc = _require_owner_or_admin(conn, doc_id, user)
        target = conn.execute(
            "SELECT id, email, name FROM users WHERE email = ?", (target_email,)
        ).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="No user found with that email")
        if target["id"] == doc["owner_id"]:
            raise HTTPException(status_code=400, detail="Document owner already has full access")

        now = utc_now_iso()
        conn.execute(
            """
            UPDATE document_shares
            SET revoked_at = ?
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (now, doc_id, target["id"]),
        )
        share_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO document_shares (id, document_id, user_id, permission, granted_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (share_id, doc_id, target["id"], payload.permission, user["id"], now),
        )
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="SHARE",
            document_id=doc_id,
            details=f"Granted '{payload.permission}' access to {target['email']}",
        )
        conn.commit()
        return {
            "share_id": share_id,
            "document_id": doc_id,
            "user_id": target["id"],
            "email": target["email"],
            "name": target["name"],
            "permission": payload.permission,
            "created_at": now,
        }
    finally:
        conn.close()


@app.delete("/api/documents/{doc_id}/shares/{target_user_id}")
def revoke_share(doc_id: str, target_user_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        _require_owner_or_admin(conn, doc_id, user)
        target = conn.execute("SELECT email FROM users WHERE id = ?", (target_user_id,)).fetchone()
        now = utc_now_iso()
        cur = conn.execute(
            """
            UPDATE document_shares
            SET revoked_at = ?
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (now, doc_id, target_user_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Active share not found for this user")

        target_label = target["email"] if target else target_user_id
        record_audit(
            conn,
            actor_id=user["id"],
            actor_email=user["email"],
            action="REVOKE",
            document_id=doc_id,
            details=f"Revoked access from {target_label}",
        )
        conn.commit()
        return {"status": "revoked", "document_id": doc_id, "user_id": target_user_id}
    finally:
        conn.close()


# --- Routes: Audit Trail ---


@app.get("/api/documents/{doc_id}/audit")
def get_document_audit(doc_id: str, user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        _require_owner_or_admin(conn, doc_id, user)
        rows = conn.execute(
            """
            SELECT seq, id, actor_id, actor_email, action, document_id, details, created_at, prev_hash, entry_hash
            FROM audit_logs
            WHERE document_id = ?
            ORDER BY seq DESC
            """,
            (doc_id,),
        ).fetchall()
        verification = verify_audit_chain(conn)
        return {
            "entries": [dict(r) for r in rows],
            "chain_verification": verification,
        }
    finally:
        conn.close()


@app.get("/api/audit")
def get_audit_trail(user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        if user["role"] == "admin":
            rows = conn.execute(
                """
                SELECT seq, id, actor_id, actor_email, action, document_id, details, created_at, prev_hash, entry_hash
                FROM audit_logs
                ORDER BY seq DESC
                LIMIT 200
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT a.seq, a.id, a.actor_id, a.actor_email, a.action, a.document_id, a.details, a.created_at, a.prev_hash, a.entry_hash
                FROM audit_logs a
                LEFT JOIN documents d ON d.id = a.document_id
                WHERE d.owner_id = ? OR a.actor_id = ?
                ORDER BY a.seq DESC
                LIMIT 200
                """,
                (user["id"], user["id"]),
            ).fetchall()

        verification = verify_audit_chain(conn)
        return {
            "entries": [dict(r) for r in rows],
            "chain_verification": verification,
        }
    finally:
        conn.close()


@app.get("/api/audit/verify")
def verify_audit(user: dict = Depends(require_user)):
    conn = get_connection()
    try:
        return verify_audit_chain(conn)
    finally:
        conn.close()
