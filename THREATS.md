# TrustVault Threat Model (`THREATS.md`)

This document outlines the primary ways an attacker or unauthorized user might attempt to reach, alter, or exfiltrate a document in TrustVault, how the server blocks each vector, and which automated test verifies it.

## 1. Guessing or Enumerating Document IDs / Direct URLs (IDOR)
- **Attack:** A signed-in user (or unauthenticated caller) guesses or reuses a document UUID and calls `GET /api/documents/{id}`, `GET /api/documents/{id}/view`, or `GET /api/documents/{id}/download`.
- **Mitigation:**
  - Document IDs are random UUIDv4 strings (non-sequential).
  - Every metadata, view, and download route calls `_authorize_document()` on the server, which checks `owner_id == user.id`, `role == 'admin'`, or an active row in `document_shares` (`revoked_at IS NULL`).
  - Uploaded blobs are stored outside the static webroot under randomized `uuid4().hex` keys (`app/storage.py`), so there is no direct static file URL.
- **Verified by:** `TrustVaultSecurityTests.test_g1_no_unauthorised_access_ever`

## 2. Accessing a Document After Access Is Revoked
- **Attack:** A colleague who previously had access bookmarks `/api/documents/{id}/download` or `/view` and replays it after the owner clicks Revoke.
- **Mitigation:**
  - Revocation (`DELETE /api/documents/{doc_id}/shares/{target_user_id}`) immediately sets `revoked_at` in SQLite.
  - Every request checks the live database (`revoked_at IS NULL`)—no long-lived signed URLs or client-side capability tokens are issued.
- **Verified by:** `TrustVaultSecurityTests.test_g2_revoke_means_revoked_immediately`

## 3. Bypassing View-Only Restrictions via Direct API Calls
- **Attack:** A user granted `view` permission notices the Download button is hidden in the UI and directly sends `GET /api/documents/{id}/download`.
- **Mitigation:**
  - `_authorize_document(..., required_level="download")` explicitly verifies `share["permission"] == "download"` on the server and returns `403 Forbidden` (while logging `ACCESS_DENIED`) if the user only has `view`.
- **Verified by:** `TrustVaultSecurityTests.test_g3_permission_levels_enforced_server_side`

## 4. Non-Owner Sharing, Revoking, Deleting, or Reading Audit Logs
- **Attack:** A recipient with `download` permission (or an unrelated user) attempts `POST /api/documents/{id}/shares`, `DELETE /api/documents/{id}/shares/{user_id}`, `DELETE /api/documents/{id}`, or `GET /api/documents/{id}/audit`.
- **Mitigation:**
  - All management and document-audit endpoints invoke `_require_owner_or_admin()`, rejecting non-owners with `403 Forbidden`.
  - `POST /api/auth/signup` hardcodes `role = 'user'`, ignoring any client-supplied `role` field (preventing mass-assignment privilege escalation).
- **Verified by:** `TrustVaultSecurityTests.test_g4_owners_only_control`

## 5. Tampering With or Deleting Audit Trail Entries
- **Attack:** Someone tries to erase or alter `audit_logs` via API calls or direct SQL `UPDATE`/`DELETE` statements.
- **Mitigation:**
  - No `PUT`, `PATCH`, or `DELETE` routes exist for `/api/audit`.
  - SQLite triggers (`prevent_audit_update`, `prevent_audit_delete` in `app/db.py`) abort any `UPDATE` or `DELETE` on `audit_logs` at the database engine level.
  - Every row is hash-chained (`prev_hash` + `entry_hash` via SHA-256 in `app/audit.py`) and verified by `verify_audit_chain()`.
- **Verified by:** `TrustVaultSecurityTests.test_g5_audit_trail_complete_and_tamper_evident`

## 6. Session Forgery, XSS Content Sniffing, and Path Traversal
- **Attack:** Forging session cookies, uploading HTML/SVG payloads to execute scripts on view, or uploading filenames like `../../etc/passwd`.
- **Mitigation:**
  - Sessions use `secrets.token_urlsafe(32)` stored server-side in SQLite with `HttpOnly; SameSite=Lax` cookies and expiration checks.
  - Passwords use `hashlib.scrypt` with per-user 16-byte random salts and `hmac.compare_digest`.
  - Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`.
  - Filenames are sanitized (`sanitize_filename`), and disk paths are resolved against `storage_dir` with `uuid4().hex` keys.
