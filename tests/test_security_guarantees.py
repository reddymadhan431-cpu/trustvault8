import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
import pymupdf


class TrustVaultSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["TRUSTVAULT_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["TRUSTVAULT_STORAGE_DIR"] = str(Path(self.tmpdir.name) / "storage")

        from app.db import init_db
        from app.main import app

        init_db()
        self.app = app
        self.owner_client = TestClient(app)
        self.colleague_client = TestClient(app)
        self.stranger_client = TestClient(app)

        # Create three independent users
        r1 = self.owner_client.post(
            "/api/auth/signup",
            json={"email": "alice@example.com", "name": "Alice", "password": "Password123!"},
        )
        self.assertEqual(r1.status_code, 201)
        self.alice = r1.json()

        r2 = self.colleague_client.post(
            "/api/auth/signup",
            json={"email": "bob@example.com", "name": "Bob", "password": "Password123!"},
        )
        self.assertEqual(r2.status_code, 201)
        self.bob = r2.json()

        r3 = self.stranger_client.post(
            "/api/auth/signup",
            json={
                "email": "eve@example.com",
                "name": "Eve",
                "password": "Password123!",
                "role": "admin",  # Attempted privilege escalation must be ignored
            },
        )
        self.assertEqual(r3.status_code, 201)
        self.eve = r3.json()
        self.assertEqual(self.eve["role"], "user")

        # Alice uploads a confidential document (private by default)
        up = self.owner_client.post(
            "/api/documents",
            files={"file": ("secret_plan.txt", b"Top secret Q4 roadmap", "text/plain")},
        )
        self.assertEqual(up.status_code, 201)
        self.doc_id = up.json()["id"]

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_g1_no_unauthorised_access_ever(self):
        anon = TestClient(self.app)
        self.assertEqual(anon.get(f"/api/documents/{self.doc_id}").status_code, 401)
        self.assertEqual(anon.get(f"/api/documents/{self.doc_id}/view").status_code, 401)
        self.assertEqual(anon.get(f"/api/documents/{self.doc_id}/download").status_code, 401)

        # Stranger knowing exact doc_id is refused on every endpoint
        self.assertEqual(self.stranger_client.get(f"/api/documents/{self.doc_id}").status_code, 403)
        self.assertEqual(self.stranger_client.get(f"/api/documents/{self.doc_id}/view").status_code, 403)
        self.assertEqual(self.stranger_client.get(f"/api/documents/{self.doc_id}/download").status_code, 403)

    def test_g2_revoke_means_revoked_immediately(self):
        # Alice grants Bob download access
        res = self.owner_client.post(
            f"/api/documents/{self.doc_id}/shares",
            json={"email": "bob@example.com", "permission": "download"},
        )
        self.assertEqual(res.status_code, 201)

        # Bob can view and download
        self.assertEqual(self.colleague_client.get(f"/api/documents/{self.doc_id}/view").status_code, 200)
        self.assertEqual(self.colleague_client.get(f"/api/documents/{self.doc_id}/download").status_code, 200)

        # Alice revokes Bob's access
        rev = self.owner_client.delete(f"/api/documents/{self.doc_id}/shares/{self.bob['id']}")
        self.assertEqual(rev.status_code, 200)

        # Immediately refused on metadata, view, and download
        self.assertEqual(self.colleague_client.get(f"/api/documents/{self.doc_id}").status_code, 403)
        self.assertEqual(self.colleague_client.get(f"/api/documents/{self.doc_id}/view").status_code, 403)
        self.assertEqual(self.colleague_client.get(f"/api/documents/{self.doc_id}/download").status_code, 403)

    def test_g3_permission_levels_enforced_server_side(self):
        # Alice grants Bob view-only access
        res = self.owner_client.post(
            f"/api/documents/{self.doc_id}/shares",
            json={"email": "bob@example.com", "permission": "view"},
        )
        self.assertEqual(res.status_code, 201)

        # Bob can view, but direct API call to /download is refused
        view_res = self.colleague_client.get(f"/api/documents/{self.doc_id}/view")
        self.assertEqual(view_res.status_code, 200)
        self.assertIn(b"Top secret Q4 roadmap", view_res.content)

        dl_res = self.colleague_client.get(f"/api/documents/{self.doc_id}/download")
        self.assertEqual(dl_res.status_code, 403)

    def test_pdf_view_is_inline_and_same_origin_frameable(self):
        pdf_bytes = b"%PDF-1.4\nminimal test PDF"
        upload = self.owner_client.post(
            "/api/documents",
            files={"file": ("sample.PDF", pdf_bytes, "application/octet-stream")},
        )
        self.assertEqual(upload.status_code, 201)
        doc_id = upload.json()["id"]

        share = self.owner_client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "bob@example.com", "permission": "download"},
        )
        self.assertEqual(share.status_code, 201)

        view = self.colleague_client.get(f"/api/documents/{doc_id}/view")

        self.assertEqual(view.status_code, 200)
        self.assertEqual(view.headers["content-type"], "application/pdf")
        self.assertTrue(view.headers["content-disposition"].startswith("inline;"))
        self.assertEqual(view.headers["x-frame-options"], "SAMEORIGIN")
        self.assertEqual(view.content, pdf_bytes)
        self.assertEqual(self.owner_client.get("/").headers["x-frame-options"], "DENY")

        download = self.colleague_client.get(f"/api/documents/{doc_id}/download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.headers["content-type"], "application/pdf")
        self.assertTrue(download.headers["content-disposition"].startswith("attachment;"))
        self.assertEqual(download.content, pdf_bytes)

    def test_view_only_pdf_uses_rendered_pages_and_blocks_original_file(self):
        pdf = pymupdf.open()
        page = pdf.new_page()
        page.insert_text((72, 72), "Confidential preview")
        pdf_bytes = pdf.tobytes()
        pdf.close()

        upload = self.owner_client.post(
            "/api/documents",
            files={"file": ("view-only.pdf", pdf_bytes, "application/pdf")},
        )
        self.assertEqual(upload.status_code, 201)
        doc_id = upload.json()["id"]

        share = self.owner_client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "bob@example.com", "permission": "view"},
        )
        self.assertEqual(share.status_code, 201)

        preview_info = self.colleague_client.get(f"/api/documents/{doc_id}/preview")
        self.assertEqual(preview_info.status_code, 200)
        self.assertEqual(preview_info.json()["page_count"], 1)

        preview_page = self.colleague_client.get(f"/api/documents/{doc_id}/preview/1")
        self.assertEqual(preview_page.status_code, 200)
        self.assertEqual(preview_page.headers["content-type"], "image/png")
        self.assertEqual(preview_page.content[:8], b"\x89PNG\r\n\x1a\n")

        self.assertEqual(
            self.colleague_client.get(f"/api/documents/{doc_id}/view").status_code,
            403,
        )
        self.assertEqual(
            self.colleague_client.get(f"/api/documents/{doc_id}/download").status_code,
            403,
        )
        self.assertEqual(
            self.colleague_client.get(f"/api/documents/{doc_id}/preview/2").status_code,
            404,
        )

    def test_g4_owners_only_control(self):
        # Even after Bob receives download permission, Bob cannot share, revoke, delete, or read doc audit
        self.owner_client.post(
            f"/api/documents/{self.doc_id}/shares",
            json={"email": "bob@example.com", "permission": "download"},
        )
        self.assertEqual(
            self.colleague_client.post(
                f"/api/documents/{self.doc_id}/shares",
                json={"email": "eve@example.com", "permission": "view"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.colleague_client.delete(
                f"/api/documents/{self.doc_id}/shares/{self.bob['id']}"
            ).status_code,
            403,
        )
        self.assertEqual(
            self.colleague_client.get(f"/api/documents/{self.doc_id}/audit").status_code,
            403,
        )
        self.assertEqual(
            self.colleague_client.delete(f"/api/documents/{self.doc_id}").status_code,
            403,
        )
        # Stranger also cannot delete or share
        self.assertEqual(self.stranger_client.delete(f"/api/documents/{self.doc_id}").status_code, 403)

    def test_g5_audit_trail_complete_and_tamper_evident(self):
        self.owner_client.post(
            f"/api/documents/{self.doc_id}/shares",
            json={"email": "bob@example.com", "permission": "view"},
        )
        self.colleague_client.get(f"/api/documents/{self.doc_id}/view")
        self.colleague_client.get(f"/api/documents/{self.doc_id}/download")  # Denied -> logged
        self.owner_client.delete(f"/api/documents/{self.doc_id}/shares/{self.bob['id']}")

        audit_res = self.owner_client.get(f"/api/documents/{self.doc_id}/audit")
        self.assertEqual(audit_res.status_code, 200)
        payload = audit_res.json()
        self.assertTrue(payload["chain_verification"]["valid"])

        actions = [e["action"] for e in payload["entries"]]
        for expected in ["UPLOAD", "SHARE", "VIEW", "ACCESS_DENIED", "REVOKE"]:
            self.assertIn(expected, actions)

        # No HTTP mutation endpoints exist on audit logs
        self.assertIn(self.owner_client.delete("/api/audit").status_code, (404, 405))
        self.assertIn(self.owner_client.put("/api/audit").status_code, (404, 405))

        # Database triggers block UPDATE and DELETE on audit_logs
        db_path = os.environ["TRUSTVAULT_DB_PATH"]
        conn = sqlite3.connect(db_path)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_logs SET action = 'TAMPERED' WHERE seq = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_logs WHERE seq = 1")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
