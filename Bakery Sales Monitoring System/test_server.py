import http.cookiejar
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPCookieProcessor,
    Request,
    build_opener,
)

import server


PASSWORD = "BakeryTest!2026"


class ApiClient:
    def __init__(self, origin):
        self.origin = origin
        self.csrf = ""
        self.opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, path, method="GET", body=None, csrf=None, origin=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Origin": origin or self.origin}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if method not in {"GET", "HEAD"}:
            headers["X-CSRF-Token"] = self.csrf if csrf is None else csrf
        request = Request(self.origin + path, data=data, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            payload = response.read().decode("utf-8")
            result = (
                json.loads(payload)
                if response.headers.get_content_type() == "application/json"
                else payload
            )
            if isinstance(result, dict):
                self.csrf = result.get("csrfToken", self.csrf)
            return response.status, result, response.headers

    def bootstrap(self, username="owner"):
        status, result, _ = self.request(
            "/api/setup",
            method="POST",
            body={
                "setupToken": self.setup_token,
                "username": username,
                "password": PASSWORD,
            },
        )
        self.assert_status(status, 201, result)
        return result["user"]

    @staticmethod
    def assert_status(actual, expected, body):
        if actual != expected:
            raise AssertionError(f"Expected HTTP {expected}, got {actual}: {body}")


class BakeryApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.origin = f"http://127.0.0.1:{port}"
        self.database_path = Path(self.temp_dir.name) / "bakery.sqlite3"
        application = server.BakeryApplication(
            self.database_path,
            self.origin,
            cookie_secure=False,
        )
        self.httpd = server.BakeryHTTPServer(("127.0.0.1", port), application)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.owner = ApiClient(self.origin)
        self.owner.setup_token = (Path(self.temp_dir.name) / "setup-token.txt").read_text(
            encoding="utf-8"
        ).strip()
        status, result, _ = self.owner.request("/api/session")
        self.assertEqual(status, 200)
        self.assertTrue(result["needsSetup"])

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        self.temp_dir.cleanup()

    def test_staff_cannot_approve_admin_or_restore_backup(self):
        self.owner.bootstrap()
        staff = ApiClient(self.origin)
        status, _, _ = staff.request("/api/session")
        self.assertEqual(status, 200)
        status, result, _ = staff.request(
            "/api/register",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD, "role": "staff"},
        )
        self.assertEqual(status, 201, result)
        self.assertEqual(result["status"], "pending")
        status, result, _ = staff.request(
            "/api/login",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD},
        )
        self.assertEqual(status, 403, result)

        status, result, _ = self.owner.request("/api/admin/requests")
        self.assertEqual(status, 200)
        self.assertEqual(result["requests"][0]["role"], "staff")
        pending_id = result["requests"][0]["id"]
        status, result, _ = self.owner.request(
            f"/api/admin/requests/{pending_id}/approve",
            method="POST",
            body={},
        )
        self.assertEqual(status, 200, result)
        status, result, _ = staff.request(
            "/api/login",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD},
        )
        self.assertEqual(status, 200, result)

        status, result, _ = staff.request("/api/admin/requests")
        self.assertEqual(status, 403, result)
        status, result, _ = staff.request(
            "/api/backup",
            method="PUT",
            body={"products": [], "sales": []},
        )
        self.assertEqual(status, 403, result)

    def test_registration_approval_product_sale_and_session_enforcement(self):
        self.owner.bootstrap()
        _, pending_admin, _ = self.owner.request(
            "/api/register",
            method="POST",
            body={"username": "admin-two", "password": PASSWORD, "role": "admin"},
        )
        self.assertEqual(pending_admin["status"], "pending")

        admin_applicant = ApiClient(self.origin)
        admin_applicant.request("/api/session")
        status, result, _ = admin_applicant.request(
            "/api/login",
            method="POST",
            body={"username": "admin-two", "password": PASSWORD},
        )
        self.assertEqual(status, 403, result)

        staff_applicant = ApiClient(self.origin)
        staff_applicant.request("/api/session")
        status, pending_staff, _ = staff_applicant.request(
            "/api/register",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD, "role": "staff"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(pending_staff["status"], "pending")
        status, result, _ = staff_applicant.request(
            "/api/login",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD},
        )
        self.assertEqual(status, 403, result)

        status, result, _ = self.owner.request("/api/admin/requests")
        self.assertEqual(status, 200)
        pending_by_role = {request["role"]: request for request in result["requests"]}
        self.assertEqual(set(pending_by_role), {"admin", "staff"})
        for request in result["requests"]:
            status, result, _ = self.owner.request(
                f"/api/admin/requests/{request['id']}/approve",
                method="POST",
                body={},
            )
            self.assertEqual(status, 200, result)

        status, result, _ = staff_applicant.request(
            "/api/login",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD},
        )
        self.assertEqual(status, 200, result)
        staff = staff_applicant
        status, result, _ = staff.request(
            "/api/products",
            method="POST",
            body={"name": "Sourdough", "category": "Bread", "price": 4.25, "stock": 5},
            csrf="not-the-csrf-token",
        )
        self.assertEqual(status, 403, result)
        status, result, _ = staff.request(
            "/api/products",
            method="POST",
            body={"name": "Sourdough", "category": "Bread", "price": 4.25, "stock": 5},
        )
        self.assertEqual(status, 201, result)
        product_id = result["product"]["id"]

        status, result, _ = staff.request(
            "/api/sales",
            method="POST",
            body={"lines": [{"productId": product_id, "quantity": 2}]},
        )
        self.assertEqual(status, 201, result)
        self.assertEqual(result["sale"]["total"], 8.5)
        self.assertEqual(result["sale"]["units"], 2)

        status, result, _ = staff.request(
            "/api/sales",
            method="POST",
            body={"lines": [{"productId": product_id, "quantity": 5}]},
        )
        self.assertEqual(status, 409, result)
        status, result, _ = staff.request("/api/products")
        self.assertEqual(result["records"][0]["stock"], 3)

        status, result, _ = admin_applicant.request(
            "/api/login",
            method="POST",
            body={"username": "admin-two", "password": PASSWORD},
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["user"]["role"], "admin")

        status, result, _ = admin_applicant.request("/api/logout", method="POST", body={})
        self.assertEqual(status, 200, result)
        status, result, _ = admin_applicant.request("/api/products")
        self.assertEqual(status, 401, result)

    def test_origin_guard_password_policy_and_login_lockout(self):
        self.owner.request("/api/session")
        status, result, _ = self.owner.request(
            "/api/setup",
            method="POST",
            body={
                "setupToken": self.owner.setup_token,
                "username": "owner",
                "password": "short",
            },
        )
        self.assertEqual(status, 400, result)

        status, result, _ = self.owner.request(
            "/api/register",
            method="POST",
            body={"username": "staff-one", "password": PASSWORD, "role": "staff"},
            origin="https://attacker.invalid",
        )
        self.assertEqual(status, 403, result)

        self.owner.bootstrap()
        status, result, _ = self.owner.request(
            "/api/setup",
            method="POST",
            body={"username": "second-owner", "password": PASSWORD},
        )
        self.assertEqual(status, 409, result)

        for attempt in range(5):
            status, _, _ = self.owner.request(
                "/api/login",
                method="POST",
                body={"username": "owner", "password": "wrong-password"},
            )
        self.assertEqual(status, 429)
        status, result, _ = self.owner.request(
            "/api/login",
            method="POST",
            body={"username": "owner", "password": PASSWORD},
        )
        self.assertEqual(status, 429, result)

    def test_owner_setup_requires_and_consumes_one_time_token(self):
        status, result, _ = self.owner.request(
            "/api/setup",
            method="POST",
            body={
                "setupToken": "incorrect-token",
                "username": "owner",
                "password": PASSWORD,
            },
        )
        self.assertEqual(status, 403, result)
        token_path = Path(self.temp_dir.name) / "setup-token.txt"
        self.assertTrue(token_path.exists())

        self.owner.bootstrap()
        self.assertFalse(token_path.exists())

    def test_server_restart_requires_sign_in_again(self):
        self.owner.bootstrap()

        server.BakeryApplication(
            self.database_path,
            self.origin,
            cookie_secure=False,
        )

        status, result, _ = self.owner.request("/api/session")
        self.assertEqual(status, 200)
        self.assertIsNone(result["user"])
        self.assertFalse(result["needsSetup"])

        status, result, _ = self.owner.request("/api/products")
        self.assertEqual(status, 401, result)

        status, result, _ = self.owner.request(
            "/api/login",
            method="POST",
            body={"username": "owner", "password": PASSWORD},
        )
        self.assertEqual(status, 200, result)

    def test_server_sets_security_headers_and_requires_session_for_data(self):
        status, _, headers = self.owner.request("/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("style-src 'self'", headers["Content-Security-Policy"])
        self.assertNotIn("'unsafe-inline'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        status, result, _ = self.owner.request("/api/sales")
        self.assertEqual(status, 401, result)


if __name__ == "__main__":
    unittest.main()
