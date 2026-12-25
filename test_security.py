import os
import secrets
import sqlite3
import tempfile
import unittest

from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

with patch.dict(
    os.environ,
    LOCALAPPDATA=os.environ.get(
        "LOCALAPPDATA", tempfile.gettempdir()
    )
):
    import auth
    import audit_logger as audit


BASE = "http://127.0.0.1:8002"
USERS = "/api/admin/users"
LOG = "/api/admin/audit"


class SecurityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.salt = secrets.token_bytes(16)
        cls.hashed = auth.digest(cls.password, cls.salt)

    def setUp(self):

        # Temporary databases for isolated testing

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)

        root = Path(folder.name)

        for module, field, file in [
            (auth, "DB", "users.db"),
            (audit, "AUDIT", "audit.db"),
        ]:
            override = patch.object(
                module, field, root / file
            )

            override.start()
            self.addCleanup(override.stop)

        app = FastAPI()

        auth.install_auth(app)
        audit.install_audit(app)

        # Create temporary test accounts

        with closing(sqlite3.connect(auth.DB)) as db, db:

            db.executemany(
                """
                INSERT INTO users(name,role,salt,hash)
                VALUES (?,?,?,?)
                """,
                [
                    (role, role, self.salt, self.hashed)
                    for role in ("admin", "manager", "analyst")
                ]
            )

        self.client = TestClient(
            app,
            base_url=BASE,
            headers={"Origin": BASE}
        )

        self.addCleanup(self.client.close)

    def login(self, name="admin", expected=200, password=None):

        response = self.client.post(
            "/session",
            json={
                "username": name,
                "password": (
                    self.password
                    if password is None
                    else password
                )
            }
        )

        self.assertEqual(response.status_code, expected)

        return response

    def update(
        self,
        name="analyst",
        enabled=False,
        version=0,
        role="analyst"
    ):

        return self.client.put(
            USERS,
            json={
                "username": name,
                "role": role,
                "enabled": enabled,
                "version": version
            }
        ).status_code

    # Test 1: Unauthenticated access

    def test_signed_out(self):

        for path in ("/api/me", USERS, LOG):

            self.assertEqual(
                self.client.get(path).status_code,
                401
            )

    # Test 2: Invalid request origin

    def test_origin(self):

        response = self.client.post(
            "/session",
            headers={"Origin": "https://example.org"}
        )

        self.assertEqual(response.status_code, 403)

    # Test 3: Login and session cookies

    def test_session(self):

        response = self.login(" Analyst ")

        cookie = response.headers["set-cookie"].lower()

        for value in (
            "httponly",
            "samesite=strict",
            "max-age=1800"
        ):
            self.assertIn(value, cookie)

        me = self.client.get("/api/me")

        self.assertEqual(
            me.json(),
            {
                "username": "analyst",
                "role": "analyst"
            }
        )

        self.assertEqual(
            me.headers["cache-control"],
            "no-store"
        )

    # Test 4: Logout

    def test_logout(self):

        self.login()

        self.assertEqual(
            self.client.post("/logout").status_code,
            200
        )

        self.assertNotIn(
            "sx_8002",
            self.client.cookies
        )

        self.assertEqual(
            self.client.get("/api/me").status_code,
            401
        )

    # Test 5: Expired sessions

    def test_expiry(self):

        with patch.object(auth, "time") as clock:

            clock.time.return_value = 1000

            self.login()

        self.assertIn(
            "sx_8002",
            self.client.cookies
        )

        self.assertEqual(
            self.client.get("/api/me").status_code,
            401
        )

    # Test 6: Role-based access control

    def test_restricted_roles(self):

        for role in ("analyst", "manager"):

            with self.subTest(role=role):

                self.login(role)

                for path in (USERS, LOG):

                    self.assertEqual(
                        self.client.get(path).status_code,
                        403
                    )

                self.assertEqual(
                    self.update("admin"),
                    403
                )

                response = self.client.post(
                    USERS,
                    json={
                        "username": "new",
                        "role": "analyst",
                        "password": self.password
                    }
                )

                self.assertEqual(
                    response.status_code,
                    403
                )

    # Test 7: Administrator user creation

    def test_admin_create(self):

        self.login()

        data = {
            "username": "trainee",
            "role": "analyst",
            "password": self.password
        }

        self.assertEqual(
            self.client.post(USERS, json=data).status_code,
            201
        )

        rows = self.client.get(USERS).json()

        self.assertIn(
            "trainee",
            [row["username"] for row in rows]
        )

        for row in rows:

            self.assertEqual(
                set(row),
                {"username", "enabled", "role", "version"}
            )

    # Test 8: Prevent administrator self-modification

    def test_self_change(self):

        self.login()

        self.assertEqual(
            self.update("admin"),
            403
        )

    # Test 9: Prevent conflicting account updates

    def test_stale_update(self):

        self.login()

        self.assertEqual(self.update(), 200)

        self.assertEqual(
            self.update(enabled=True),
            409
        )

        self.assertIsNone(auth.lookup("analyst"))

    # Test 10: Disabled account restrictions

    def test_disabled_account(self):

        self.login()

        self.assertEqual(self.update(), 200)

        self.client.cookies.clear()

        self.login("analyst", 401)

        self.assertEqual(
            self.client.get("/api/me").status_code,
            401
        )

    # Test 11: Session invalidation after role change

    def test_role_change_ends_session(self):

        self.login("analyst")

        old = self.client.cookies["sx_8002"]

        self.login()

        self.assertEqual(
            self.update(enabled=True, role="manager"),
            200
        )

        self.client.cookies.clear()

        self.client.cookies.set("sx_8002", old)

        self.assertEqual(
            self.client.get("/api/me").status_code,
            401
        )

    # Test 12: Audit logging and password privacy

    def test_audit(self):

        self.login("analyst", 401, "wrong-test-password")

        self.login("analyst")

        self.assertEqual(
            self.client.get(USERS).status_code,
            403
        )

        self.client.post("/logout")

        self.login()

        response = self.client.get(LOG)

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(self.password, response.text)

        self.assertNotIn(
            "wrong-test-password",
            response.text
        )

        rows = [
            (e["actor"], e["action"], e["status"])
            for e in response.json()
        ]

        self.assertIn(("Anonymous", "Login", 401), rows)
        self.assertIn(("analyst", "List users", 403), rows)
        self.assertIn(("analyst", "Logout", 200), rows)
        self.assertIn(("admin", "Login", 200), rows)
        
    def test_logout_revokes_only_one_session(self):
        self.login()

        first = self.client.cookies["sx_8002"]

        self.login()

        second = self.client.cookies["sx_8002"]

        self.assertNotEqual(first, second)

        self.assertEqual(
            self.client.post("/logout").status_code,
            200
        )

        for cookie, status in [
            (second, 401),
            (first, 200)
        ]:

            self.client.cookies.clear()

            self.client.cookies.set(
                "sx_8002", cookie
            )

            self.assertEqual(
                self.client.get("/api/me").status_code,
                status
            )

    def test_limit_and_recovery(self):

        with patch.object(auth, "time") as clock:

            clock.time.return_value = 2000

            with patch.object(
                auth,
                "digest",
                return_value=b"wrong"
            ) as digest:

                for _ in range(5):
                    self.login("analyst", 401, "bad")

                response = self.login(" Analyst ", 429)

                self.assertEqual(
                    response.headers["Retry-After"],
                    "60"
                )

                self.assertEqual(digest.call_count, 5)

            clock.time.return_value = 2060

            self.login("analyst")

        self.login()

        self.assertIn(
            429,
            [
                event["status"]
                for event in self.client.get(LOG).json()
            ]
        )

    def test_shared_limit(self):

        for i in range(20):

            self.assertEqual(
                auth.reserve(str(i))[1],
                0
            )

        self.login("admin", 429)


if __name__ == "__main__":
    unittest.main()