"""Login: account lockout, per-address limit, spoofing, tokens."""
import os
import unittest
from unittest import mock

from helpers import FivetTestCase, main, VISITOR_A, VISITOR_B, FAKE_SPOOF

GOOD = {"username": "alice", "password": "alice-test-password"}


class LoginLimits(FivetTestCase):
    def login(self, user="alice", pw="alice-test-password", ip=VISITOR_A, extra=None):
        headers = {"CF-Connecting-IP": ip}
        headers.update(extra or {})
        return self.client.post("/api/auth/login", json={"username": user, "password": pw}, headers=headers)

    def test_good_login_returns_a_token_that_verifies(self):
        r = self.login()
        self.assertEqual(200, r.status_code)
        body = r.get_json()
        self.assertTrue(body["success"])
        self.assertEqual("user", body["role"])
        self.assertIsNotNone(main.verify_session_token(body["token"]))
        self.assertEqual(["LOGIN_SUCCESS"], self.actions())

    def test_wrong_password_and_unknown_user_look_the_same(self):
        a = self.login(pw="wrong-guess")
        b = self.login(user="nobody-here", pw="wrong-guess")
        self.assertEqual((401, 401), (a.status_code, b.status_code))
        self.assertEqual(a.get_json(), b.get_json())

    def test_passwords_never_reach_the_audit_log(self):
        self.login(pw="a-wrong-secret-guess")
        self.login()
        text = self.audit_text()
        self.assertNotIn("a-wrong-secret-guess", text)
        self.assertNotIn("alice-test-password", text)

    def test_account_locks_after_the_maximum_failures_even_for_the_right_password(self):
        for i in range(main.LOGIN_MAX_ATTEMPTS):
            self.assertEqual(401, self.login(pw="bad", ip=f"8.8.4.{i + 1}").status_code)
        r = self.login(ip="8.8.8.200")
        self.assertEqual(429, r.status_code)
        self.assertIn("Account locked", r.get_json()["error"])
        self.assertIn("LOGIN_BLOCKED", self.actions())

    def test_lockout_ends_after_the_lockout_time(self):
        for i in range(main.LOGIN_MAX_ATTEMPTS):
            self.login(pw="bad", ip=f"8.8.4.{i + 1}")
        later = main.time.time() + main.LOGIN_LOCKOUT_SECONDS + 5
        with mock.patch("main.time.time", return_value=later):
            self.assertEqual(200, self.login(ip="8.8.8.201").status_code)

    def test_good_login_resets_the_failure_count(self):
        for i in range(main.LOGIN_MAX_ATTEMPTS - 1):
            self.login(pw="bad", ip=f"8.8.4.{i + 1}")
        self.assertEqual(200, self.login(ip="8.8.8.202").status_code)
        for i in range(main.LOGIN_MAX_ATTEMPTS - 1):
            self.assertEqual(401, self.login(pw="bad", ip=f"8.8.5.{i + 1}").status_code)

    def test_user_names_are_not_case_sensitive(self):
        self.assertEqual(200, self.login(user="ALICE").status_code)

    def test_a_failed_login_is_audited_and_never_holds_the_password(self):
        self.login(pw="a-wrong-secret-guess")
        self.assertEqual(["LOGIN_FAILED"], self.actions())
        self.assertNotIn("a-wrong-secret-guess", self.audit_text())

    def test_after_a_lockout_ends_the_account_starts_again_from_zero(self):
        for i in range(main.LOGIN_MAX_ATTEMPTS):
            self.login(pw="bad", ip=f"8.8.4.{i + 1}")
        later = main.time.time() + main.LOGIN_LOCKOUT_SECONDS + 5
        with mock.patch("main.time.time", return_value=later):
            for i in range(main.LOGIN_MAX_ATTEMPTS - 1):
                self.assertEqual(401, self.login(pw="bad", ip=f"8.8.6.{i + 1}").status_code)   # not locked again at once
            self.assertEqual(200, self.login(ip="8.8.8.203").status_code)

    def fill_address(self, ip, extra=None):
        for i in range(main.LOGIN_MAX_PER_IP):
            self.assertEqual(401, self.login(user=f"nobody{i}", pw="bad", ip=ip, extra=extra).status_code)

    def test_one_address_is_blocked_after_the_per_address_limit_even_with_a_right_password(self):
        self.fill_address(VISITOR_A)
        r = self.login(ip=VISITOR_A)
        self.assertEqual(429, r.status_code)
        self.assertIn("from this address", r.get_json()["error"])

    def test_another_address_is_not_affected(self):
        self.fill_address(VISITOR_A)
        self.assertEqual(200, self.login(ip=VISITOR_B).status_code)

    def test_changing_the_forwarded_list_does_not_dodge_the_limit(self):
        self.fill_address(VISITOR_A)
        for i in range(3):
            r = self.client.post("/api/auth/login", json=GOOD,
                                 headers={"X-Forwarded-For": f"9.9.9.{i + 1}, {VISITOR_A}"})
            self.assertEqual(429, r.status_code)
        r = self.client.post("/api/auth/login", json=GOOD,
                             headers={"CF-Connecting-IP": VISITOR_A, "X-Forwarded-For": f"{FAKE_SPOOF}, {VISITOR_B}"})
        self.assertEqual(429, r.status_code)

    def test_per_address_block_ends_after_the_window(self):
        self.fill_address(VISITOR_A)
        later = main.time.time() + main.LOGIN_IP_WINDOW + 5
        with mock.patch("main.time.time", return_value=later):
            self.assertEqual(200, self.login(ip=VISITOR_A).status_code)

    def test_shared_counter_regression(self):
        """Before the address fix every visitor looked like one internal address and shared one budget."""
        self.fill_address(VISITOR_A)
        self.assertEqual(200, self.login(ip=VISITOR_B).status_code)
        self.assertNotIn("10.", " ".join(str(e.get("ip")) for e in self.audit))


class Tokens(FivetTestCase):
    def test_tampered_and_garbage_tokens_are_rejected(self):
        tok = main.make_token("alice", "user", "Alice Tester")
        payload, _, sig = tok.partition(".")
        for bad in ("", "garbage", "a.b", payload + ".AAAA", payload[:-2] + "xx." + sig, tok + "x"):
            self.assertIsNone(main.verify_session_token(bad), bad)

    def test_expired_token_is_rejected(self):
        old = int(main.time.time()) - main.TOKEN_TTL_SECONDS - 60
        self.assertIsNone(main.verify_session_token(main.make_token("alice", "user", "Alice Tester", issued_at=old)))

    def test_token_for_a_removed_user_stops_working(self):
        tok = main.make_token("alice", "user", "Alice Tester")
        self.assertIsNotNone(main.verify_session_token(tok))
        env = {k: v for k, v in os.environ.items() if k != "USER_ALICE"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertIsNone(main.verify_session_token(tok))

    def test_role_comes_from_current_settings_not_from_the_token(self):
        tok = main.make_token("alice", "admin", "Fake Admin")   # a token that claims to be admin
        self.assertEqual("user", main.verify_session_token(tok)["role"])

    def test_audit_viewer_is_admin_only(self):
        user_tok = main.make_token("alice", "user", "Alice Tester")
        admin_tok = main.make_token("admina", "admin", "Admin Tester")
        self.assertEqual(403, self.client.post("/api/auth/audit", json={"token": user_tok}).status_code)
        self.assertEqual(403, self.client.post("/api/auth/audit", json={"token": "bad"}).status_code)
        with mock.patch.object(main, "load_audit_log_ex", return_value=([], "file", "")):
            self.assertEqual(200, self.client.post("/api/auth/audit", json={"token": admin_tok}).status_code)

    def test_investigate_requires_login(self):
        r = self.client.post("/api/investigate", json={"token": "bad", "target": "Testa Fakename"})
        self.assertEqual(401, r.status_code)


if __name__ == "__main__":
    unittest.main()
