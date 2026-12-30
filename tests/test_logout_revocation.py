"""Logout ends the session on the server: the token is refused from then on."""
import hashlib
import hmac
import json
import re
import unittest
from unittest import mock

from helpers import FivetTestCase, main, VISITOR_A

PW = {"alice": "alice-test-password", "bob": "bob-test-password"}


class LogoutRevocation(FivetTestCase):
    def setUp(self):
        super().setUp()
        main._revoked.clear()
        self.addCleanup(main._revoked.clear)

    def login(self, user="alice"):
        r = self.client.post("/api/auth/login", json={"username": user, "password": PW[user]},
                             headers={"CF-Connecting-IP": VISITOR_A})
        self.assertEqual(200, r.status_code)
        return r.get_json()["token"]

    def logout(self, token):
        return self.client.post("/api/auth/logout", json={"token": token})

    def verify(self, token):
        return self.client.post("/api/auth/verify", json={"token": token}).status_code

    # ── the core promise ─────────────────────────────────────────────────────
    def test_a_token_works_until_logout_and_is_refused_after(self):
        tok = self.login()
        self.assertEqual(200, self.verify(tok))
        r = self.logout(tok)
        self.assertEqual(200, r.status_code)
        self.assertTrue(r.get_json()["revoked"])
        self.assertEqual(401, self.verify(tok))
        self.assertIsNone(main.verify_session_token(tok))

    def test_a_revoked_token_is_refused_by_every_endpoint(self):
        tok = self.login()
        self.logout(tok)
        post = lambda path, **extra: self.client.post(path, json=dict({"token": tok}, **extra)).status_code
        self.assertEqual(401, post("/api/investigate", target="Testa Fakename", type="PERSON"))
        self.assertEqual(401, post("/api/stream-ticket", job_id="job_x"))
        self.assertEqual(401, post("/api/audit/event", action="EXPORT_TXT"))
        self.assertEqual(403, post("/api/auth/audit"))
        r = self.client.post("/api/photo/exif", data={"token": tok}, content_type="multipart/form-data")
        self.assertEqual(401, r.status_code)

    def test_logging_out_one_user_does_not_log_out_another(self):
        alice, bob = self.login("alice"), self.login("bob")
        self.logout(alice)
        self.assertEqual(401, self.verify(alice))
        self.assertEqual(200, self.verify(bob))

    def test_logging_out_one_session_does_not_end_the_same_users_other_session(self):
        first, second = self.login("alice"), self.login("alice")      # two tabs or two computers
        self.assertNotEqual(first, second)
        self.logout(first)
        self.assertEqual(401, self.verify(first))
        self.assertEqual(200, self.verify(second))

    def test_two_logins_in_the_same_second_get_different_tokens(self):
        with mock.patch("main.time.time", return_value=1_800_000_000.0):
            a = main.make_token("alice", "user", "Alice Tester")
            b = main.make_token("alice", "user", "Alice Tester")
        self.assertNotEqual(a, b)

    def test_logging_in_again_after_logout_gives_a_working_token(self):
        self.logout(self.login())
        self.assertEqual(200, self.verify(self.login()))

    def test_a_token_issued_before_this_update_can_still_be_revoked(self):
        """Old tokens have no random id; they are revoked by their fingerprint all the same."""
        payload = main._b64u_encode(json.dumps({"u": "alice", "r": "user", "n": "Alice Tester",
                                                "iat": int(main.time.time())}, separators=(",", ":")).encode())
        sig = main._b64u_encode(hmac.new(main._SECRET_KEY_BYTES, payload.encode(), hashlib.sha256).digest())
        old = payload + "." + sig
        self.assertEqual(200, self.verify(old))
        self.logout(old)
        self.assertEqual(401, self.verify(old))

    # ── edge cases ───────────────────────────────────────────────────────────
    def test_logging_out_twice_or_with_a_bad_token_is_harmless(self):
        tok = self.login()
        self.logout(tok)
        n = len(self.audit)
        again = self.logout(tok)
        self.assertEqual(200, again.status_code)
        self.assertFalse(again.get_json()["revoked"])
        junk = self.logout("garbage")
        self.assertEqual(200, junk.status_code)
        self.assertFalse(junk.get_json()["revoked"])
        self.assertEqual(n, len(self.audit))                          # no extra LOGOUT rows
        self.assertEqual(1, len(main._revoked))                       # still just the one entry

    def test_the_list_forgets_a_logout_once_the_token_would_have_expired_anyway(self):
        tok = self.login()
        self.logout(tok)
        self.assertEqual(1, len(main._revoked))
        later = main.time.time() + main.TOKEN_TTL_SECONDS + 120
        with mock.patch("main.time.time", return_value=later):
            main._revoke_session_id("0" * 32, later + 10)             # any revocation cleans out old entries
        self.assertEqual(1, len(main._revoked))
        self.assertIn("0" * 32, main._revoked)

    # ── what is written down ─────────────────────────────────────────────────
    def test_the_audit_entry_holds_a_fingerprint_never_the_token(self):
        tok = self.login()
        self.logout(tok)
        entry = [e for e in self.audit if e["action"] == "LOGOUT"][0]
        sid = re.search(r"session=([0-9a-f]{32})", entry["detail"]).group(1)
        self.assertEqual(main._session_id(tok), sid)
        self.assertNotIn(tok, self.audit_text())
        self.assertNotIn(tok.split(".")[1], self.audit_text())

    def test_health_says_whether_logouts_survive_a_restart_and_shows_no_token_data(self):
        body = self.client.get("/api/health").get_json()
        self.assertIn("session_revocation", body)
        self.assertNotRegex(json.dumps(body), r"[0-9a-f]{32}")


class RestoreAfterRestart(FivetTestCase):
    """A restart empties the in-memory list; it is rebuilt from the LOGOUT rows of the audit log."""

    def setUp(self):
        super().setUp()
        main._revoked.clear()
        self.addCleanup(main._revoked.clear)
        saved = dict(main._revocation_state)
        self.addCleanup(lambda: main._revocation_state.update(saved))

    def row(self, token, seconds_ago):
        ts = main.datetime.utcfromtimestamp(main.time.time() - seconds_ago).isoformat() + "Z"
        return {"timestamp": ts, "detail": f"User logged out | session={main._session_id(token)}"}

    def restore(self, rows=None, error=None, enabled=True):
        fake = mock.Mock(side_effect=error) if error else mock.Mock(return_value=rows)
        with mock.patch.object(main, "SUPABASE_ENABLED", enabled), mock.patch.object(main, "_supabase_request", fake):
            main._restore_revocations()
        return fake

    def test_logged_out_tokens_are_refused_again_after_a_restart(self):
        tok = main.make_token("alice", "user", "Alice Tester")
        self.assertIsNotNone(main.verify_session_token(tok))
        self.restore([self.row(tok, 600)])
        self.assertIsNone(main.verify_session_token(tok))
        self.assertIn("restored", main._revocation_state["restored"])

    def test_only_the_logged_out_token_comes_back_revoked(self):
        gone = main.make_token("alice", "user", "Alice Tester")
        kept = main.make_token("alice", "user", "Alice Tester")
        bob = main.make_token("bob", "user", "Bob Tester")
        self.restore([self.row(gone, 60)])
        self.assertIsNone(main.verify_session_token(gone))
        self.assertIsNotNone(main.verify_session_token(kept))
        self.assertIsNotNone(main.verify_session_token(bob))

    def test_the_audit_query_asks_only_for_recent_logouts(self):
        fake = self.restore([])
        self.assertEqual("audit_log", fake.call_args[0][1])
        params = fake.call_args[1]["params"]
        self.assertEqual("eq.LOGOUT", params["action"])
        self.assertTrue(params["timestamp"].startswith("gte."))

    def test_the_audit_query_looks_back_one_full_login_lifetime_plus_a_margin(self):
        params = self.restore([]).call_args[1]["params"]
        since = main.datetime.strptime(params["timestamp"][len("gte."):], "%Y-%m-%dT%H:%M:%SZ")
        back = (main.datetime.utcnow() - since).total_seconds()
        self.assertGreaterEqual(back, main.TOKEN_TTL_SECONDS)
        self.assertLessEqual(back, main.TOKEN_TTL_SECONDS + 300)

    def test_the_restore_runs_when_the_server_starts(self):
        import ast
        with open(main.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        top = [n.value.func.id for n in tree.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
               and isinstance(n.value.func, ast.Name)]
        self.assertIn("_restore_revocations", top)

    def test_rows_without_a_fingerprint_or_with_bad_times_are_ignored(self):
        self.restore([{"timestamp": "not a time", "detail": "User logged out | session=" + "a" * 32},
                      {"timestamp": "2026-12-30T10:00:00Z", "detail": "User logged out"},
                      {"timestamp": "2026-12-30T10:00:00Z", "detail": None}])
        self.assertEqual({}, dict(main._revoked))

    def test_an_old_logout_is_not_enforced_forever(self):
        tok = main.make_token("alice", "user", "Alice Tester")
        self.restore([self.row(tok, main.TOKEN_TTL_SECONDS + 3600)])
        self.assertEqual({}, dict(main._revoked))

    def test_a_failed_restore_says_so_and_does_not_crash(self):
        self.restore(error=OSError("simulated outage"))
        self.assertIn("FAILED", main._revocation_state["restored"])
        self.assertIn("not enforced", main._revocation_state["restored"])

    def test_without_supabase_the_limit_is_stated_plainly(self):
        self.restore(enabled=False)
        self.assertIn("not available", main._revocation_state["restored"])
        self.assertIn("forgotten", main._revocation_state["restored"])


if __name__ == "__main__":
    unittest.main()
