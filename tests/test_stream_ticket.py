"""Results stream: one-time tickets, and the login token never in an address."""
import contextlib
import io
import os
import re
import unittest
from unittest import mock

from helpers import FivetTestCase, main

JOB_A = "job_ticket_test_A"
JOB_B = "job_ticket_test_B"


def add_job(job_id, owner, n_events=3):
    main.new_job(job_id, owner=owner)
    job = main.jobs[job_id]
    for i in range(n_events):
        job["events"].append({"type": "module_done", "data": {"module": f"m{i}", "result": f"result {i}"}})
    job["events"].append({"type": "done", "data": {"message": "Complete"}})
    job["status"] = "complete"


class StreamTickets(FivetTestCase):
    def setUp(self):
        super().setUp()
        main._tickets.clear()
        main._revoked.clear()
        add_job(JOB_A, "alice")
        add_job(JOB_B, "alice")
        self.addCleanup(lambda: [main.jobs.pop(j, None) for j in (JOB_A, JOB_B)])
        self.alice = main.make_token("alice", "user", "Alice Tester")
        self.bob = main.make_token("bob", "user", "Bob Tester")
        self.admin = main.make_token("admina", "admin", "Admin Tester")

    def ticket(self, token, job=JOB_A):
        return self.client.post("/api/stream-ticket", json={"token": token, "job_id": job})

    def open_stream(self, job, ticket, last=None):
        url = f"/api/stream/{job}?ticket={ticket}" + (f"&last={last}" if last is not None else "")
        return self.client.get(url)

    # ── issuing ──────────────────────────────────────────────────────────────
    def test_issuing_needs_a_valid_login_and_a_real_job(self):
        self.assertEqual(401, self.ticket("garbage").status_code)
        self.assertEqual(401, self.ticket("").status_code)
        self.assertEqual(404, self.ticket(self.alice, "job_does_not_exist").status_code)

    def test_a_ticket_is_bound_to_the_user_who_may_read_the_job(self):
        self.assertEqual(403, self.ticket(self.bob).status_code)          # another user's job
        self.assertEqual(200, self.ticket(self.admin).status_code)        # admins may read any job
        self.assertEqual(200, self.ticket(self.alice).status_code)

    def test_tickets_are_long_random_and_different_every_time(self):
        seen = set()
        for _ in range(25):
            body = self.ticket(self.alice).get_json()
            self.assertGreaterEqual(len(body["ticket"]), 30)
            self.assertEqual(main.STREAM_TICKET_SECONDS, body["expires_in"])
            seen.add(body["ticket"])
        self.assertEqual(25, len(seen))

    # ── redeeming ────────────────────────────────────────────────────────────
    def test_a_ticket_opens_the_stream_once_and_cannot_be_reused(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        first = self.open_stream(JOB_A, t)
        self.assertEqual(200, first.status_code)
        self.assertIn('"type": "done"', first.get_data(as_text=True))
        self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_an_expired_ticket_is_refused(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        later = main.time.time() + main.STREAM_TICKET_SECONDS + 1
        with mock.patch("main.time.time", return_value=later):
            self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_a_ticket_just_inside_its_lifetime_still_works(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        sooner = main.time.time() + main.STREAM_TICKET_SECONDS - 5
        with mock.patch("main.time.time", return_value=sooner):
            self.assertEqual(200, self.open_stream(JOB_A, t).status_code)

    def test_a_ticket_for_one_job_cannot_read_another_and_is_burned_by_trying(self):
        t = self.ticket(self.alice, JOB_A).get_json()["ticket"]
        self.assertEqual(401, self.open_stream(JOB_B, t).status_code)
        self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_garbage_and_missing_tickets_are_refused(self):
        self.assertEqual(401, self.open_stream(JOB_A, "not-a-ticket").status_code)
        self.assertEqual(401, self.client.get(f"/api/stream/{JOB_A}").status_code)

    def test_a_removed_user_loses_access_at_once(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        env = {k: v for k, v in os.environ.items() if k != "USER_ALICE"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_a_ticket_does_not_work_after_its_session_is_logged_out(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        self.client.post("/api/auth/logout", json={"token": self.alice})
        self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_a_logged_out_token_cannot_ask_for_tickets(self):
        self.client.post("/api/auth/logout", json={"token": self.alice})
        self.assertEqual(401, self.ticket(self.alice).status_code)

    def test_a_revoked_session_is_refused_even_if_its_ticket_was_not_dropped(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        main._revoke_session_id(main._session_id(self.alice), main.time.time() + 1000)   # revoked without the logout route
        self.assertEqual(401, self.open_stream(JOB_A, t).status_code)

    def test_logout_removes_that_sessions_unused_tickets(self):
        self.ticket(self.alice)
        self.ticket(self.alice)
        mine = main._session_id(self.alice)
        self.assertEqual(2, len([v for v in main._tickets.values() if v["sid"] == mine]))
        self.client.post("/api/auth/logout", json={"token": self.alice})
        self.assertEqual([], [v for v in main._tickets.values() if v["sid"] == mine])

    def test_a_ticket_carries_the_role_of_the_user_not_more(self):
        ta = self.ticket(self.alice).get_json()["ticket"]
        tb = self.ticket(self.admin).get_json()["ticket"]
        self.assertEqual("user", main._redeem_ticket(ta, JOB_A)["role"])
        self.assertEqual("admin", main._redeem_ticket(tb, JOB_A)["role"])

    def test_a_bad_ticket_does_not_fall_back_to_a_valid_old_style_token(self):
        r = self.client.get(f"/api/stream/{JOB_A}?ticket=bogus&token={self.alice}")
        self.assertEqual(401, r.status_code)

    def test_only_so_many_tickets_can_be_open_at_once(self):
        with mock.patch.object(main, "MAX_TICKETS", 2):
            self.assertEqual(200, self.ticket(self.alice).status_code)
            self.assertEqual(200, self.ticket(self.alice).status_code)
            r = self.ticket(self.alice)
        self.assertEqual(503, r.status_code)

    def test_expired_tickets_are_removed_when_the_next_one_is_issued(self):
        old = self.ticket(self.alice).get_json()["ticket"]
        later = main.time.time() + main.STREAM_TICKET_SECONDS + 5
        with mock.patch("main.time.time", return_value=later):
            self.ticket(self.alice)
        self.assertNotIn(old, main._tickets)

    def test_one_users_logout_does_not_touch_anothers_tickets(self):
        t = self.ticket(self.admin).get_json()["ticket"]
        self.client.post("/api/auth/logout", json={"token": self.alice})
        self.assertEqual(200, self.open_stream(JOB_A, t).status_code)

    # ── resuming ─────────────────────────────────────────────────────────────
    def test_resuming_after_the_last_event_sends_only_later_events(self):
        t = self.ticket(self.alice).get_json()["ticket"]
        body = self.open_stream(JOB_A, t, last=1).get_data(as_text=True)
        ids = [int(i) for i in re.findall(r"^id: (\d+)$", body, re.M)]
        self.assertEqual([2, 3], ids)

    def test_a_fresh_ticket_resumes_where_the_old_one_stopped(self):
        t1 = self.ticket(self.alice).get_json()["ticket"]
        self.open_stream(JOB_A, t1, last=-1)
        t2 = self.ticket(self.alice).get_json()["ticket"]
        self.assertNotEqual(t1, t2)
        body = self.open_stream(JOB_A, t2, last=2).get_data(as_text=True)
        self.assertEqual([3], [int(i) for i in re.findall(r"^id: (\d+)$", body, re.M)])

    # ── nothing secret in logs ───────────────────────────────────────────────
    def test_neither_token_nor_ticket_reaches_the_console_or_audit_log(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            t = self.ticket(self.alice).get_json()["ticket"]
            self.open_stream(JOB_A, t)
            self.open_stream(JOB_A, t)                      # refused: reuse
        out = buf.getvalue() + self.audit_text()
        self.assertNotIn(t, out)
        self.assertNotIn(self.alice, out)

    # ── the old ?token= address, kept for now ───────────────────────────────
    def test_the_old_token_address_still_works_and_is_noted_without_the_token(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            r = self.client.get(f"/api/stream/{JOB_A}?token={self.alice}")
        self.assertEqual(200, r.status_code)
        self.assertIn("old ?token= address", buf.getvalue())
        self.assertIn("user=alice", buf.getvalue())
        self.assertNotIn(self.alice, buf.getvalue())

    def test_the_old_address_still_refuses_bad_and_foreign_tokens(self):
        self.assertEqual(401, self.client.get(f"/api/stream/{JOB_A}?token=garbage").status_code)
        self.assertEqual(403, self.client.get(f"/api/stream/{JOB_A}?token={self.bob}").status_code)

    def test_a_logged_out_token_is_refused_on_the_old_address_too(self):
        self.client.post("/api/auth/logout", json={"token": self.alice})
        self.assertEqual(401, self.client.get(f"/api/stream/{JOB_A}?token={self.alice}").status_code)


if __name__ == "__main__":
    unittest.main()
