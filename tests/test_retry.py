"""One retry for a busy or slow service (429, 5xx, timeouts), on the lookups that are allowed it.

No network: urlopen is replaced by a scripted fake, and waiting is replaced by a recorder."""
import ast
import inspect
import socket
import time
import unittest
import urllib.error

from helpers import FakeResponse, FivetTestCase, http_error, main

URL = "http://api.example.test/v1/thing"
OK = {"answer": 1}


def script(*steps):
    """Each step is one attempt: an HTTP status number, 'timeout', 'urltimeout', 'refused', or a dict (success)."""
    steps = list(steps)

    def handler(url, n, timeout):
        step = steps[n - 1] if n - 1 < len(steps) else steps[-1]
        if isinstance(step, dict):
            return FakeResponse(step)
        if isinstance(step, tuple):          # (status, retry_after)
            raise http_error(step[0], retry_after=step[1])
        if step == "timeout":
            raise socket.timeout("timed out")
        if step == "urltimeout":
            raise urllib.error.URLError(socket.timeout("timed out"))
        if step == "refused":
            raise urllib.error.URLError(ConnectionRefusedError("refused"))
        raise http_error(step)
    return handler


class RetryRules(FivetTestCase):
    def setUp(self):
        super().setUp()
        self.record_sleeps()

    def get(self, *steps, retry=True, timeout=10, **kw):
        self.fake_urlopen(script(*steps))
        return main.http_get_json(URL, timeout=timeout, retry=retry, **kw)

    def test_a_busy_server_is_tried_once_more_and_the_answer_is_used(self):
        for status in (429, 500, 502, 503, 504):
            with self.subTest(status=status):
                self.assertEqual(OK, self.get(status, OK))
                self.assertEqual(2, len(self.requests))
                self.assertEqual([main.RETRY_WAIT_SECONDS], self.sleeps)
                self.sleeps.clear()

    def test_a_timeout_is_tried_once_more(self):
        for kind in ("timeout", "urltimeout"):
            with self.subTest(kind=kind):
                self.assertEqual(OK, self.get(kind, OK))
                self.assertEqual(2, len(self.requests))

    def test_a_real_answer_is_never_retried(self):
        for status in (400, 401, 403, 404, 410):
            with self.subTest(status=status):
                with self.assertRaises(main.HTTPFetchError) as cm:
                    self.get(status, OK)
                self.assertEqual(status, cm.exception.status)
                self.assertEqual(1, len(self.requests))
        self.assertEqual([], self.sleeps)

    def test_a_refused_connection_is_not_retried(self):
        with self.assertRaises(urllib.error.URLError):
            self.get("refused", OK)
        self.assertEqual(1, len(self.requests))

    def test_two_failures_make_exactly_two_attempts_never_three(self):
        with self.assertRaises(main.HTTPFetchError):
            self.get(503, 503, OK)
        self.assertEqual(2, len(self.requests))
        self.assertEqual(1, len(self.sleeps))

    def test_the_second_failure_is_the_one_raised(self):
        with self.assertRaises(main.HTTPFetchError) as cm:
            self.get(503, 429, OK)
        self.assertEqual(429, cm.exception.status)

    def test_retry_is_off_unless_the_lookup_asks_for_it(self):
        with self.assertRaises(main.HTTPFetchError):
            self.get(503, OK, retry=False)
        self.assertEqual(1, len(self.requests))
        self.assertEqual([], self.sleeps)

    def test_with_no_retry_argument_at_all_nothing_is_retried(self):
        """The default itself: a lookup that does not name retry=True makes one attempt."""
        self.fake_urlopen(script(503, OK))
        with self.assertRaises(main.HTTPFetchError):
            main.http_get(URL)
        self.assertEqual(1, len(self.requests))
        self.fake_urlopen(script(503, OK))
        with self.assertRaises(main.HTTPFetchError):
            main.http_get_json(URL)
        self.assertEqual(1, len(self.requests))
        self.assertEqual([], self.sleeps)
        for fn in (main.http_get, main.http_get_json):
            self.assertIs(False, inspect.signature(fn).parameters["retry"].default)

    def test_a_status_listed_as_ok_is_returned_without_a_retry(self):
        def handler(url, n, timeout):
            raise http_error(404, body='{"answer": 1}')
        self.fake_urlopen(handler)
        self.assertEqual(OK, main.http_get_json(URL, retry=True, ok_statuses=(404,)))
        self.assertEqual(1, len(self.requests))

    def test_posts_are_never_retried(self):
        self.fake_urlopen(script(503, OK))
        with self.assertRaises(main.HTTPFetchError):
            main.http_post(URL, data={"q": "x"})
        self.assertEqual(1, len(self.requests))
        self.assertNotIn("retry", inspect.signature(main.http_post).parameters)
        self.assertNotIn("retry", inspect.signature(main.fetch_public_bytes).parameters)

    def test_retry_after_is_honored_up_to_five_seconds(self):
        self.assertEqual(OK, self.get((429, 3), OK))
        self.assertEqual([3.0], self.sleeps)

    def test_a_short_retry_after_never_shortens_the_normal_wait(self):
        self.assertEqual(OK, self.get((429, 1), OK))
        self.assertEqual([main.RETRY_WAIT_SECONDS], self.sleeps)

    def test_a_long_retry_after_means_no_retry(self):
        with self.assertRaises(main.HTTPFetchError):
            self.get((429, 60), OK)
        self.assertEqual(1, len(self.requests))
        self.assertEqual([], self.sleeps)

    def test_a_retry_after_that_is_a_date_uses_the_normal_wait(self):
        self.assertEqual(OK, self.get((503, "Wed, 21 Oct 2026 07:28:00 GMT"), OK))
        self.assertEqual([main.RETRY_WAIT_SECONDS], self.sleeps)


class RetryAndTheTimeLimit(FivetTestCase):
    def setUp(self):
        super().setUp()
        self.record_sleeps()
        main.jobs["job_retry"] = {"deadline": None}
        main.ledger_context("job_retry", "mod")
        self.addCleanup(lambda: main.jobs.pop("job_retry", None))
        self.addCleanup(lambda: setattr(main._ctx, "key", None))

    def run_with_left(self, seconds_left, *steps, timeout=12):
        main.jobs["job_retry"]["deadline"] = time.time() + seconds_left
        self.fake_urlopen(script(*steps))
        return main.http_get_json(URL, timeout=timeout, retry=True)

    def test_no_retry_when_the_job_is_nearly_out_of_time(self):
        with self.assertRaises(main.HTTPFetchError):
            self.run_with_left(4, 503, OK)
        self.assertEqual(1, len(self.requests))
        self.assertEqual([], self.sleeps)

    def test_a_retry_that_fits_is_made_with_the_full_timeout(self):
        self.assertEqual(OK, self.run_with_left(60, 503, OK))
        self.assertEqual([12, 12], [r["timeout"] for r in self.requests])

    def test_the_second_attempt_timeout_is_cut_to_what_is_left(self):
        # 10 s left, 2 s wait, 2 s kept for the report: the second attempt may use 6 s, not 12.
        self.assertEqual(OK, self.run_with_left(10, "timeout", OK))
        self.assertEqual(12, self.requests[0]["timeout"])
        self.assertLessEqual(self.requests[1]["timeout"], 6.01)
        self.assertGreaterEqual(self.requests[1]["timeout"], main.RETRY_MIN_ATTEMPT_SECONDS)

    def test_a_retry_never_ends_after_the_deadline(self):
        for left in (5, 7.5, 9, 14, 40):
            with self.subTest(left=left):
                main.jobs["job_retry"]["deadline"] = time.time() + left
                self.fake_urlopen(script("timeout", "timeout"))
                try:
                    main.http_get_json(URL, timeout=12, retry=True)
                except Exception:
                    pass
                # the wait plus the second attempt's timeout must fit in the time left, with the report's reserve
                after_first = sum(self.sleeps) + (self.requests[1]["timeout"] if len(self.requests) > 1 else 0)
                self.sleeps.clear()
                self.assertLessEqual(after_first, left - main.RETRY_RESERVE_SECONDS + 0.01)

    def test_outside_a_job_there_is_no_deadline_to_respect(self):
        main._ctx.key = None
        self.fake_urlopen(script(503, OK))
        self.assertEqual(OK, main.http_get_json(URL, timeout=10, retry=True))


class ReportSaysSecondAttempt(FivetTestCase):
    """The per-source record the page turns into 'answered on a second attempt'."""

    def setUp(self):
        super().setUp()
        self.record_sleeps()
        main.ledger_context("job_led", "mod_led")
        self.addCleanup(lambda: main._ledger.pop(("job_led", "mod_led"), None))
        self.addCleanup(lambda: setattr(main._ctx, "key", None))

    def summary(self):
        return main.module_source_summary("job_led", "mod_led")

    def test_a_retried_success_is_recorded_and_still_reads_as_live_data(self):
        self.fake_urlopen(script(503, OK))
        main.http_get_json(URL, retry=True)
        sources, status = self.summary()
        self.assertEqual("live", status)
        s = sources[0]
        self.assertEqual(("live", 1, 0, 1, "HTTP 503"), (s["state"], s["ok"], s["failed"], s["retried"], s["retry_why"]))

    def test_a_retried_failure_is_recorded_and_still_reads_as_unavailable(self):
        self.fake_urlopen(script(503, "timeout"))
        with self.assertRaises(socket.timeout):
            main.http_get_json(URL, retry=True)
        sources, status = self.summary()
        self.assertEqual("unavailable", status)
        s = sources[0]
        self.assertEqual(("unavailable", 1, 1, "HTTP 503"), (s["state"], s["failed"], s["retried"], s["retry_why"]))
        self.assertEqual("timed out", s["why"])

    def test_a_lookup_that_needed_no_retry_says_nothing_about_one(self):
        self.fake_urlopen(script(OK))
        main.http_get_json(URL, retry=True)
        s = self.summary()[0][0]
        self.assertEqual(0, s["retried"])

    def test_the_failure_notice_a_module_prints_is_unchanged(self):
        lines = []
        main.source_unavailable(lines, "Example", main.HTTPFetchError(503))
        self.assertIn("NOT a negative result", " ".join(lines))


class WhichLookupsMayRetry(unittest.TestCase):
    """Reads main.py itself, so a new or keyed lookup cannot start retrying by accident."""

    ALLOWED = {"doh_query", "rdap_lookup", "geoip_lookup", "nhtsa_decode_vin", "_sherlock_site_lists",
               "nppes_lookup", "module_social_media", "module_breach_leak", "module_business"}

    @classmethod
    def setUpClass(cls):
        with open(main.__file__, encoding="utf-8") as f:
            cls.tree = ast.parse(f.read())
        cls.calls = []                       # (outermost function, call name, retry is True, call text)

        class V(ast.NodeVisitor):
            def __init__(s):
                s.stack = []

            def visit_FunctionDef(s, n):
                s.stack.append(n.name)
                s.generic_visit(n)
                s.stack.pop()

            def visit_Call(s, n):
                name = n.func.id if isinstance(n.func, ast.Name) else None
                if name in ("http_get", "http_get_json", "http_post", "fetch_public_bytes"):
                    on = any(k.arg == "retry" and isinstance(k.value, ast.Constant) and k.value.value is True
                             for k in n.keywords)
                    cls.calls.append((s.stack[0] if s.stack else "", name, on, ast.unparse(n)))
                s.generic_visit(n)
        V().visit(cls.tree)

    def test_only_the_listed_lookups_retry(self):
        got = {fn for fn, name, on, text in self.calls if on}
        self.assertEqual(self.ALLOWED, got)

    def test_a_lookup_that_sends_a_key_never_retries(self):
        for fn, name, on, text in self.calls:
            if "key" in text.lower():
                self.assertFalse(on, f"{fn} sends a key and must not retry")

    def test_the_named_keyed_lookups_make_one_attempt(self):
        for fn in ("module_shodan", "module_virustotal", "module_whois", "module_phone"):
            mine = [c for c in self.calls if c[0] == fn]
            self.assertTrue(mine, fn)
            self.assertFalse(any(c[2] for c in mine), fn)

    def test_every_call_inside_the_plain_lookups_retries_not_just_one_of_them(self):
        for fn in ("doh_query", "rdap_lookup", "geoip_lookup", "nhtsa_decode_vin", "nppes_lookup"):
            mine = [c for c in self.calls if c[0] == fn]
            self.assertTrue(mine, fn)
            for c in mine:
                self.assertTrue(c[2], f"{fn}: {c[3][:70]} does not retry")

    def test_a_negative_retry_after_is_ignored(self):
        self.assertIsNone(main._parse_retry_after("-3"))
        self.assertEqual(0.0, main._parse_retry_after("0"))
        self.assertEqual(3.0, main._parse_retry_after("3"))

    def test_posts_and_the_photo_download_never_retry(self):
        for fn, name, on, text in self.calls:
            if name in ("http_post", "fetch_public_bytes"):
                self.assertFalse(on, fn)


if __name__ == "__main__":
    unittest.main()
