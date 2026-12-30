"""The admin deep check: one harmless request per live source, key checks that cost no credit, rate limits, audit.

No network: every web request is answered by a scripted fake. Keys used here are made up."""
import io
import json
import os
import re
import socket
import threading
import time
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stdout
from unittest import mock

from helpers import FakeResponse, FivetTestCase, ROOT, http_error, main

KEYS = {"SHODAN_API_KEY": "FAKE-SHODAN-KEY-AAAA1111", "VT_API_KEY": "FAKE-VT-KEY-BBBB2222",
        "WHOIS_API_KEY": "FAKE-WHOIS-KEY-CCCC3333", "IPQS_API_KEY": "FAKE-IPQS-KEY-DDDD4444"}

SITES = {f"Site{i}": {"url": "https://x/{}", "errorType": "status_code"} for i in range(120)}
HTML_OK = '<a class="result__snippet">Example domains are reserved</a>'

LIVE_HOSTS = ["cloudflare-dns.com", "rdap.org", "ipwho.is", "ipapi.co", "vpic.nhtsa.dot.gov", "npiregistry.cms.hhs.gov",
              "api.duckduckgo.com", "html.duckduckgo.com", "api.xposedornot.com", "raw.githubusercontent.com"]


def good_router(overrides=None):
    """A fake internet where every source answers properly. overrides: {host-part: response-or-exception-or-callable}."""
    overrides = overrides or {}

    def handler(url, n, timeout):
        for part, val in overrides.items():
            if part in url:
                if callable(val):
                    return val(url, n, timeout)
                if isinstance(val, BaseException):
                    raise val
                return val
        if "cloudflare-dns.com" in url:
            return FakeResponse({"Answer": [{"data": "1.2.3.4"}]})
        if "rdap.org" in url:
            return FakeResponse({"objectClassName": "domain"})
        if "ipwho.is" in url:
            return FakeResponse({"success": True, "ip": "8.8.8.8"})
        if "ipapi.co" in url:
            return FakeResponse({"ip": "8.8.8.8"})
        if "vpic.nhtsa.dot.gov" in url:
            return FakeResponse({"Count": 1, "Results": [{"Make": "X"}]})
        if "npiregistry" in url:
            return FakeResponse({"result_count": 1, "results": []})
        if "api.duckduckgo.com" in url:
            return FakeResponse({"Abstract": ""})
        if "html.duckduckgo.com" in url:
            return FakeResponse(HTML_OK)
        if "xposedornot" in url:
            raise http_error(404, body='{"Error": "Not found"}')
        if "raw.githubusercontent.com" in url:
            return FakeResponse(SITES)
        if "api.shodan.io/api-info" in url:
            return FakeResponse({"plan": "dev", "query_credits": 97})
        if "virustotal.com" in url:
            return FakeResponse({"data": {"attributes": {}}})
        if "whoisxmlapi.com" in url:
            return FakeResponse({"products": []})
        raise AssertionError("unexpected request: " + url)
    return handler


class DeepCheckBase(FivetTestCase):
    def setUp(self):
        super().setUp()
        self.record_sleeps()
        p = mock.patch.dict(os.environ, {}, clear=False)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(main, "_tool_present", lambda program, package="": program in ("dig", "whois", "sherlock"))
        p.start()
        self.addCleanup(p.stop)

    def token(self, user="admina", role="admin", name="Admin Tester"):
        return main.make_token(user, role, name)

    def run_check(self, router=None, user="admina", role="admin", name="Admin Tester", expect=200, fresh=True):
        if fresh:                       # most tests are about one run: start each from a clean slate
            main._deep.update(running=False, last_run=0.0, runs=[], last_result=None)
        self.fake_urlopen(router or good_router())
        r = self.client.post("/api/admin/deep-check", json={"token": self.token(user, role, name)},
                             headers={"CF-Connecting-IP": "93.184.216.34"})
        self.assertEqual(expect, r.status_code, r.get_data(as_text=True)[:300])
        return r.get_json()

    @staticmethod
    def row(data, name):
        return next(r for r in data["results"] if r["name"] == name)

    def set_keys(self, **only):
        for var, val in KEYS.items():
            if not only or var in only:
                os.environ[var] = val


class WhoMayRunIt(DeepCheckBase):
    def post(self, token):
        self.fake_urlopen(good_router())
        return self.client.post("/api/admin/deep-check", json={"token": token})

    def test_no_token_a_bad_token_and_a_non_admin_are_refused_and_nothing_is_contacted(self):
        for label, tok in (("none", ""), ("bad", "garbage"), ("user", self.token("alice", "user", "Alice Tester"))):
            with self.subTest(label):
                r = self.post(tok)
                self.assertEqual(403, r.status_code)
                self.assertEqual([], self.requests)
        self.assertEqual([], [a for a in self.actions() if a.startswith("DEEP_CHECK")])

    def test_a_logged_out_admin_is_refused(self):
        tok = self.token()
        self.client.post("/api/auth/logout", json={"token": tok})
        self.fake_urlopen(good_router())
        r = self.client.post("/api/admin/deep-check", json={"token": tok})
        self.assertEqual(403, r.status_code)
        self.assertEqual([], self.requests)

    def test_a_missing_body_is_refused(self):
        self.fake_urlopen(good_router())
        self.assertEqual(403, self.client.post("/api/admin/deep-check").status_code)


class WhatItAsks(DeepCheckBase):
    def test_each_live_source_is_asked_exactly_once_with_no_retry(self):
        data = self.run_check()
        hosts = [re.sub(r"^https?://([^/]+).*", r"\1", r["url"]) for r in self.requests]
        self.assertEqual(sorted(LIVE_HOSTS), sorted(hosts))
        self.assertEqual([], self.sleeps)
        live = [r for r in data["results"] if r["group"] == "live"]
        self.assertEqual(10, len(live))
        self.assertTrue(all(r["result"] == "ANSWERED" for r in live), live)
        self.assertTrue(all(isinstance(r["ms"], int) for r in live))

    def test_a_failing_source_is_asked_once_even_when_a_retry_would_normally_apply(self):
        data = self.run_check(good_router({"ipapi.co": http_error(503)}))
        self.assertEqual(1, sum(1 for r in self.requests if "ipapi.co" in r["url"]))
        self.assertEqual([], self.sleeps)
        self.assertEqual("FAILED", self.row(data, "ipapi.co")["result"])

    def test_when_every_source_is_busy_each_is_still_asked_only_once_and_nothing_waits(self):
        data = self.run_check(lambda url, n, timeout: (_ for _ in ()).throw(http_error(503)))
        self.assertEqual(10, len(self.requests))                       # the ten live sources, one request each
        self.assertEqual(10, len({r["url"] for r in self.requests}))
        self.assertEqual([], self.sleeps)
        self.assertTrue(all(r["result"] == "FAILED" for r in data["results"] if r["group"] == "live"))

    def test_the_queries_are_the_fixed_harmless_ones(self):
        data = self.run_check()
        expected = {"example.com, type A", "domain example.com", "8.8.8.8",
                    "VIN pattern 1HGCM82633A******* (wildcards, not a vehicle)",
                    "taxonomy Hospital, state NM, limit 1 (no name)", "python programming language",
                    '"iana example domains"', "test@example.com", "the site list the app downloads"}
        self.assertEqual(expected, {r["query"] for r in data["results"] if r["group"] == "live"})

    def test_no_query_holds_a_name_a_phone_number_or_a_real_looking_email(self):
        data = self.run_check()
        for r in data["results"]:
            q = r["query"]
            self.assertIsNone(re.search(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b", q), q)
            self.assertIsNone(re.search(r"\d{3}[-. ]?\d{3}[-. ]?\d{4}", q), q)
            if "@" in q:
                self.assertTrue(q.endswith("@example.com"), q)       # a reserved domain: never a real mailbox

    def test_the_setup_guide_lists_every_query(self):
        with open(os.path.join(ROOT, "SETUP.md"), encoding="utf-8") as f:
            guide = f.read()
        for text in (main.DC_DOMAIN, main.DC_IP, main.DC_VIN, main.DC_EMAIL, main.DC_TOPIC, main.DC_HTML_QUERY,
                     "taxonomy_description=Hospital"):
            self.assertIn(text, guide)

    def test_the_request_is_a_get_without_personal_data_in_the_headers(self):
        self.run_check()
        for r in self.requests:
            self.assertNotIn("Authorization", r["headers"])
            self.assertNotIn("alice", json.dumps(r["headers"]).lower())


class WhatCountsAsAnswered(DeepCheckBase):
    def result_for(self, name, override):
        data = self.run_check(good_router(override))
        return self.row(data, name)

    def test_a_200_with_the_wrong_shape_is_not_an_answer(self):
        r = self.result_for("Cloudflare DNS-over-HTTPS", {"cloudflare-dns.com": FakeResponse({"Status": 3})})
        self.assertEqual("FAILED", r["result"])
        r = self.result_for("ipwho.is", {"ipwho.is": FakeResponse({"success": False, "message": "Invalid IP"})})
        self.assertEqual("FAILED", r["result"])
        r = self.result_for("Sherlock site list (GitHub)", {"raw.githubusercontent.com": FakeResponse({"a": 1})})
        self.assertEqual("FAILED", r["result"])

    def test_a_timeout_and_a_rate_limit_are_failures_with_the_reason(self):
        r = self.result_for("ipapi.co", {"ipapi.co": socket.timeout("timed out")})
        self.assertEqual(("FAILED", "timed out"), (r["result"], r["note"]))
        r = self.result_for("ipwho.is", {"ipwho.is": http_error(429)})
        self.assertEqual("FAILED", r["result"])
        self.assertIn("429", r["note"])

    def test_a_search_page_that_is_a_challenge_is_blocked_not_failed_or_answered(self):
        r = self.result_for("DuckDuckGo HTML search",
                            {"html.duckduckgo.com": FakeResponse("<html>Unusual traffic. Are you a human?</html>")})
        self.assertEqual("BLOCKED", r["result"])

    def test_a_search_page_with_no_results_and_no_challenge_is_a_failure(self):
        r = self.result_for("DuckDuckGo HTML search", {"html.duckduckgo.com": FakeResponse("<html></html>")})
        self.assertEqual("FAILED", r["result"])

    def test_a_breach_check_that_says_not_found_still_counts_as_answered(self):
        r = self.result_for("XposedOrNot breach check", {})
        self.assertEqual("ANSWERED", r["result"])

    def test_one_failing_source_does_not_stop_the_others(self):
        data = self.run_check(good_router({"rdap.org": OSError("boom")}))
        live = [r for r in data["results"] if r["group"] == "live"]
        self.assertEqual(9, sum(1 for r in live if r["result"] == "ANSWERED"))
        self.assertTrue(data["summary"].startswith("9 of 10 live sources answered"))

    def test_a_source_that_never_finishes_is_reported_as_failed_with_the_time_limit(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def hang(url, n, timeout):
            gate.wait(5)
            raise OSError("late")
        with mock.patch.object(main, "DEEP_CHECK_TOTAL_SECONDS", 0.4):
            t0 = time.time()
            data = self.run_check(good_router({"rdap.org": hang}))
            self.assertLess(time.time() - t0, 3)
        r = self.row(data, "RDAP (rdap.org)")
        self.assertEqual("FAILED", r["result"])
        self.assertIn("did not finish", r["note"])
        self.assertEqual("ANSWERED", self.row(data, "ipwho.is")["result"])

    def test_the_time_for_each_source_is_reported(self):
        def slow(url, n, timeout):
            threading.Event().wait(0.15)        # a real pause (time.sleep is replaced in these tests)
            return FakeResponse({"success": True, "ip": "8.8.8.8"})
        data = self.run_check(good_router({"ipwho.is": slow}))
        self.assertGreaterEqual(self.row(data, "ipwho.is")["ms"], 140)
        self.assertIn("slowest ipwho.is", data["summary"])


class KeyChecks(DeepCheckBase):
    def test_no_keys_set_shows_no_key_set_and_contacts_no_key_service(self):
        data = self.run_check()
        for name in ("Shodan key check", "VirusTotal key check", "WhoisXML key check", "IPQS key check",
                     "Numverify key check"):
            self.assertEqual("NO KEY SET", self.row(data, name)["result"], name)
        for host in ("shodan.io", "virustotal.com", "whoisxmlapi.com", "ipqualityscore.com", "apilayer.net"):
            self.assertFalse(any(host in r["url"] for r in self.requests), host)

    def test_a_valid_shodan_and_virustotal_key_are_shown_as_valid(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        data = self.run_check()
        s = self.row(data, "Shodan key check")
        self.assertEqual("KEY VALID", s["result"])
        self.assertIn("query credits left: 97", s["note"])
        self.assertEqual("KEY VALID", self.row(data, "VirusTotal key check")["result"])

    def test_the_virustotal_check_uses_the_quota_endpoint_that_costs_nothing(self):
        self.set_keys(VT_API_KEY=1)
        self.run_check()
        vt = [r for r in self.requests if "virustotal.com" in r["url"]]
        self.assertEqual(1, len(vt))
        self.assertTrue(vt[0]["url"].endswith("/overall_quotas"))
        self.assertIn("/api/v3/users/", vt[0]["url"])

    def test_the_shodan_check_uses_the_plan_endpoint_not_a_search_or_host_lookup(self):
        self.set_keys(SHODAN_API_KEY=1)
        self.run_check()
        sh = [r for r in self.requests if "shodan.io" in r["url"]]
        self.assertEqual(1, len(sh))
        self.assertTrue(sh[0]["url"].startswith("https://api.shodan.io/api-info?key="))

    def test_a_refused_key_is_shown_as_rejected(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        data = self.run_check(good_router({"shodan.io": http_error(401, "<html>401</html>"),
                                           "virustotal.com": http_error(401, '{"error": {"code": "WrongCredentialsError"}}')}))
        self.assertEqual("KEY REJECTED", self.row(data, "Shodan key check")["result"])
        self.assertEqual("KEY REJECTED", self.row(data, "VirusTotal key check")["result"])

    def test_a_check_that_could_not_run_is_not_called_rejected(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        data = self.run_check(good_router({"shodan.io": http_error(503), "virustotal.com": http_error(429)}))
        self.assertEqual("STATUS CHECK FAILED", self.row(data, "Shodan key check")["result"])
        self.assertEqual("STATUS CHECK FAILED", self.row(data, "VirusTotal key check")["result"])

    def test_a_timeout_a_non_json_page_and_a_surprise_reply_are_status_check_failed(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        for shodan, vt in ((socket.timeout("timed out"), FakeResponse("<html>maintenance</html>")),
                           (FakeResponse("<html>maintenance</html>"), FakeResponse({"unexpected": 1}))):
            with self.subTest():
                main._deep.update(last_run=0.0, runs=[], last_result=None)
                data = self.run_check(good_router({"shodan.io": shodan, "virustotal.com": vt}))
                self.assertEqual("STATUS CHECK FAILED", self.row(data, "Shodan key check")["result"])
                self.assertEqual("STATUS CHECK FAILED", self.row(data, "VirusTotal key check")["result"])

    def test_whoisxml_is_not_checked_until_an_administrator_switches_it_on(self):
        self.set_keys(WHOIS_API_KEY=1)
        data = self.run_check()
        r = self.row(data, "WhoisXML key check")
        self.assertEqual("NOT TESTED", r["result"])
        self.assertIn("does not say", r["note"])
        self.assertFalse(any("whoisxmlapi.com" in q["url"] for q in self.requests))

    def test_whoisxml_is_checked_when_switched_on_and_a_401_may_mean_no_credits(self):
        self.set_keys(WHOIS_API_KEY=1)
        with mock.patch.object(main, "WHOISXML_BALANCE_CHECK", True):
            data = self.run_check()
            self.assertEqual("KEY VALID", self.row(data, "WhoisXML key check")["result"])
            main._deep.update(last_run=0.0, runs=[], last_result=None)
            data = self.run_check(good_router({"whoisxmlapi.com": http_error(401, '{"code":401}')}))
        r = self.row(data, "WhoisXML key check")
        self.assertEqual("KEY REJECTED", r["result"])
        self.assertIn("no credits left", r["note"])

    def test_a_key_that_is_set_for_a_service_with_no_free_check_is_not_tested_and_not_contacted(self):
        self.set_keys(IPQS_API_KEY=1)
        data = self.run_check()
        self.assertEqual("NOT TESTED", self.row(data, "IPQS key check")["result"])
        self.assertFalse(any("ipqualityscore" in r["url"] for r in self.requests))

    def test_no_key_or_part_of_one_appears_anywhere_even_when_an_error_repeats_the_address(self):
        self.set_keys()
        echo = lambda url, n, timeout: (_ for _ in ()).throw(urllib.error.URLError("cannot reach " + url))
        buf = io.StringIO()
        with redirect_stdout(buf), mock.patch.object(main, "WHOISXML_BALANCE_CHECK", True):
            data = self.run_check(good_router({"shodan.io": echo, "virustotal.com": echo, "whoisxmlapi.com": echo}))
        everything = json.dumps(data) + self.audit_text() + buf.getvalue()
        for var, key in KEYS.items():
            self.assertNotIn(key, everything, var)
            self.assertNotIn(key[:10], everything, var)
        self.assertIn("[key]", json.dumps(data))
        self.assertEqual("STATUS CHECK FAILED", self.row(data, "Shodan key check")["result"])


class ShapesAndKeysMore(DeepCheckBase):
    """Gaps found by the break-it-on-purpose check."""

    def result_for(self, name, override):
        return self.row(self.run_check(good_router(override)), name)

    def test_rdap_and_nhtsa_need_the_right_shape_not_just_a_200(self):
        self.assertEqual("FAILED", self.result_for("RDAP (rdap.org)", {"rdap.org": FakeResponse({"errorCode": 404})})["result"])
        self.assertEqual("FAILED", self.result_for("NHTSA VIN decode", {"nhtsa.dot.gov": FakeResponse({"Results": []})})["result"])

    def test_a_200_that_is_not_a_plan_or_quota_record_is_not_a_valid_key(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        data = self.run_check(good_router({"shodan.io": FakeResponse({"unexpected": 1}),
                                           "virustotal.com": FakeResponse({"unexpected": 1})}))
        self.assertEqual("STATUS CHECK FAILED", self.row(data, "Shodan key check")["result"])
        self.assertEqual("STATUS CHECK FAILED", self.row(data, "VirusTotal key check")["result"])

    def test_a_403_is_a_rejected_key_too(self):
        self.set_keys(SHODAN_API_KEY=1, VT_API_KEY=1)
        data = self.run_check(good_router({"shodan.io": http_error(403, "no"), "virustotal.com": http_error(403, "no")}))
        self.assertEqual("KEY REJECTED", self.row(data, "Shodan key check")["result"])
        self.assertEqual("KEY REJECTED", self.row(data, "VirusTotal key check")["result"])

    def test_a_key_with_special_characters_is_scrubbed_in_its_address_form_too(self):
        key = "FAKE/KEY+with&odd=chars"
        os.environ["SHODAN_API_KEY"] = key
        echo = lambda url, n, timeout: (_ for _ in ()).throw(urllib.error.URLError("cannot reach " + url))
        data = self.run_check(good_router({"shodan.io": echo}))
        blob = json.dumps(data) + self.audit_text()
        self.assertNotIn(key, blob)
        self.assertNotIn(urllib.parse.quote(key, safe=""), blob)
        self.assertIn("[key]", blob)

    def test_the_npi_request_carries_exactly_the_fixed_parameters_and_no_name(self):
        self.run_check()
        npi = [r for r in self.requests if "npiregistry" in r["url"]]
        self.assertEqual(1, len(npi))
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(npi[0]["url"]).query)
        self.assertEqual({"version": ["2.1"], "taxonomy_description": ["Hospital"], "state": ["NM"], "limit": ["1"]}, q)


class ToolsAndOthers(DeepCheckBase):
    def test_tools_are_only_checked_for_being_installed(self):
        data = self.run_check()
        by = {r["name"]: r for r in data["results"] if r["group"] == "tool"}
        self.assertEqual("INSTALLED", by["dig"]["result"])
        self.assertEqual("INSTALLED", by["Sherlock"]["result"])
        self.assertNotIn("nmap", by)   # Port Scan does not use the nmap program, so it is not listed
        self.assertTrue(all("no lookup made" in r["note"] for r in by.values()))
        self.assertIn("3 of 6 installed", data["summary"])

    def test_supabase_is_not_queried(self):
        data = self.run_check()
        r = self.row(data, "Supabase audit log")
        self.assertEqual("NOT TESTED", r["result"])
        self.assertFalse(any("supabase" in q["url"] for q in self.requests))


class Limits(DeepCheckBase):
    def run_check(self, *a, **k):
        k.setdefault("fresh", False)    # these tests are about what a run leaves behind
        return super().run_check(*a, **k)

    def test_a_second_run_inside_the_cooldown_is_refused_with_the_last_result_and_no_requests(self):
        first = self.run_check()
        second = self.run_check(expect=429)
        self.assertEqual([], self.requests)           # the refused call reached no service
        self.assertIn("cooldown", second["error"])
        self.assertGreater(second["retry_in"], 0)
        self.assertLessEqual(second["retry_in"], main.DEEP_CHECK_COOLDOWN_SECONDS + 1)
        self.assertEqual(first["ran_at"], second["last"]["ran_at"])
        self.assertEqual(len(first["results"]), len(second["last"]["results"]))

    def test_the_cooldown_is_for_the_whole_server_not_for_each_admin(self):
        self.run_check()
        self.run_check(user="adminb", name="Admin Bee Tester", expect=429)

    def test_after_the_cooldown_a_run_is_allowed_again(self):
        self.run_check()
        main._deep["last_run"] -= main.DEEP_CHECK_COOLDOWN_SECONDS + 1
        self.run_check()

    def test_the_daily_limit_stops_further_runs(self):
        with mock.patch.object(main, "DEEP_CHECK_DAILY_MAX", 2), mock.patch.object(main, "DEEP_CHECK_COOLDOWN_SECONDS", 0):
            self.run_check()
            self.run_check()
            data = self.run_check(expect=429)
        self.assertIn("limit of 2", data["error"])
        self.assertGreater(data["retry_in"], 3600)

    def test_runs_older_than_a_day_no_longer_count(self):
        with mock.patch.object(main, "DEEP_CHECK_DAILY_MAX", 1), mock.patch.object(main, "DEEP_CHECK_COOLDOWN_SECONDS", 0):
            self.run_check()
            main._deep["runs"] = [time.time() - 90000]
            self.run_check()

    def test_a_run_already_in_progress_is_refused_and_leaves_the_flag_alone(self):
        main._deep["running"] = True
        data = self.run_check(expect=429)
        self.assertIn("already running", data["error"])
        self.assertTrue(main._deep["running"])
        self.assertEqual([], self.requests)

    def test_the_running_flag_is_cleared_even_if_the_check_crashes(self):
        self.fake_urlopen(good_router())
        with mock.patch.object(main, "run_deep_check", side_effect=RuntimeError("boom")):
            try:
                self.client.post("/api/admin/deep-check", json={"token": self.token()})
            except RuntimeError:
                pass
        self.assertFalse(main._deep["running"])

    def test_a_refused_request_does_not_use_up_a_run(self):
        self.run_check()
        n = len(main._deep["runs"])
        self.run_check(expect=429)
        self.assertEqual(n, len(main._deep["runs"]))

    def test_no_more_than_the_allowed_number_of_requests_run_at_once(self):
        peak = {"now": 0, "max": 0}
        lock = threading.Lock()

        def watch(url, n, timeout):
            with lock:
                peak["now"] += 1
                peak["max"] = max(peak["max"], peak["now"])
            threading.Event().wait(0.05)
            with lock:
                peak["now"] -= 1
            return good_router()(url, n, timeout)
        self.run_check(watch)
        self.assertEqual(4, main.DEEP_CHECK_WORKERS)
        self.assertLessEqual(peak["max"], 4)                           # a fixed number, so a bigger setting is caught
        self.assertGreater(peak["max"], 1)                             # and they do run side by side


class AuditTrail(DeepCheckBase):
    def test_a_run_is_recorded_with_counts_only(self):
        self.set_keys(SHODAN_API_KEY=1)
        self.run_check(good_router({"ipapi.co": http_error(500)}))
        rows = [e for e in self.audit if e["action"] == "DEEP_CHECK"]
        self.assertEqual(1, len(rows))
        e = rows[0]
        self.assertEqual(("admina", "system"), (e["username"], e["target"]))
        self.assertIn("9 of 10 live sources answered", e["detail"])
        self.assertIn("not answered: ipapi.co", e["detail"])
        self.assertIn("Shodan key valid", e["detail"])
        for secret in (main.DC_DOMAIN, main.DC_IP, main.DC_VIN, main.DC_EMAIL, main.DC_TOPIC, "Hospital",
                       KEYS["SHODAN_API_KEY"], "97"):
            self.assertNotIn(secret, e["detail"], secret)

    def test_a_refused_attempt_is_recorded_with_the_reason(self):
        self.run_check()
        self.run_check(expect=429, fresh=False)
        refused = [e for e in self.audit if e["action"] == "DEEP_CHECK_BLOCKED"]
        self.assertEqual(1, len(refused))
        self.assertIn("cooldown", refused[0]["detail"])
        self.assertEqual("admina", refused[0]["username"])

    def test_the_address_of_the_admin_is_recorded(self):
        self.run_check()
        e = [e for e in self.audit if e["action"] == "DEEP_CHECK"][0]
        self.assertEqual("93.184.216.34", e["ip"])

    def test_the_audit_log_never_holds_a_query_result_body(self):
        self.run_check()
        self.assertNotIn("Make", self.audit_text())
        self.assertNotIn("result__snippet", self.audit_text())


if __name__ == "__main__":
    unittest.main()
