"""The Sherlock two-pass username report. Sherlock itself is never run: its output is faked."""
import json
import unittest
from unittest import mock

from helpers import FivetTestCase, main

NOT_NEG = "NOT a negative result"
OTHERS = ["SiteAlpha", "SiteBravo", "SiteCharlie", "SiteDelta", "SiteEcho", "SiteFoxtrot"]


def site(**extra):
    d = {"url": "https://example.test/{}", "errorType": "status_code"}
    d.update(extra)
    return d


def site_list(drop=("Kick",), with_nsfw=True):
    sites = {n: site() for n in main.SHERLOCK_PRIORITY if n not in drop}
    sites.update({n: site() for n in OTHERS})
    sites["HudsonRock"] = site()
    if with_nsfw:
        sites["AdultSiteX"] = site(isNSFW=True)
    return sites


def fake_output(answers, default="notfound"):
    """answers: site name -> 'found' | 'notfound' | 'error' ; every other site gets `default` (or is silent if None)."""
    def build(names):
        lines = ["[*] Checking username jdoe-test on:"]
        for n in names:
            st = answers.get(n, default)
            if st == "found":
                lines.append(f"[+] {n}: https://example.test/jdoe-test")
            elif st == "notfound":
                lines.append(f"[-] {n}: Not Found!")
            elif st == "error":
                lines.append(f"[-] {n}: Error Connecting: Connection timeout")
        return lines
    return build


class SherlockReport(FivetTestCase):
    def run_report(self, sites=None, answers=None, default="notfound", timed_out=False, rc=0, lists=None):
        sites = sites or site_list()
        lists = lists if lists is not None else ([("live", sites)], {})
        seen_order = []

        def fake_run_cmd(cmd, timeout=60, stamps=None):
            path = cmd[cmd.index("--json") + 1]
            with open(path, encoding="utf-8") as f:
                order = list(json.load(f))
            seen_order.append(order)
            lines = fake_output(answers or {}, default)(order)
            if stamps is not None:
                for i, ln in enumerate(lines):
                    stamps.append((1.0 + i * 0.1, ln))
            out = "\n".join(lines)
            if timed_out:
                return out, "Timed out", 1
            return out, "", rc

        checked = set()
        with mock.patch.object(main, "_sherlock_site_lists", return_value=lists), \
                mock.patch.object(main, "run_cmd", fake_run_cmd):
            lines = main._sherlock_lines("jdoe-test", ["sherlock"], 120, checked)
        return "\n".join(lines), seen_order, checked

    def test_priority_sites_come_first_and_excluded_sites_are_dropped(self):
        _, order, _ = self.run_report()
        names = order[0]
        n_pri = len([n for n in main.SHERLOCK_PRIORITY if n != "Kick"])
        self.assertEqual([n for n in main.SHERLOCK_PRIORITY if n != "Kick"], names[:n_pri])
        self.assertNotIn("HudsonRock", names)
        self.assertNotIn("AdultSiteX", names)
        self.assertEqual(set(OTHERS), set(names[n_pri:]))

    def test_complete_run_has_both_passes_and_timing(self):
        text, _, checked = self.run_report(answers={"Instagram": "found"})
        self.assertIn("[SHERLOCK SITE LIST] live list", text)
        self.assertIn("PASS 1: priority sites", text)
        self.assertIn("PASS 2: all other sites", text)
        self.assertEqual(2, text.count("COMPLETE"))
        self.assertIn("Found 1 possible account(s)", text)
        self.assertIn("[SHERLOCK TIMING]", text)
        self.assertIn("Instagram", checked)

    def test_missing_priority_site_is_reported_as_not_checked(self):
        text, _, _ = self.run_report()
        self.assertIn("Priority sites not in this list, so NOT checked: Kick", text)

    def test_timeout_in_pass_two_is_partial_and_not_negative(self):
        pri = [n for n in main.SHERLOCK_PRIORITY if n != "Kick"]
        answers = {n: "notfound" for n in pri + OTHERS[:2]}
        text, _, checked = self.run_report(answers=answers, default=None, timed_out=True)
        self.assertIn("PARTIAL", text)
        self.assertIn(NOT_NEG, text)
        self.assertIn("were NOT checked", text)
        self.assertNotIn("SiteFoxtrot", checked)

    def test_timeout_before_pass_two_says_not_started_and_not_negative(self):
        pri = [n for n in main.SHERLOCK_PRIORITY if n != "Kick"]
        text, _, checked = self.run_report(answers={n: "notfound" for n in pri}, default=None, timed_out=True)
        self.assertIn("NOT STARTED", text)
        self.assertIn(NOT_NEG, text)
        self.assertFalse(checked & set(OTHERS))

    def test_errors_are_listed_as_not_negative_and_not_counted_as_checked(self):
        text, _, checked = self.run_report(answers={"GitHub": "error"})
        self.assertIn("Could not check 1", text)
        self.assertIn("GitHub", text)
        self.assertIn("These are NOT negative results", text)
        self.assertNotIn("GitHub", checked)

    def test_total_failure_says_failed_and_not_negative(self):
        text, _, _ = self.run_report(default=None, rc=1)
        self.assertIn("FAILED", text)
        self.assertIn(NOT_NEG, text)

    def test_no_site_list_at_all_says_failed(self):
        text, _, _ = self.run_report(lists=([], {"live": "timed out", "bundled": "missing"}))
        self.assertIn("FAILED: no site list available", text)
        self.assertIn("timed out", text)
        self.assertIn(NOT_NEG, text)

    def test_falls_back_to_the_bundled_list_and_says_so(self):
        sites = site_list()
        calls = {"n": 0}
        real_run = None

        def fake_run_cmd(cmd, timeout=60, stamps=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return "", "boom", 1
            return real_run(cmd, timeout, stamps)

        def real(cmd, timeout=60, stamps=None):
            path = cmd[cmd.index("--json") + 1]
            with open(path, encoding="utf-8") as f:
                order = list(json.load(f))
            lines = fake_output({})(order)
            if stamps is not None:
                stamps.extend((1.0 + i * 0.1, ln) for i, ln in enumerate(lines))
            return "\n".join(lines), "", 0
        real_run = real
        with mock.patch.object(main, "_sherlock_site_lists", return_value=([("live", sites), ("bundled", sites)], {})), \
                mock.patch.object(main, "run_cmd", fake_run_cmd):
            text = "\n".join(main._sherlock_lines("jdoe-test", ["sherlock"], 120))
        self.assertIn("BUNDLED list", text)
        self.assertIn("could not use the live list", text)

    def test_name_only_sites_have_no_fake_profile_link(self):
        text, _, _ = self.run_report(answers={"Discord": "found"})
        self.assertIn("[+] Discord: name is registered, no public profile page to open", text)
        self.assertNotIn("[+] Discord: https", text)

    def test_a_site_list_whose_sites_lack_an_error_type_is_rejected(self):
        self.assertFalse(main._sherlock_list_ok({f"S{i}": {"url": "https://x.test/{}"} for i in range(120)}))

    def test_a_list_with_no_priority_site_is_unusable_and_not_negative(self):
        text, _, _ = self.run_report(lists=([("live", {n: site() for n in OTHERS})], {}))
        self.assertIn("FAILED: no usable site list", text)
        self.assertIn(NOT_NEG, text)

    def test_unusable_site_list_is_rejected(self):
        self.assertFalse(main._sherlock_list_ok({}))
        self.assertFalse(main._sherlock_list_ok({"A": {"url": "x"}}))
        self.assertTrue(main._sherlock_list_ok({f"S{i}": site() for i in range(120)}))


if __name__ == "__main__":
    unittest.main()
