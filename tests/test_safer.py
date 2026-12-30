"""SAFER links: a bare number opens two different companies, so both are shown and labelled."""
import unittest

from helpers import FivetTestCase, main

CONFIRM = "Confirm the legal name and address against the crash report or the vehicle before relying on this."
WARNING = ("These open two different companies. Confirm the legal name and address against the crash report "
           "or the vehicle before relying on either.")
SAFER = "https://safer.fmcsa.dot.gov/query.asp"


class ParseCarrier(FivetTestCase):
    def test_inputs(self):
        cases = {
            "80806": ("number", "80806"),
            "USDOT 80806": ("usdot", "80806"), "usdot80806": ("usdot", "80806"), "US DOT: 80806": ("usdot", "80806"),
            "DOT#80806": ("usdot", "80806"), "dot 80806": ("usdot", "80806"),
            "MC 80806": ("mc", "80806"), "mc-80806": ("mc", "80806"), "MX 123": ("mc", "123"),
            "FF 123": ("name", "FF 123"), "J B Hunt": ("name", "J B Hunt"),
            "123456789": ("name", "123456789"),   # nine digits is not a USDOT or MC number
        }
        for text, (kind, val) in cases.items():
            k, v, _ = main.parse_carrier_target(text)
            self.assertEqual((kind, val), (k, v), text)


class CrashSourcesOutput(FivetTestCase):
    def out(self, target):
        return main.module_crash_sources(target, "job_safer")

    def safer_urls(self, text):
        return [l.strip() for l in text.splitlines() if l.strip().startswith(SAFER)]

    def test_usdot_prefix_shows_only_the_usdot_link(self):
        text = self.out("USDOT 80806")
        urls = self.safer_urls(text)
        self.assertEqual(1, len(urls))
        self.assertIn("query_param=USDOT&query_string=80806", urls[0])
        self.assertNotIn("MC_MX", text)
        self.assertNotIn("two different companies", text)

    def test_mc_prefix_shows_only_the_mc_link(self):
        text = self.out("MC 80806")
        urls = self.safer_urls(text)
        self.assertEqual(1, len(urls))
        self.assertIn("query_param=MC_MX&query_string=80806", urls[0])
        self.assertNotIn("query_param=USDOT", text)
        self.assertNotIn("two different companies", text)

    def test_bare_number_shows_both_labelled_links_and_the_warning(self):
        text = self.out("80806")
        urls = self.safer_urls(text)
        self.assertEqual(2, len(urls))
        self.assertIn("[If this is a USDOT number: FMCSA SAFER Company Snapshot]", text)
        self.assertIn("[If this is an MC number: FMCSA SAFER Company Snapshot]", text)
        self.assertIn("query_param=USDOT&query_string=80806", text)
        self.assertIn("query_param=MC_MX&query_string=80806", text)
        self.assertIn(WARNING, text)

    def test_name_search_uses_the_name_query(self):
        text = self.out("J B Hunt")
        urls = self.safer_urls(text)
        self.assertEqual(1, len(urls))
        self.assertIn("query_param=NAME&query_string=J+B+Hunt", urls[0])

    def test_every_safer_link_has_the_confirm_line_and_the_insurance_link_does_not(self):
        for target in ("USDOT 80806", "MC 80806", "80806", "J B Hunt"):
            text = self.out(target)
            self.assertEqual(len(self.safer_urls(text)), text.count(CONFIRM), target)
            lines = text.splitlines()
            for i, l in enumerate(lines):
                if l.strip().startswith(SAFER):
                    self.assertEqual(CONFIRM, lines[i + 1].strip(), target)
            i = next(i for i, l in enumerate(lines) if "li-public.fmcsa.dot.gov" in l)
            self.assertNotEqual(CONFIRM, lines[i + 1].strip())

    def test_module_is_links_only_and_says_so(self):
        text = self.out("USDOT 80806")
        self.assertIn("No live lookup is made here", text)
        sources, status = main.module_source_summary("job_safer", "crash_sources")
        self.assertEqual("links", status)

    def test_state_regulator_links_are_present(self):
        text = self.out("USDOT 80806")
        for needle in ("TEXAS - REGULATORS", "TEXAS - COURT RECORDS", "NEW MEXICO - REGULATORS", "search.txcourts.gov"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
