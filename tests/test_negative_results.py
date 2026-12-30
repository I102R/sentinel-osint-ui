"""A failed, partial or empty lookup must never read as a negative result."""
import socket
import threading
import unittest
from unittest import mock

from helpers import FivetTestCase, main

NOT_NEG = "NOT a negative result"


class SourceFailureText(FivetTestCase):
    def test_source_unavailable_says_not_negative(self):
        lines = []
        main.source_unavailable(lines, "Example Registry", main.HTTPFetchError(429))
        text = "\n".join(lines)
        self.assertIn("UNAVAILABLE", text)
        self.assertIn(NOT_NEG, text)
        self.assertIn("rate limited", text)

    def test_short_err_names_the_reason(self):
        self.assertIn("rate limited", main.short_err(main.HTTPFetchError(429)))
        self.assertIn("access refused", main.short_err(main.HTTPFetchError(403)))
        self.assertEqual("HTTP 503", main.short_err(main.HTTPFetchError(503)))
        self.assertEqual("timed out", main.short_err(socket.timeout()))


class LedgerStatus(FivetTestCase):
    """The card status comes from what each source really did."""
    n = 0

    def status(self, *events):
        LedgerStatus.n += 1
        job = f"job_ledger_{LedgerStatus.n}"
        main.ledger_context(job, "m")
        for name, result in events:
            if result == "unusable":
                main.record_source(name, "ok")
                main.record_unusable(name, "nothing usable")
            else:
                main.record_source(name, result, "why")
        sources, status = main.module_source_summary(job, "m")
        main._ledger.pop((job, "m"), None)
        return status

    def test_no_live_lookup_is_links_only(self):
        self.assertEqual("links", self.status())

    def test_all_answered_is_live(self):
        self.assertEqual("live", self.status(("a", "ok"), ("b", "ok")))

    def test_all_failed_is_unavailable(self):
        self.assertEqual("unavailable", self.status(("a", "fail"), ("b", "fail")))

    def test_some_failed_is_partial(self):
        self.assertEqual("partial", self.status(("a", "ok"), ("b", "fail")))

    def test_a_source_that_both_answered_and_failed_is_partial_not_live(self):
        self.assertEqual("partial", self.status(("a", "ok"), ("a", "fail")))

    def test_timeout_with_output_is_partial(self):
        self.assertEqual("partial", self.status(("a", "partial")))

    def test_answer_with_nothing_usable_is_not_live(self):
        self.assertEqual("links", self.status(("a", "unusable")))

    def test_empty_answer_plus_failure_is_partial_not_live(self):
        self.assertEqual("partial", self.status(("a", "unusable"), ("b", "fail")))


class NpiLookup(FivetTestCase):
    def run_lookup(self, *, response=None, error=None, states=("NM",), city=""):
        lines = []
        fake = mock.Mock(side_effect=error) if error else mock.Mock(return_value=response)
        with mock.patch.object(main, "http_get_json", fake):
            main.nppes_lookup(lines, "Testa", "Fakename", list(states), city)
        return "\n".join(lines), fake

    def test_failure_is_not_a_negative(self):
        for err in (main.HTTPFetchError(429), main.HTTPFetchError(503), socket.timeout()):
            text, _ = self.run_lookup(error=err)
            self.assertIn("UNAVAILABLE", text)
            self.assertIn(NOT_NEG, text)
            self.assertNotIn("no match returned", text)

    def test_registry_error_is_not_a_negative(self):
        text, _ = self.run_lookup(response={"Errors": [{"description": "bad"}]})
        self.assertIn(NOT_NEG, text)

    def test_empty_answer_is_not_proof(self):
        text, _ = self.run_lookup(response={"result_count": 0, "results": []})
        self.assertIn("no match returned", text)
        self.assertIn("not proof", text)

    def test_empty_answer_with_city_suggests_rerun(self):
        text, _ = self.run_lookup(response={"results": []}, city="Nowhereville")
        self.assertIn("without the City field", text)

    def test_match_is_labelled_for_confirmation(self):
        row = {"number": 1000000001, "basic": {"first_name": "TESTA", "last_name": "FAKENAME", "credential": "MD"},
               "taxonomies": [{"primary": True, "desc": "Test Specialty"}],
               "addresses": [{"address_purpose": "LOCATION", "address_1": "1 TEST ST", "city": "ALBUQUERQUE",
                              "state": "NM", "postal_code": "871010000"}]}
        text, _ = self.run_lookup(response={"results": [row]})
        self.assertIn("provider registry match, confirm identity", text.lower())
        self.assertIn("similar first names", text)
        self.assertIn("1000000001", text)

    def test_hitting_the_limit_says_more_may_exist(self):
        rows = [{"number": 1000000000 + i, "basic": {"first_name": "A", "last_name": "B"}} for i in range(main.NPPES_LIMIT)]
        text, _ = self.run_lookup(response={"results": rows})
        self.assertIn(f"Showing the first {main.NPPES_LIMIT}, more may exist", text)
        self.assertIn("Narrow the search", text)

    def test_city_is_sent_only_when_given(self):
        _, fake = self.run_lookup(response={"results": []}, city="Las Cruces")
        self.assertIn("city=Las+Cruces", fake.call_args[0][0])
        _, fake = self.run_lookup(response={"results": []})
        self.assertNotIn("city=", fake.call_args[0][0])

    def test_no_state_searches_nm_and_tx(self):
        _, fake = self.run_lookup(response={"results": []}, states=("NM", "TX"))
        urls = " ".join(c[0][0] for c in fake.call_args_list)
        self.assertIn("state=NM", urls)
        self.assertIn("state=TX", urls)

    def test_missing_name_is_not_run(self):
        lines = []
        main.nppes_lookup(lines, "", "Fakename", ["NM"])
        self.assertIn("Not run", "\n".join(lines))


class RunContract(FivetTestCase):
    """What the page is told when a module crashes or runs out of time."""
    n = 0

    def run_job(self, fn, deadline=1):
        RunContract.n += 1
        job = f"job_contract_{RunContract.n}"
        main.new_job(job, owner="alice")
        self.addCleanup(lambda: main.jobs.pop(job, None))
        release = threading.Event()
        self.addCleanup(release.set)
        with mock.patch.dict(main.MODULE_MAP, {"fake_mod": lambda *a, **k: fn(release, *a, **k)}), \
                mock.patch.object(main, "MODULE_DEADLINE_SECONDS", deadline):
            main.run_investigation(job, "Testa Fakename", "PERSON", ["fake_mod"])
        events = [e for e in main.jobs[job]["events"] if e["data"].get("module") == "fake_mod"]
        return events[-1]

    def test_crashed_module_is_reported_unavailable(self):
        def boom(release, target, job_id, dob, ssn, oln, extra=None):
            raise RuntimeError("simulated crash")
        ev = self.run_job(boom)
        self.assertEqual("module_error", ev["type"])
        self.assertEqual("unavailable", ev["data"]["status"])
        self.assertIn(NOT_NEG, ev["data"]["message"])

    def test_module_with_no_output_at_deadline_is_unavailable(self):
        def stuck(release, target, job_id, dob, ssn, oln, extra=None):
            release.wait(10)
        ev = self.run_job(stuck)
        self.assertEqual("module_error", ev["type"])
        self.assertEqual("unavailable", ev["data"]["status"])
        self.assertIn(NOT_NEG, ev["data"]["message"])

    def test_module_with_some_output_at_deadline_is_partial(self):
        def slow(release, target, job_id, dob, ssn, oln, extra=None):
            lines = ["collected before the cutoff"]
            main.register_partial(job_id, "fake_mod", lines)
            release.wait(10)
        ev = self.run_job(slow)
        self.assertEqual("module_done", ev["type"])
        self.assertEqual("partial", ev["data"]["status"])
        self.assertIn("PARTIAL RESULT", ev["data"]["result"])
        self.assertIn(NOT_NEG, ev["data"]["result"])
        self.assertIn("collected before the cutoff", ev["data"]["result"])


if __name__ == "__main__":
    unittest.main()
