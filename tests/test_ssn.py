"""Social Security numbers: last four digits only, everywhere."""
import unittest
from unittest import mock

from helpers import FivetTestCase, main

FULL = "123-45-6789"
PLAIN = "123456789"


class MaskSsn(FivetTestCase):
    def test_full_number(self):
        self.assertEqual("***-**-6789", main.mask_ssn(FULL))
        self.assertEqual("***-**-6789", main.mask_ssn(PLAIN))

    def test_last_four_only_and_already_masked(self):
        self.assertEqual("***-**-6789", main.mask_ssn("6789"))
        self.assertEqual("***-**-6789", main.mask_ssn("***-**-6789"))

    def test_old_style_masked_drops_first_digits(self):
        self.assertEqual("***-**-****", main.mask_ssn("123-**-****"))

    def test_junk_and_empty_reveal_nothing(self):
        for v in ("", None, "abc", "12345", "1234567890123"):
            self.assertEqual("***-**-****", main.mask_ssn(v))


class SsnNeverEchoed(FivetTestCase):
    def test_modules_print_only_the_masked_form(self):
        with mock.patch.object(main, "http_get_json", side_effect=OSError("blocked")), \
                mock.patch.object(main, "http_get", side_effect=OSError("blocked")):
            for fn in (main.module_people_search, main.module_public_records, main.module_skip_trace):
                text = fn("Testa Fakename, Albuquerque NM", "job_ssn", ssn=FULL, extra={"city": "Albuquerque", "state": "NM"})
                self.assertNotIn(FULL, text, fn.__name__)
                self.assertNotIn(PLAIN, text, fn.__name__)
                self.assertNotIn("123-45", text, fn.__name__)
                self.assertIn("***-**-6789", text, fn.__name__)

    def test_audit_entry_records_only_that_an_ssn_was_given(self):
        token = main.make_token("alice", "user", "Alice Tester")
        with mock.patch.object(main, "run_investigation"):
            r = self.client.post("/api/investigate", json={"token": token, "target": "Testa Fakename",
                                                           "type": "PERSON", "ssn": FULL, "modules": "people"})
        self.assertEqual(200, r.status_code)
        text = self.audit_text()
        self.assertIn("SSN=yes", text)
        self.assertNotIn("123-45", text)
        self.assertNotIn(PLAIN, text)
        self.assertNotIn("6789", text)


if __name__ == "__main__":
    unittest.main()
