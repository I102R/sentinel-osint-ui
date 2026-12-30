"""Which address is logged for a visitor, and that a caller cannot fake it."""
import io
import unittest
from contextlib import redirect_stdout

from helpers import FivetTestCase, main, VISITOR_A, VISITOR_B, FAKE_SPOOF

INTERNAL = "10.200.1.7"   # what the app sees as the connection behind Render


class ClientIp(FivetTestCase):
    def ip(self, headers=None, remote=INTERNAL):
        with main.app.test_request_context("/", headers=headers or {}, environ_base={"REMOTE_ADDR": remote}):
            return main._client_ip()

    def test_edge_header_wins(self):
        self.assertEqual(VISITOR_A, self.ip({"CF-Connecting-IP": VISITOR_A}))

    def test_true_client_ip_is_used_when_no_cf_header(self):
        self.assertEqual(VISITOR_B, self.ip({"True-Client-IP": VISITOR_B}))

    def test_forwarded_list_uses_the_right_most_public_entry(self):
        self.assertEqual(VISITOR_A, self.ip({"X-Forwarded-For": f"{VISITOR_B}, {VISITOR_A}, {INTERNAL}"}))

    def test_internal_addresses_are_skipped(self):
        for bad in ("10.0.0.5", "172.16.4.4", "192.168.1.9", "127.0.0.1", "169.254.1.1", "100.64.0.9", "::1"):
            self.assertEqual(VISITOR_A, self.ip({"X-Forwarded-For": f"{VISITOR_A}, {bad}"}), bad)

    def test_spoofed_left_side_of_forwarded_list_is_ignored(self):
        self.assertEqual(VISITOR_A, self.ip({"X-Forwarded-For": f"{FAKE_SPOOF}, {VISITOR_A}"}))

    def test_spoofed_forwarded_list_cannot_beat_the_edge_header(self):
        self.assertEqual(VISITOR_A, self.ip({"CF-Connecting-IP": VISITOR_A, "X-Forwarded-For": f"{FAKE_SPOOF}, {VISITOR_B}"}))

    def test_internal_or_garbage_edge_header_falls_through(self):
        for bad in ("10.9.9.9", "not-an-address", "", "999.1.1.1"):
            self.assertEqual(VISITOR_A, self.ip({"CF-Connecting-IP": bad, "X-Forwarded-For": VISITOR_A}), repr(bad))

    def test_ipv6_and_mapped_ipv6(self):
        self.assertEqual("2606:4700:4700::1111", self.ip({"CF-Connecting-IP": "2606:4700:4700::1111"}))
        self.assertEqual("2606:4700:4700::1111", self.ip({"CF-Connecting-IP": "[2606:4700:4700::1111]"}))
        self.assertEqual(VISITOR_B, self.ip({"CF-Connecting-IP": f"::ffff:{VISITOR_B}"}))

    def test_no_public_address_falls_back_to_the_connection_and_warns_once_without_addresses(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            first = self.ip({"X-Forwarded-For": "10.1.1.1, 10.2.2.2"})
            second = self.ip({})
        self.assertEqual(INTERNAL, first)
        self.assertEqual(INTERNAL, second)
        out = buf.getvalue()
        self.assertEqual(1, out.count("[IP][WARNING]"))
        self.assertIn("X-Forwarded-For", out)
        self.assertNotIn("10.1.1.1", out)
        self.assertNotIn(INTERNAL, out)

    def test_login_audit_row_gets_the_visitor_address(self):
        self.client.post("/api/auth/login", json={"username": "alice", "password": "alice-test-password"},
                         headers={"CF-Connecting-IP": VISITOR_A}, environ_base={"REMOTE_ADDR": INTERNAL})
        self.assertEqual(VISITOR_A, self.audit[-1]["ip"])
        self.assertEqual("LOGIN_SUCCESS", self.audit[-1]["action"])


if __name__ == "__main__":
    unittest.main()
