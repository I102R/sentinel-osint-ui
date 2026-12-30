"""Shared setup for the FIVE T smoke tests.

Every test runs with:
  * made-up users and a made-up secret key (nothing real is read from the environment),
  * Supabase switched off and audit entries captured in memory (the real audit file is never touched),
  * the network blocked: any attempt to open a connection or start a program is recorded and fails the test.
"""
import os
import sys
import io
import json
import socket
import struct
import subprocess
import unittest
import urllib.error
import urllib.request
from email.message import Message
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Made-up settings, applied before main.py is loaded. Anything real on this computer is removed first.
for _k in list(os.environ):
    if (_k.startswith("USER_") or _k.startswith("SUPABASE") or _k.startswith("DEEP_CHECK")
            or _k in ("TRUSTED_IP_HEADER", "ALLOWED_ORIGINS", "SHODAN_API_KEY", "VT_API_KEY", "WHOIS_API_KEY",
                      "IPQS_API_KEY", "NUMVERIFY_API_KEY", "RETRY_WAIT_SECONDS")):
        del os.environ[_k]
os.environ["SECRET_KEY"] = "test-only-secret-key-not-real"
os.environ["ALLOWED_ORIGINS"] = "http://localhost"
os.environ["USER_ALICE"] = "alice-test-password:user:Alice Tester"
os.environ["USER_ADMINA"] = "admin-test-password:admin:Admin Tester"
os.environ["USER_BOB"] = "bob-test-password:user:Bob Tester"
os.environ["USER_ADMINB"] = "adminb-test-password:admin:Admin Bee Tester"

import main  # noqa: E402  (must come after the settings above)

# Public addresses that stand in for visitors (the IP logic only accepts public addresses).
VISITOR_A = "93.184.216.34"
VISITOR_B = "8.8.8.8"
FAKE_SPOOF = "1.1.1.1"


class FivetTestCase(unittest.TestCase):
    """Base class: blocks the network and captures audit entries for every test."""

    def setUp(self):
        self.net_attempts = []
        self.audit = []

        def blocked(*a, **k):
            self.net_attempts.append(str(a)[:80])
            raise OSError("network blocked in tests")

        for target, name in ((socket.socket, "connect"), (socket, "getaddrinfo"), (socket, "create_connection"),
                             (urllib.request, "urlopen"), (subprocess, "Popen")):
            p = mock.patch.object(target, name, blocked)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(main, "append_audit_entry", lambda entry: self.audit.append(dict(entry)))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(main, "_write_audit_entry", blocked)
        p.start()
        self.addCleanup(p.stop)
        main._login_attempts.clear()
        main._ip_failures.clear()
        main._deep.update(running=False, last_run=0.0, runs=[], last_result=None)
        main._ip_diag_done = False
        self.client = main.app.test_client()

    def tearDown(self):
        self.assertEqual([], self.net_attempts, "a test tried to use the network or start a program")

    def audit_text(self):
        return repr(self.audit)

    def fake_urlopen(self, handler):
        """Replace the web request function. handler(url, call_number_for_this_url, timeout) returns a FakeResponse
        or raises. Every request is kept in self.requests as a dict (url, method, timeout, headers, body)."""
        self.requests = []
        counts = {}

        def fake(req, timeout=None, *a, **k):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            counts[url] = counts.get(url, 0) + 1
            self.requests.append({"url": url, "method": getattr(req, "method", "GET"), "timeout": timeout,
                                  "headers": dict(getattr(req, "headers", {}) or {}), "body": getattr(req, "data", None)})
            return handler(url, counts[url], timeout)
        p = mock.patch.object(urllib.request, "urlopen", fake)
        p.start()
        self.addCleanup(p.stop)

    def record_sleeps(self):
        """Stop real waiting and remember how long the code asked to wait."""
        self.sleeps = []
        p = mock.patch.object(main.time, "sleep", lambda s: self.sleeps.append(s))
        p.start()
        self.addCleanup(p.stop)

    def actions(self):
        return [e.get("action") for e in self.audit]


class FakeResponse:
    """What urlopen returns: a body, usable in a with block."""

    def __init__(self, body="{}", status=200):
        self._b = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.status = status

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code, body="", retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError("http://example.test/x", code, "error", headers, io.BytesIO(body.encode()))


# ── Fake JPEG files with chosen EXIF and GPS tags (no image library needed) ──────────────────────────

def _ifd(entries, data, data_base):
    out = struct.pack("<H", len(entries))
    for tag, typ, val in sorted(entries, key=lambda e: e[0]):
        if typ == 2:
            raw = val + b"\x00"
            count = len(raw)
        elif typ == 5:
            raw = b"".join(struct.pack("<II", n, d) for n, d in val)
            count = len(val)
        elif typ == 4:
            raw = struct.pack("<I", val)
            count = 1
        else:
            raise ValueError("unsupported type")
        if len(raw) <= 4:
            field = raw.ljust(4, b"\x00")
        else:
            field = struct.pack("<I", data_base + len(data))
            data.extend(raw)
            if len(data) % 2:
                data.append(0)
        out += struct.pack("<HHI", tag, typ, count) + field
    return out + struct.pack("<I", 0)


def build_jpeg(make="TestMake", model="TestModel 1", taken="2026:01:02 03:04:05", gps=None):
    """A tiny JPEG that carries EXIF. gps is a dict with any of: lat, lat_ref, lon, lon_ref (each lat/lon is
    three (numerator, denominator) pairs), time (three pairs), date (text such as '2026:12:20')."""
    ifd0 = [(0x010F, 2, make.encode()), (0x0110, 2, model.encode())]
    exif = [(0x9003, 2, taken.encode())]
    gps_entries = []
    if gps:
        if "lat" in gps:
            gps_entries.append((2, 5, gps["lat"]))
        if "lat_ref" in gps:
            gps_entries.append((1, 2, gps["lat_ref"].encode()))
        if "lon" in gps:
            gps_entries.append((4, 5, gps["lon"]))
        if "lon_ref" in gps:
            gps_entries.append((3, 2, gps["lon_ref"].encode()))
        if "time" in gps:
            gps_entries.append((7, 5, gps["time"]))
        if "date" in gps:
            gps_entries.append((29, 2, gps["date"].encode()))
    n0 = len(ifd0) + 1 + (1 if gps_entries else 0)
    size = lambda n: 2 + 12 * n + 4
    exif_off = 8 + size(n0)
    gps_off = exif_off + size(len(exif))
    data_base = gps_off + (size(len(gps_entries)) if gps_entries else 0)
    ifd0 = ifd0 + [(0x8769, 4, exif_off)] + ([(0x8825, 4, gps_off)] if gps_entries else [])
    data = bytearray()
    body = _ifd(ifd0, data, data_base) + _ifd(exif, data, data_base)
    if gps_entries:
        body += _ifd(gps_entries, data, data_base)
    tiff = b"II*\x00" + struct.pack("<I", 8) + body + bytes(data)
    payload = b"Exif\x00\x00" + tiff
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload + b"\xff\xd9"


def build_plain_jpeg():
    """A JPEG with no EXIF at all."""
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def build_png():
    import zlib

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def real_position():
    """35 deg 5 min N, 106 deg 39 min W (central Albuquerque, a public place)."""
    return {"lat": [(35, 1), (5, 1), (0, 1)], "lat_ref": "N", "lon": [(106, 1), (39, 1), (0, 1)], "lon_ref": "W",
            "time": [(14, 1), (30, 1), (5, 1)], "date": "2026:12:20"}


def exifread_available():
    try:
        import exifread  # noqa: F401
        return True
    except Exception:
        return False
