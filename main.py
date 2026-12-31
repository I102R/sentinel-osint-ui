"""
FIVE T OSINT Agent - Backend Server
Runs on Render.com (Python 3.10+)
All modules audited June 2026 - paywall tools removed, free tools verified.
"""

from flask import Flask, request, jsonify, Response
from flask_cors import CORS
import subprocess, threading, json, os, time, queue, socket, re
import ipaddress, unicodedata, importlib.util
import urllib.request, urllib.parse, urllib.error
import tempfile, shutil, random
import passwords
from datetime import datetime, timezone

app = Flask(__name__)
app.config['PROPAGATE_EXCEPTIONS'] = True
# Hard ceiling on any request body (photo upload is capped at 10 MB, plus form overhead).
UPLOAD_MAX_BYTES = 10 * 1024 * 1024
app.config['MAX_CONTENT_LENGTH'] = UPLOAD_MAX_BYTES + 512 * 1024

from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

try:
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.server_version = "FIVE-T"
except Exception:
    pass

_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
if _ORIGINS:
    CORS(app, origins=_ORIGINS)
else:
    CORS(app)
    print("[SECURITY][WARNING] ALLOWED_ORIGINS is not set, so any website can call this API. "
          "Set ALLOWED_ORIGINS to the dashboard address(es), comma separated.")


@app.after_request
def _security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp
# Flask-CORS handles CORS headers and OPTIONS preflight on its own. A manual
# after_request/before_request handler previously duplicated the
# Access-Control-Allow-Origin header, which broke login - removed.

jobs = {}
_jobs_lock = threading.Lock()


def new_job(job_id, owner=""):
    with _jobs_lock:
        jobs[job_id] = {
            "status": "running",
            "started": time.time(),
            "results": {},
            # Events are kept in a list (not a consumed queue) so a dropped
            # connection can resume from where it left off.
            "events": [],
            "cond": threading.Condition(),
            "owner": owner,
            "closed": set(),      # modules already finalised at the deadline
            "deadline": None,     # epoch seconds, set when the run starts
        }


# Live buffers so a module that runs out of time can still report what it had
# collected by then (see run_investigation).
_partials = {}


def register_partial(job_id, mod_id, lines):
    """A module calls this right after creating its `lines` list."""
    _partials[(job_id, mod_id)] = lines


def tool_budget(job_id, want, reserve=10):
    """Seconds a slow tool may run: what it asks for, but never past the job's
    shared deadline minus a reserve, so the module can still write its report."""
    job = jobs.get(job_id)
    dl = job.get("deadline") if job else None
    if not dl:
        return want
    return max(5, min(want, int(dl - time.time() - reserve)))


def emit(job_id, event_type, data):
    job = jobs.get(job_id)
    if not job:
        return
    # A module already finalised at the deadline must not report a second time.
    if event_type in ("module_done", "module_error") and data.get("module") in job.get("closed", ()):
        return
    if event_type in ("module_done", "module_error") and data.get("module"):
        sources, status = module_source_summary(job_id, data["module"])
        if event_type == "module_error":
            status = "unavailable"
        elif data.get("partial"):
            status = "partial"
        data["status"] = status
        data["sources"] = sources
        data["live_ok"] = sum(1 for x in sources if x["state"] in ("live", "partial"))
        data["ran_at"] = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    with job["cond"]:
        job["events"].append({"type": event_type, "data": data})
        job["cond"].notify_all()


_CHILD_ENV = dict(os.environ, PYTHONUNBUFFERED="1")  # Python tools print as they go


def _app_commit():
    """Short git commit of the running code. Render sets RENDER_GIT_COMMIT; on a
    developer machine fall back to asking git. 'unknown' when neither works."""
    c = (os.environ.get("RENDER_GIT_COMMIT") or "").strip()
    if not c:
        try:
            r = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=3,
                               cwd=os.path.dirname(os.path.abspath(__file__)))
            c = r.stdout.strip() if r.returncode == 0 else ""
        except Exception:
            c = ""
    return c[:7] if re.fullmatch(r"[0-9a-f]{7,40}", c) else "unknown"


def _sherlock_version():
    try:
        from importlib import metadata
        return metadata.version("sherlock-project")
    except Exception:
        return "not installed"


def mask_ssn(value):
    """Show an SSN as ***-**-1234 (last four only). Works whatever the browser sent: a full number,
    an already-masked one, or an old-style '123-**-****' (whose first three digits are dropped)."""
    digits = re.sub(r"\D", "", str(value or ""))
    if len(digits) in (4, 9):
        return "***-**-" + digits[-4:]
    return "***-**-****"


def clean_case_no(value):
    """Case / matter number: letters, digits, space and . _ # / - only, 40 characters at most."""
    return re.sub(r"[^A-Za-z0-9 ._#/-]", "", str(value or "")).strip()[:40]


APP_COMMIT = _app_commit()
SHERLOCK_VERSION = _sherlock_version()


# ── Per-module source ledger ──────────────────────────────────────────────────
# Every live lookup (web request or command-line tool) records whether it answered,
# failed or ran out of time, against the module that made it. This is what lets each
# card say honestly "live data", "links only", "partial" or "unavailable".
_ctx = threading.local()
_ledger = {}            # (job_id, module_id) -> {source: {"ok","fail","partial","why"}}
_ledger_lock = threading.Lock()


def ledger_context(job_id, mod_id):
    _ctx.key = (job_id, mod_id)


def ctx_wrap(fn):
    """Make a function that runs on another thread count against the same module."""
    key = getattr(_ctx, "key", None)

    def run(*a, **k):
        _ctx.key = key
        return fn(*a, **k)
    return run


def record_source(name, result, why=""):
    """result: 'ok' | 'fail' | 'partial'. Does nothing outside a module's thread."""
    key = getattr(_ctx, "key", None)
    if not key or not name:
        return
    with _ledger_lock:
        s = _ledger.setdefault(key, {}).setdefault(name, {"ok": 0, "fail": 0, "partial": 0, "empty": 0, "why": ""})
        s[result] += 1
        if why and result != "ok":
            s["why"] = str(why)[:160]


def record_unusable(name, why=""):
    """A source answered (HTTP 200) but had nothing usable in it. Moves one 'ok' to 'empty' so
    the card does not claim live data it does not have."""
    key = getattr(_ctx, "key", None)
    if not key or not name:
        return
    with _ledger_lock:
        s = _ledger.get(key, {}).get(name)
        if not s:
            return
        if s["ok"] > 0:
            s["ok"] -= 1
        s["empty"] += 1
        s["why"] = str(why)[:160]


def _cmd_source_name(cmd):
    try:
        if len(cmd) > 2 and cmd[1] == "-m":
            return cmd[2]
        return os.path.basename(str(cmd[0])).replace(".exe", "")
    except Exception:
        return "command"


def module_source_summary(job_id, mod_id):
    """Returns (sources_list, module_status) from the ledger. module_status is one of
    live | partial | unavailable | links (no live lookup was made)."""
    with _ledger_lock:
        raw = {k: dict(v) for k, v in _ledger.get((job_id, mod_id), {}).items()}
    sources = []
    for name, c in raw.items():
        c.setdefault("empty", 0)
        if c["ok"] and not c["fail"] and not c["partial"]:
            state = "live"
        elif not c["ok"] and not c["partial"] and not c["fail"] and c["empty"]:
            state = "empty"          # answered, but nothing usable in the answer
        elif not c["ok"] and not c["partial"]:
            state = "unavailable"
        else:
            state = "partial"
        sources.append({"name": name, "state": state, "ok": c["ok"], "failed": c["fail"],
                        "partial": c["partial"], "empty": c["empty"],
                        "retried": c.get("retried", 0), "retry_why": c.get("retry_why", ""),
                        "why": c["why"] if state != "live" else ""})
    sources.sort(key=lambda x: x["name"])
    if not sources:
        return sources, "links"
    states = {x["state"] for x in sources}
    if not (states & {"live", "partial"}):
        if states == {"empty"}:
            return sources, "links"          # nothing usable came back: only the search links remain
        if states == {"unavailable"}:
            return sources, "unavailable"
        return sources, "partial"            # some answered with nothing, some failed
    if states <= {"live", "empty"}:
        return sources, "live"
    return sources, "partial"


def _run_cmd_timed(cmd, timeout, stamps, src):
    """Same results as run_cmd, and also records (seconds since start, line) for every line the tool
    prints, so the caller can report how long each stage took."""
    t0 = time.monotonic()
    try:
        p = subprocess.Popen(cmd, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="replace", env=_CHILD_ENV, bufsize=1)
    except FileNotFoundError:
        prog = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
        record_source(src, "fail", "not installed on this server")
        return "", f"Command not found: {prog}", 1
    except Exception as e:
        record_source(src, "fail", str(e))
        return "", str(e), 1
    out_lines, err_parts = [], []

    def read_out():
        for ln in p.stdout:
            out_lines.append(ln)
            stamps.append((time.monotonic() - t0, ln.rstrip("\r\n")))

    def read_err():
        err_parts.append(p.stderr.read())
    readers = [threading.Thread(target=read_out, daemon=True), threading.Thread(target=read_err, daemon=True)]
    for t in readers:
        t.start()
    timed_out = False
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        try:
            p.wait(timeout=5)
        except Exception:
            pass
    for t in readers:
        t.join(5)
    stdout, stderr = "".join(out_lines).strip(), "".join(err_parts).strip()
    if timed_out:
        record_source(src, "partial" if stdout else "fail", f"timed out after {timeout}s")
        return stdout, "Timed out", 1
    if p.returncode == 0:
        record_source(src, "ok")
    else:
        err = (stderr or stdout).splitlines()
        record_source(src, "fail", (err[-1] if err else f"exit code {p.returncode}"))
    return stdout, stderr, p.returncode


def run_cmd(cmd, timeout=60, stamps=None):
    # cmd MUST be a list of arguments (no shell). This avoids shell-injection
    # and quoting bugs (e.g. names with apostrophes).
    src = _cmd_source_name(cmd)
    if stamps is not None:
        return _run_cmd_timed(cmd, timeout, stamps, src)
    try:
        r = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=timeout,
                           env=_CHILD_ENV)
        if r.returncode == 0:
            record_source(src, "ok")
        else:
            err = (r.stderr or r.stdout or "").strip().splitlines()
            record_source(src, "fail", (err[-1] if err else f"exit code {r.returncode}"))
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except FileNotFoundError:
        prog = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
        record_source(src, "fail", "not installed on this server")
        return "", f"Command not found: {prog}", 1
    except subprocess.TimeoutExpired as e:
        # Keep whatever the tool printed before the cutoff; callers report it as partial.
        part = e.stdout
        if isinstance(part, bytes):
            part = part.decode("utf-8", "replace")
        record_source(src, "partial" if (part or "").strip() else "fail", f"timed out after {timeout}s")
        return (part or "").strip(), "Timed out", 1
    except Exception as e:
        record_source(src, "fail", str(e))
        return "", str(e), 1

def tool_available(name):
    return shutil.which(name) is not None

# ── HTTP Helpers (stdlib urllib, no shell, no curl) ───────────────────────────
DEFAULT_UA = "fivet-osint"
_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


class HTTPFetchError(Exception):
    """Raised for any non-2xx response, so a refusal (401/403/429) can never be
    mistaken for 'no results'. Carries the status code and a short body."""
    def __init__(self, status, body="", retry_after=None):
        super().__init__(f"HTTP {status}")
        self.status = status
        self.body = body
        self.retry_after = retry_after      # seconds the service asked us to wait, when it said so


# ── One retry for a busy or slow service ──────────────────────────────────────
# Only lookups that name retry=True use this. Never keyed services (a retry could spend a paid or
# limited credit), never POSTs, never the photo download, never command-line tools.
RETRY_WAIT_SECONDS = float(os.environ.get("RETRY_WAIT_SECONDS", 2))
RETRY_AFTER_MAX = 5                   # a longer Retry-After than this: do not retry
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
RETRY_MIN_ATTEMPT_SECONDS = 3         # a second attempt shorter than this is not worth making
RETRY_RESERVE_SECONDS = 2             # left over for the module to write its report


def _is_timeout(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True
    return isinstance(exc, urllib.error.URLError) and isinstance(getattr(exc, "reason", None),
                                                                 (socket.timeout, TimeoutError))


def _parse_retry_after(value):
    """Seconds from a Retry-After header, or None (also None for the date form)."""
    try:
        n = float(str(value).strip())
        return n if n >= 0 else None
    except (TypeError, ValueError):
        return None


def _job_seconds_left():
    """Seconds left on the running job's shared deadline, or None outside a job."""
    key = getattr(_ctx, "key", None)
    job = jobs.get(key[0]) if key else None
    dl = job.get("deadline") if job else None
    return None if not dl else dl - time.time()


def _retry_plan(exc, timeout):
    """(seconds to wait, timeout for the second attempt) when one retry is allowed, else None.
    Allowed for 429, 500, 502, 503, 504 and timeouts, and only if it still fits in the job's time."""
    wait = RETRY_WAIT_SECONDS
    if isinstance(exc, HTTPFetchError):
        if exc.status not in RETRY_STATUSES:
            return None
        if exc.retry_after is not None:
            if exc.retry_after > RETRY_AFTER_MAX:
                return None
            wait = max(wait, exc.retry_after)
    elif not _is_timeout(exc):
        return None
    left = _job_seconds_left()
    if left is None:
        return wait, timeout
    t2 = min(timeout, left - wait - RETRY_RESERVE_SECONDS)
    return (wait, t2) if t2 >= RETRY_MIN_ATTEMPT_SECONDS else None


def _attempt_why(exc):
    return f"HTTP {exc.status}" if isinstance(exc, HTTPFetchError) else short_err(exc)


def record_retry(name, first_why):
    """Note that a request to this source needed a second attempt, so the report can say so."""
    key = getattr(_ctx, "key", None)
    if not key or not name:
        return
    with _ledger_lock:
        s = _ledger.setdefault(key, {}).setdefault(name, {"ok": 0, "fail": 0, "partial": 0, "empty": 0, "why": ""})
        s["retried"] = s.get("retried", 0) + 1
        s["retry_why"] = str(first_why)[:120]


def _get_once(url, hdrs, timeout, ok_statuses):
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        if e.code in ok_statuses:
            return body
        raise HTTPFetchError(e.code, body[:300],
                             _parse_retry_after(e.headers.get("Retry-After") if e.headers else None))


def http_get(url, headers=None, timeout=10, ok_statuses=(), retry=False):
    """GET a URL and return the body as text. Non-2xx responses raise
    HTTPFetchError unless the status is listed in ok_statuses (for APIs that
    return a meaningful JSON body on, say, 404). With retry=True a 429, 5xx or timeout
    is tried once more after a short wait, if the job still has time for it."""
    hdrs = {"User-Agent": DEFAULT_UA}
    if headers:
        hdrs.update(headers)
    host = urllib.parse.urlsplit(url).hostname or url[:40]
    first_why = None
    tmo = timeout
    while True:
        try:
            body = _get_once(url, hdrs, tmo, ok_statuses)
        except Exception as e:
            plan = _retry_plan(e, timeout) if (retry and first_why is None) else None
            if plan:
                first_why = _attempt_why(e)
                time.sleep(plan[0])
                tmo = plan[1]
                continue
            if first_why:
                record_retry(host, first_why)
            record_source(host, "fail", _attempt_why(e))
            raise
        record_source(host, "ok")
        if first_why:
            record_retry(host, first_why)
        return body


def http_get_json(url, headers=None, timeout=10, ok_statuses=(), retry=False):
    return json.loads(http_get(url, headers=headers, timeout=timeout, ok_statuses=ok_statuses, retry=retry))


def log_err(source, exc):
    """Log a non-fatal live-fetch error (source + exception) and continue."""
    print(f"[FETCH-ERR] {source}: {exc}")


def short_err(exc):
    """One-line, key-free description of a failure for investigator-facing text."""
    if isinstance(exc, HTTPFetchError):
        if exc.status == 429:
            return "HTTP 429, rate limited"
        if exc.status in (401, 403):
            return f"HTTP {exc.status}, access refused (key or license needed, or blocked)"
        return f"HTTP {exc.status}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timed out"
    text = str(exc).strip().replace("\n", " ")
    return f"{type(exc).__name__}: {text[:120]}" if text else type(exc).__name__


def source_unavailable(lines, source, exc, hint=""):
    """Say plainly that a live source could not be queried. A failed lookup must
    never read like a clean result in a case file."""
    log_err(source, exc)
    lines.append(f"[!] {source}: UNAVAILABLE ({short_err(exc)}). This is NOT a negative result.")
    lines.append("    Check this source by hand before relying on the absence of a hit.")
    if hint:
        lines.append(f"    {hint}")
    lines.append("")


def http_post(url, data=None, headers=None, timeout=12):
    """POST to a URL and return the body as text. `data` may be a dict (form-
    urlencoded) or bytes/str. Non-2xx responses raise HTTPFetchError."""
    hdrs = {"User-Agent": "Mozilla/5.0"}
    if headers:
        hdrs.update(headers)
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
    elif isinstance(data, str):
        body = data.encode()
    else:
        body = data
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    host = urllib.parse.urlsplit(url).hostname or url[:40]
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
        record_source(host, "ok")
        return text
    except urllib.error.HTTPError as e:
        try:
            err_body = e.read().decode("utf-8", "replace")
        except Exception:
            err_body = ""
        record_source(host, "fail", f"HTTP {e.code}")
        raise HTTPFetchError(e.code, err_body[:300])
    except Exception as e:
        record_source(host, "fail", short_err(e))
        raise


# ── Input safety + text helpers ───────────────────────────────────────────────
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


def fold_accents(text):
    """Munoz for Muñoz, Pena for Peña. Most people-finder sites index names
    without accents, so an accented search misses records filed without them."""
    return "".join(c for c in unicodedata.normalize("NFKD", text or "") if not unicodedata.combining(c))


def slugify(text):
    """Lower-case, accent-free, hyphenated slug for people-finder URL paths."""
    s = fold_accents(text).strip().lower().replace(" ", "-")
    return re.sub(r"[^a-z0-9\-]", "", s)


def valid_hostname(text):
    return bool(text) and bool(_HOST_RE.match(text.strip()))


def valid_ip(text):
    try:
        ipaddress.ip_address((text or "").strip())
        return True
    except ValueError:
        return False


def safe_arg(text):
    """True when a value is safe to pass as a single CLI argument: no leading
    dash (option injection), no whitespace or control characters, bounded."""
    t = text or ""
    return 0 < len(t) <= 128 and not t.startswith("-") and not re.search(r"[\s\x00-\x1f]", t)


def ip_is_public(ip_text):
    try:
        ip = ipaddress.ip_address(ip_text.split("%")[0])
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)


def host_is_public(host):
    """True only if EVERY address the host resolves to is public. Blocks the
    server from being aimed at localhost, cloud metadata, or internal networks."""
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    return bool(infos) and all(ip_is_public(i[4][0]) for i in infos)


class _PublicOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlparse(newurl)
        if p.scheme not in ("http", "https") or not host_is_public(p.hostname or ""):
            raise urllib.error.URLError("redirect to a non-public address blocked")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_public_bytes(url, max_bytes=10 * 1024 * 1024, timeout=15):
    """Fetch a user-supplied URL for analysis, refusing non-http(s) schemes and
    any address that is not public (including via redirects)."""
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs are allowed")
    if not host_is_public(p.hostname):
        raise ValueError("URL points to a non-public address")
    opener = urllib.request.build_opener(_PublicOnlyRedirect)
    # A normal browser identity: do not announce "fivet-osint" to a site that may
    # belong to the person being investigated.
    req = urllib.request.Request(url, headers={"User-Agent": _BROWSER_UA})
    try:
        with opener.open(req, timeout=timeout) as r:
            data = r.read(max_bytes)
        record_source(p.hostname, "ok")
        return data
    except Exception as e:
        record_source(p.hostname, "fail", short_err(e))
        raise


# ── DNS / WHOIS without system binaries ───────────────────────────────────────
# Render's Python runtime usually has no `dig` or `whois`; those calls used to
# fail silently and read as "no records". DNS-over-HTTPS and RDAP need no keys.
_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}


def doh_query(name, rtype, timeout=8):
    url = ("https://cloudflare-dns.com/dns-query?name=" + urllib.parse.quote(name, safe="")
           + "&type=" + rtype)
    data = http_get_json(url, headers={"Accept": "application/dns-json"}, timeout=timeout, retry=True)
    want = _DNS_TYPES.get(rtype)
    return [a.get("data", "") for a in data.get("Answer", []) if a.get("type") == want]


def dns_lookup(name, rtype):
    """Return (records, source). Uses dig when installed, else DNS-over-HTTPS."""
    if tool_available("dig"):
        out, _, rc = run_cmd(["dig", "+short", rtype, name], timeout=15)
        if rc == 0:
            return [l for l in out.splitlines() if l.strip()], "dig"
    return doh_query(name, rtype), "DNS-over-HTTPS (Cloudflare)"


def _vcard_fn(entity):
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item and item[0] == "fn":
                return str(item[3])
    except Exception:
        pass
    return ""


def rdap_lookup(kind, value):
    """RDAP (the successor to WHOIS): free, no key. kind is 'domain' or 'ip'."""
    data = http_get_json("https://rdap.org/" + kind + "/" + urllib.parse.quote(value, safe=""),
                         headers={"Accept": "application/rdap+json, application/json"}, timeout=15, retry=True)
    out = []
    if kind == "domain":
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        out.append(f"Domain:      {data.get('ldhName', value)}")
        out.append(f"Created:     {events.get('registration', 'N/A')}")
        out.append(f"Updated:     {events.get('last changed', 'N/A')}")
        out.append(f"Expires:     {events.get('expiration', 'N/A')}")
        out.append(f"Status:      {', '.join(data.get('status', [])) or 'N/A'}")
        registrar = registrant = ""
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            fn = _vcard_fn(ent)
            if "registrar" in roles and fn:
                registrar = fn
            if "registrant" in roles and fn:
                registrant = fn
        out.append(f"Registrar:   {registrar or 'N/A'}")
        out.append(f"Registrant:  {registrant or 'not published (privacy or redaction)'}")
        ns = [n.get("ldhName", "") for n in data.get("nameservers", []) if n.get("ldhName")]
        if ns:
            out.append(f"Nameservers: {', '.join(ns[:6])}")
    else:
        out.append(f"Network:     {data.get('name', 'N/A')} ({data.get('handle', 'N/A')})")
        out.append(f"Range:       {data.get('startAddress', '?')} to {data.get('endAddress', '?')}")
        out.append(f"Country:     {data.get('country', 'N/A')}")
        for ent in data.get("entities", []):
            fn = _vcard_fn(ent)
            if fn:
                out.append(f"Entity:      {fn} ({', '.join(ent.get('roles', []))})")
    return out


def geoip_lookup(ip):
    """IP geolocation: ipwho.is first, ipapi.co only as a fallback (ipapi.co's free
    tier is now a small daily trial). Raises RuntimeError listing every failure
    when both providers are unavailable."""
    errors = []
    try:
        d = http_get_json("https://ipwho.is/" + urllib.parse.quote(ip, safe=""), timeout=8, retry=True)
        if d.get("success") is False:
            raise ValueError(d.get("message", "lookup failed"))
        conn = d.get("connection") or {}
        return {"ip": d.get("ip", ip), "city": d.get("city"), "region": d.get("region"),
                "country": d.get("country"), "org": conn.get("org") or conn.get("isp"),
                "timezone": (d.get("timezone") or {}).get("id"), "lat": d.get("latitude"),
                "lon": d.get("longitude"), "source": "ipwho.is"}
    except Exception as e:
        errors.append(f"ipwho.is: {short_err(e)}")
    try:
        d = http_get_json("https://ipapi.co/" + urllib.parse.quote(ip, safe="") + "/json/", timeout=8, retry=True)
        if d.get("error"):
            raise ValueError(d.get("reason") or "provider error")
        return {"ip": d.get("ip", ip), "city": d.get("city"), "region": d.get("region"),
                "country": d.get("country_name"), "org": d.get("org"),
                "timezone": d.get("timezone"), "lat": d.get("latitude"),
                "lon": d.get("longitude"), "source": "ipapi.co (fallback)"}
    except Exception as e:
        errors.append(f"ipapi.co: {short_err(e)}")
    raise RuntimeError("; ".join(errors))


# ── Vehicle: live VIN decode (NHTSA vPIC, free, no key) ───────────────────────
def nhtsa_decode_vin(vin):
    data = http_get_json("https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/"
                         + urllib.parse.quote(vin, safe="") + "?format=json", timeout=12, retry=True)
    r = (data.get("Results") or [{}])[0]
    wanted = [("Year", "ModelYear"), ("Make", "Make"), ("Model", "Model"), ("Trim", "Trim"),
              ("Body", "BodyClass"), ("Type", "VehicleType"), ("GVWR", "GVWR"),
              ("Drive", "DriveType"), ("Fuel", "FuelTypePrimary"),
              ("Plant country", "PlantCountry"), ("Manufacturer", "Manufacturer")]
    out = []
    for label, key in wanted:
        v = (r.get(key) or "").strip()
        if v:
            out.append(f"{(label + ':'):<15}{v}")
    ec = (r.get("ErrorCode") or "").strip()
    if ec == "0":
        out.append(f"{'VIN check:':<15}check digit valid")
    elif ec:
        out.append(f"{'VIN check:':<15}NHTSA flagged issues (code {ec}): {(r.get('ErrorText') or '')[:160]}")
    return out


# ── Username / email scanners (honest about what ran) ─────────────────────────
SHERLOCK_LIVE_LIST_URL = ("https://raw.githubusercontent.com/sherlock-project/sherlock/master/"
                          "sherlock_project/resources/data.json")

# Pass 1: the sites most useful for locating a person in the US. These are Sherlock's own
# site names (matched without regard to upper/lower case). Any name missing from the list
# in use is reported on the card as NOT checked.
SHERLOCK_PRIORITY = [
    # social
    "Instagram", "Twitter", "TikTok", "Snapchat", "Reddit", "Pinterest", "LinkedIn", "YouTube",
    "Twitch", "tumblr", "threads", "Bluesky", "Telegram", "Discord", "Kik", "Myspace", "Flickr",
    "Gab", "VK", "Kick",
    # payment and creator pages
    "Venmo", "CashApp", "Patreon", "Gumroad", "BuyMeACoffee", "Linktree",
    # marketplace
    "Poshmark", "Grailed",
    # gaming
    "Steam Community (User)", "Xbox Gamertag", "Roblox", "Minecraft", "PSNProfiles.com",
    "Chess", "Lichess",
    # profile and forum sites
    "Gravatar", "GitHub", "Imgur", "Medium", "SoundCloud", "Spotify", "Vimeo", "Strava",
]
SHERLOCK_SITE_TIMEOUT = 8          # seconds to wait per site
# Sites that are not a social account. HudsonRock looks a name up in stolen infostealer data;
# BreachSta.rs Forum is a data-leak forum. Pastebin and Justpaste stay in.
SHERLOCK_EXCLUDE = {"hudsonrock", "breachsta.rs forum"}


def _sherlock_list_ok(d):
    """True when a downloaded site list has the shape Sherlock needs."""
    if not isinstance(d, dict):
        return False
    sites = {k: v for k, v in d.items() if k != "$schema"}
    return len(sites) >= 100 and all(
        isinstance(v, dict) and isinstance(v.get("url"), str) and "errorType" in v
        for v in sites.values())


def _sherlock_site_lists():
    """Candidate site lists in order of preference: the live list from GitHub, then the
    list bundled with the installed Sherlock. Returns (candidates, notes) where each
    candidate is (source, sites) and notes explains why a list was not usable."""
    cands, notes = [], {}
    try:
        d = http_get_json(SHERLOCK_LIVE_LIST_URL, timeout=15, retry=True)
        if _sherlock_list_ok(d):
            cands.append(("live", d))
        else:
            notes["live"] = "the downloaded file did not look like a site list"
    except Exception as e:
        notes["live"] = short_err(e)
    try:
        spec = importlib.util.find_spec("sherlock_project")
        folder = list(spec.submodule_search_locations)[0]
        with open(os.path.join(folder, "resources", "data.json"), encoding="utf-8") as f:
            d = json.load(f)
        if _sherlock_list_ok(d):
            cands.append(("bundled", d))
        else:
            notes["bundled"] = "the bundled file did not look like a site list"
    except Exception as e:
        notes["bundled"] = short_err(e) if isinstance(e, HTTPFetchError) else (str(e) or type(e).__name__)
    return cands, notes


def _split_sherlock_sites(sites):
    """Returns (priority_sites, other_sites_in_random_order, missing_priority_names).
    Adult sites and the excluded non-account sites are left out of both passes."""
    clean = {k: v for k, v in sites.items()
             if k != "$schema" and not v.get("isNSFW") and k.lower() not in SHERLOCK_EXCLUDE}
    by_lower = {k.lower(): k for k in clean}
    pass1, missing = {}, []
    for name in SHERLOCK_PRIORITY:
        key = by_lower.get(name.lower())
        if key:
            pass1[key] = clean[key]
        else:
            missing.append(name)
    rest = [(k, v) for k, v in clean.items() if k not in pass1]
    random.shuffle(rest)
    return pass1, dict(rest), missing


def _sherlock_run(cmd, target, ordered_sites, tmp, budget):
    """Run ONE Sherlock process over the sites in the given order (priority sites first,
    then the rest in random order). One process, because every Sherlock start costs
    about 10 seconds (imports plus an update check on GitHub). Sherlock prints its
    results in list order, so the priority sites come out first."""
    path = os.path.join(tmp, "sites.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(ordered_sites, f)
    stamps = []
    t_start = time.monotonic()
    so, se, rc = run_cmd(cmd + [target, "--json", path, "--timeout", str(SHERLOCK_SITE_TIMEOUT),
                                "--print-all", "--no-color", "--folderoutput", tmp], timeout=budget, stamps=stamps)
    elapsed = time.monotonic() - t_start
    seen = {}   # site name -> ("found", line) | ("notfound", "") | ("error", reason)
    for line in strip_ansi(so).splitlines():
        line = line.strip()
        if line.startswith("[+] "):
            seen[line[4:].partition(": ")[0].strip()] = ("found", line)
        elif line.startswith("[-] "):
            name, _, msg = line[4:].partition(": ")
            msg = msg.strip()
            seen[name.strip()] = ("notfound", "") if msg.startswith("Not Found") else ("error", msg or "no answer")
    err_text = (strip_ansi(se) or strip_ansi(so)).strip().splitlines()
    return {"seen": seen, "timed_out": se == "Timed out", "rc": rc,
            "reason": (err_text[-1][:200] if err_text else f"exit code {rc}"),
            "stamps": stamps, "elapsed": elapsed}


def _sherlock_timing(run, names1, names2, budget):
    """One line: how long startup, pass 1 and pass 2 each took. Measured by when Sherlock printed
    its lines, so a pass includes time spent waiting on slow sites."""
    stamps = run.get("stamps") or []
    total = run.get("elapsed")
    if not stamps or total is None:
        return "[SHERLOCK TIMING] not measured on this run."
    secs = lambda x: f"{int(round(x))}s"
    banner = next((t for t, l in stamps if l.startswith("[*] Checking username")), None)
    done_at = {}
    for t, l in stamps:
        if l.startswith("[+] ") or l.startswith("[-] "):
            done_at[l[4:].partition(": ")[0].strip()] = t
    if banner is None and done_at:
        banner = min(done_at.values())
    if banner is None:
        return (f"[SHERLOCK TIMING] Startup did not finish: no site check began in {secs(total)}"
                + (f" (stopped at the {budget}s limit)." if run.get("timed_out") else "."))
    got1 = [done_at[n] for n in names1 if n in done_at]
    got2 = [n for n in names2 if n in done_at]
    parts = [f"Startup {secs(banner)} (before the first site check began)."]
    if len(got1) == len(names1) and names1:
        p1_end = max(got1)
        parts.append(f"Pass 1 {secs(p1_end - banner)} ({len(names1)} of {len(names1)} sites).")
    else:
        p1_end = None
        parts.append(f"Pass 1 did not finish ({len(got1)} of {len(names1)} sites reported).")
    if names2:
        if p1_end is None:
            parts.append("Pass 2 never started.")
        else:
            end_note = f"; stopped at the {budget}s limit" if run.get("timed_out") else ""
            parts.append(f"Pass 2 {secs(max(total - p1_end, 0))} ({len(got2)} of {len(names2)} sites{end_note}).")
    parts.append(f"Total {secs(total)}.")
    return "[SHERLOCK TIMING] " + " ".join(parts)


def _sherlock_pass_view(run, names):
    """The slice of a run that belongs to one pass (a set of site names)."""
    found, errors, notfound = [], [], 0
    for n in names:
        st = run["seen"].get(n)
        if not st:
            continue
        if st[0] == "found":
            found.append(st[1])
        elif st[0] == "error":
            errors.append((n, st[1]))
        else:
            notfound += 1
    return {"found": found, "errors": errors, "total": len(names),
            "checked": len(found) + len(errors) + notfound}


def _sherlock_label(title, v, run, budget, extra=None, username=None):
    head = f"[SHERLOCK {title}]"
    unreached = ""
    if v["errors"]:
        shown = ", ".join(n for n, _ in v["errors"][:12])
        more = f" and {len(v['errors']) - 12} more" if len(v["errors"]) > 12 else ""
        unreached = (f" Could not check {len(v['errors'])} (timeout, blocked or error): {shown}{more}. "
                     "These are NOT negative results.")
    left = v["total"] - v["checked"]
    hits = f"Found {len(v['found'])} possible account(s) (existence only; confirm each by hand)."
    out = []
    if left == 0:
        out.append(f"{head} COMPLETE. Checked {v['checked']} of {v['total']} sites. {hits} "
                   f"Sites that block bots are missed, so no result is not proof of absence.{unreached}")
    elif v["checked"] == 0 and not run["timed_out"]:
        out.append(f"{head} FAILED: {run['reason']}. All {v['total']} sites were NOT checked. NOT a negative result.")
    elif v["checked"] == 0:
        out.append(f"{head} NOT STARTED: time ran out before this pass began. All {v['total']} sites were "
                   "NOT checked. NOT a negative result.")
    elif run["timed_out"]:
        out.append(f"{head} PARTIAL. Checked {v['checked']} of {v['total']} sites before the {budget}s limit; "
                   f"{left} sites were NOT checked. NOT a negative result. {hits}{unreached}")
    else:
        out.append(f"{head} INCOMPLETE. Sherlock stopped after {v['checked']} of {v['total']} sites "
                   f"({run['reason']}); {left} sites were NOT checked. NOT a negative result. {hits}{unreached}")
    out.extend(_label_registered_only(v["found"], username))
    if extra:
        out.append(extra)
    return out


# These sites only say whether a name is taken. There is no profile page to open, so the
# address Sherlock prints would send the investigator to the site's front page or an API.
_REGISTERED_ONLY = {"discord", "minecraft"}


def _no_profile_page(url, username):
    """True when the address a hit points to cannot be a profile page: a bare home page (the
    address does not contain the username at all) or an API / JSON address."""
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False
    host, path = (p.netloc or "").lower(), (p.path or "").lower()
    name = (username or "").lower()
    if name and name not in url.lower() and urllib.parse.quote(name, safe="").lower() not in url.lower():
        return True
    if re.search(r"(^|\.)api[0-9-]*\.", host):
        return True
    if re.search(r"(^|/)api([-_.][a-z0-9]+)?(/|$)", path) or re.search(r"(^|/)json(/|$)", path) or path.endswith(".json"):
        return True
    return False


def _label_registered_only(found_lines, username=None):
    out = []
    for line in found_lines:
        name, _, url = (line[4:].partition(": ") if line.startswith("[+] ") else ("", "", ""))
        name, url = name.strip(), url.strip()
        if name and (name.lower() in _REGISTERED_ONLY or _no_profile_page(url, username)):
            out.append(f"[+] {name}: name is registered, no public profile page to open")
        else:
            out.append(line)
    return out


def _sherlock_lines(target, cmd, budget, checked_out=None):
    """Priority sites first (pass 1), then every other site in random order (pass 2),
    all in one Sherlock run limited to `budget` seconds. Each pass is labelled with
    exactly what was and was not checked."""
    out = []
    tmp = tempfile.mkdtemp(prefix="fivet_sh_")
    try:
        cands, notes = _sherlock_site_lists()
        if not cands:
            out.append("[SHERLOCK] FAILED: no site list available (live list: "
                       f"{notes.get('live', 'n/a')}; bundled list: {notes.get('bundled', 'n/a')}). "
                       "NOT a negative result.")
            out.append("")
            return out
        run = used = fell_back_why = None
        for i, (source, sites) in enumerate(cands):
            pass1, rest, missing = _split_sherlock_sites(sites)
            if not pass1:
                fell_back_why = "no priority site was found in the list"
                continue
            ordered = dict(pass1)
            ordered.update(rest)
            run = _sherlock_run(cmd, target, ordered, tmp, budget)
            used = (source, len(ordered), missing, set(pass1), set(rest))
            if not run["seen"] and not run["timed_out"] and i + 1 < len(cands):
                fell_back_why = f"Sherlock could not use the {source} list ({run['reason']})"
                continue
            break
        if run is None:
            out.append("[SHERLOCK] FAILED: no usable site list. NOT a negative result.")
            out.append("")
            return out
        if checked_out is not None:
            # Sites that really got an answer (found or not found). Sites that errored or were
            # never reached are left out so the caller can offer a manual link for them.
            checked_out.update(n for n, st in run["seen"].items() if st[0] in ("found", "notfound"))
        source, n_sites, missing, names1, names2 = used
        if source == "live":
            out.append(f"[SHERLOCK SITE LIST] live list from GitHub, {n_sites} sites. Adult sites, HudsonRock "
                       "(a stolen-data lookup) and BreachSta.rs Forum (a data-leak forum) are left out.")
        else:
            why = ("the live list could not be used: " + notes["live"]) if notes.get("live") \
                else (fell_back_why or "unknown reason")
            out.append(f"[SHERLOCK SITE LIST] BUNDLED list, {n_sites} sites (older than the live list, so "
                       f"newer sites are missing). Why: {why}. Adult sites, HudsonRock (a stolen-data "
                       f"lookup) and BreachSta.rs Forum (a data-leak forum) are left out.")
        if missing:
            out.append("[SHERLOCK] Priority sites not in this list, so NOT checked: " + ", ".join(missing) + ".")
        out.append("")
        out.extend(_sherlock_label(f"PASS 1: priority sites ({len(names1)})",
                                   _sherlock_pass_view(run, names1), run, budget, username=target))
        out.append("")
        if names2:
            out.extend(_sherlock_label(f"PASS 2: all other sites ({len(names2)})",
                                       _sherlock_pass_view(run, names2), run, budget,
                                       extra="Sites are checked in random order. Running again may check "
                                             "sites missed this time.", username=target))
            out.append("")
        out.append(_sherlock_timing(run, names1, names2, budget))
        out.append("")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def _maigret_lines(target, budget):
    out = []
    mcmd = ["maigret"] if tool_available("maigret") else ["python3", "-m", "maigret"]
    mo, me, mrc = run_cmd(mcmd + [target, "--top-sites", "50", "--no-color"], timeout=budget)
    mfound = [l.strip() for l in strip_ansi(mo).splitlines() if l.strip().startswith("[+]")]
    if me == "Timed out":
        out.append(f"[MAIGRET] TIMED OUT after {budget}s. {len(mfound)} account(s) found before the cutoff; "
                   "the remaining sites were NOT checked. NOT a negative result.")
        out.extend(mfound[:60])
    elif mfound:
        out.append(f"[MAIGRET] {len(mfound)} possible account(s)")
        out.extend(mfound[:60])
    else:
        out.append("[MAIGRET] ran, no accounts reported. This covers only Maigret's top 50 sites and is not proof "
                   "of absence." if mrc == 0 else "[MAIGRET] FAILED. NOT a negative result.")
    out.append("")
    return out


def run_username_scanners(target, job_id=None, checked_out=None):
    """Run Sherlock and Maigret at the same time (they used to run one after the
    other, up to 4 minutes, past the job deadline). Each gets a time budget that
    ends before the deadline so its partial findings can still be reported."""
    if not safe_arg(target):
        return ["Scanners skipped: a username cannot start with '-' or contain spaces.", ""]
    cmd = None
    if tool_available("sherlock"):
        cmd = ["sherlock"]
    elif importlib.util.find_spec("sherlock_project") is not None:
        cmd = ["python3", "-m", "sherlock_project"]
    elif importlib.util.find_spec("sherlock") is not None:
        cmd = ["python3", "-m", "sherlock"]
    have_maigret = tool_available("maigret") or importlib.util.find_spec("maigret") is not None

    results = {}
    threads = []

    def go(key, fn, *args):
        try:
            results[key] = fn(*args)
        except Exception as e:
            log_err(f"{key} scanner", e)
            results[key] = [f"[{key.upper()}] FAILED ({short_err(e)}). NOT a negative result.", ""]

    if cmd:
        threads.append(threading.Thread(target=ctx_wrap(go), args=("sherlock", _sherlock_lines, target, cmd,
                                                         tool_budget(job_id, 120), checked_out)))
    if have_maigret:
        threads.append(threading.Thread(target=ctx_wrap(go), args=("maigret", _maigret_lines, target,
                                                         tool_budget(job_id, 120))))
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    out = []
    if cmd:
        out += results.get("sherlock", [])
    else:
        out += ["[SHERLOCK] NOT INSTALLED on this server, so it did not run. Use the manual links below.", ""]
    if have_maigret:
        out += results.get("maigret", [])
    else:
        out += ["[MAIGRET] not installed (optional).", ""]
    return out


def run_holehe(email, job_id=None):
    """Return (used_sites, status_text). Output is parsed from the [+] lines only;
    the old code discarded any output containing the word 'holehe', which the
    tool's own banner always includes."""
    if not safe_arg(email):
        return [], "skipped (unsafe value)"
    if tool_available("holehe"):
        cmd = ["holehe", "--only-used", "--no-color", email]
    elif importlib.util.find_spec("holehe") is not None:
        cmd = ["python3", "-c",
               "import sys; sys.argv=['holehe']+sys.argv[1:]; from holehe.core import main; main()",
               "--only-used", "--no-color", email]
    else:
        return [], "NOT INSTALLED on this server, so it did not run"
    budget = tool_budget(job_id, 150)
    so, se, rc = run_cmd(cmd, timeout=budget)
    used = [strip_ansi(l).strip() for l in so.splitlines() if strip_ansi(l).strip().startswith("[+]")]
    limited = sum(1 for l in so.splitlines() if strip_ansi(l).strip().startswith("[x]"))
    if se == "Timed out":
        return used, (f"TIMED OUT after {budget}s. The sites listed below were checked before the cutoff; "
                      "the rest were NOT checked. NOT a negative result")
    if used:
        return used, ("ran" + (f"; {limited} site(s) rate limited" if limited else ""))
    if rc != 0:
        return [], "FAILED (" + ((strip_ansi(se) or strip_ansi(so)).strip().splitlines() or [f"exit code {rc}"])[-1][:160] + ")"
    return [], ("ran, no registered accounts found. This covers only the sites Holehe checks and is not "
                "proof of absence" + (f" ({limited} site(s) were rate limited, so NOT checked)" if limited else ""))


# ── Name Parser Helper ────────────────────────────────────────────────────────
def parse_name_location(target):
    US_STATES = {
        'AL','AK','AZ','AR','CA','CO','CT','DE','FL','GA','HI','ID','IL','IN',
        'IA','KS','KY','LA','ME','MD','MA','MI','MN','MS','MO','MT','NE','NV',
        'NH','NJ','NM','NY','NC','ND','OH','OK','OR','PA','RI','SC','SD','TN',
        'TX','UT','VT','VA','WA','WV','WI','WY','DC'
    }
    target = (target or "").strip()
    state = ""
    city = ""

    if "," in target:
        # Trust the comma form: "Name, City ST" (or "Name, City", or "Name, ST").
        name_part, _, rest = target.partition(",")
        name_part = name_part.strip()
        location_part = rest.strip()
        loc_tokens = location_part.split()
        if loc_tokens and loc_tokens[-1].upper() in US_STATES:
            state = loc_tokens[-1].upper()
            city = " ".join(loc_tokens[:-1]).strip()
        else:
            city = location_part
    else:
        tokens = target.split()
        # Only peel a trailing token when it is a real 2-letter state code.
        if len(tokens) >= 2 and tokens[-1].upper() in US_STATES:
            state = tokens[-1].upper()
            remainder = tokens[:-1]
            # A state code was present, so a further trailing token MAY be a
            # city - but only if doing so still leaves a first + last name.
            # This prevents "John Smith TX" from treating "Smith" as the city.
            if len(remainder) >= 3:
                city = remainder[-1]
                name_part = " ".join(remainder[:-1]).strip()
            else:
                name_part = " ".join(remainder).strip()
        else:
            # No trailing state code: keep the whole remainder as the name.
            name_part = target
        location_part = (city + " " + state).strip()

    name_words = name_part.split()
    first = name_words[0] if name_words else ""
    last = name_words[-1] if len(name_words) > 1 else ""
    return name_part, location_part, first, last, state, city


# ── Partial-DOB Helpers ───────────────────────────────────────────────────────
_MONTHS = {"january","february","march","april","may","june","july","august",
           "september","october","november","december",
           "jan","feb","mar","apr","jun","jul","aug","sep","sept","oct","nov","dec"}

def dob_is_full_date(dob):
    """True only for a complete numeric date (MM/DD/YYYY or similar) that is safe
    to hand to a site's dob= parameter. Partial forms (MM/YYYY, 'March 1987')
    return False so callers echo them verbatim instead of mangling them."""
    d = (dob or "").strip()
    if not d:
        return False
    parts = re.split(r"[/\-.]", d)
    if len(parts) == 3 and all(p.strip().isdigit() for p in parts):
        return True
    return False

def dob_born_hint(dob):
    """Return a 'born <as entered>' filter hint, echoing the DOB exactly as the
    investigator typed it (partial or full). Empty string when no DOB."""
    d = (dob or "").strip()
    return f"born {d}" if d else ""


# ── Person Resolver ───────────────────────────────────────────────────────────
def resolve_person(target, extra=None):
    """Normalize a person target into a bundle the person-modules build URLs and
    dorks from. When structured name parts are supplied in `extra`, the free-text
    name parser is bypassed for the name (location still comes from extra.city/
    state, falling back to the parsed location). Name-only searches keep today's
    behavior exactly.

    Returned dict keys:
      first, middle, paternal, maternal
      surnames        list of surnames to search under (BOTH when paternal AND
                      maternal are present - DBs index Hispanic subjects under
                      either - else the single known/parsed surname)
      first_last      list of (first, surname) pairs for {first}-{last} style URLs
      name_orderings  list of full-name strings; two orderings ("Pat Mat" and
                      "Mat Pat") when both surnames present, else one
      primary_name    name_orderings[0] (display / single-name fallback)
      last_primary    paternal when present (single last name where one is needed)
      state, city, location_part
      structured      True when structured name parts drove the result
    """
    extra = extra or {}
    first    = (extra.get("first") or "").strip()
    middle   = (extra.get("middle") or "").strip()
    paternal = (extra.get("paternal") or "").strip()
    maternal = (extra.get("maternal") or "").strip()

    p_name, p_location, p_first, p_last, p_state, p_city = parse_name_location(target)

    structured = bool(first or middle or paternal or maternal)

    if structured:
        # Structured parts take precedence; parser is bypassed for the name.
        base = " ".join(w for w in [first, middle] if w).strip()
        if paternal and maternal:
            surnames = [paternal, maternal]
            name_orderings = [
                " ".join(w for w in [base, paternal, maternal] if w).strip(),
                " ".join(w for w in [base, maternal, paternal] if w).strip(),
            ]
            last_primary = paternal
        elif paternal or maternal:
            single = paternal or maternal
            surnames = [single]
            name_orderings = [" ".join(w for w in [base, single] if w).strip()]
            last_primary = single
        else:
            # Structured first/middle only: fall back to the surname parsed from
            # the quick-entry box so URL builders never receive an empty surname.
            use_last = bool(p_last) and p_last.lower() not in base.lower().split()
            surnames = [p_last] if use_last else []
            name_orderings = [" ".join(w for w in [base, p_last if use_last else ""] if w).strip()] if (base or use_last) else []
            last_primary = p_last if use_last else ""
        state = (extra.get("state") or p_state or "").strip()
        city  = (extra.get("city") or p_city or "").strip()
    else:
        # Legacy free-text path - single ordering, exactly as before.
        first = p_first
        surnames = [p_last] if p_last else []
        name_orderings = [p_name] if p_name else []
        last_primary = p_last
        state = (extra.get("state") or p_state or "").strip()
        city  = (extra.get("city") or p_city or "").strip()

    if not name_orderings:
        name_orderings = [p_name] if p_name else [target.strip()]

    first_last = [(first, s) for s in surnames] if (first and surnames) else []
    location_part = " ".join(w for w in [city, state] if w).strip()

    return {
        "first": first, "middle": middle,
        "paternal": paternal, "maternal": maternal,
        "surnames": surnames,
        "first_last": first_last,
        "name_orderings": name_orderings,
        "primary_name": name_orderings[0] if name_orderings else target.strip(),
        "last_primary": last_primary,
        "state": state, "city": city, "location_part": location_part,
        "structured": structured,
    }


# ══════════════════════════════════════════════════════════════════════════════
# CURATED DORK REFERENCE - TUNABLE KNOBS (PERSON target type)
# ──────────────────────────────────────────────────────────────────────────────
# LAYER 1: domain knowledge. To tune dork output over time, edit these lists -
# adding a site or a term is a one-line change here. The assembly logic in
# build_person_dorks() (LAYER 2) weaves the subject's entered fields into these
# patterns. Nothing here executes a search; output is query text for a human.
# ══════════════════════════════════════════════════════════════════════════════

# Spanish-language life-event / obituary terms (Spanish category - toggle-gated).
SPANISH_TERMS = [
    "obituario", "funeraria", "servicios funerarios", "esquela", "en memoria",
    "quinceañera", "bautizo", "boda", "misa",
]

# Crash / incident vocabulary (Crash & Incident category).
CRASH_INCIDENT_TERMS = [
    "accident", "crash", "collision", "hit and run", "DWI", "DUI",
    "citation", "booking", "arrest",
]

# Generic employment vocabulary. The SPECIFIC employer comes from the employer
# form field, never a hard-coded company list.
EMPLOYMENT_TERMS = [
    "employer", "works", "works at", "employed at", "employed by",
]

# Address / residency vocabulary (Identity & Address category).
ADDRESS_TERMS = [
    "address", "lives in", "resident of", "current address", "domicile",
]

# URL-path fragments for inurl: precision dorks (Precision category).
URL_PATH_KEYWORDS = [
    "profile", "person", "record", "detail", "obituary", "obituaries",
    "memorial", "inmate", "offender", "booking", "arrest",
]

# Major social platforms for exact-name site: dorks (Social category).
SOCIAL_DOMAINS = [
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "tiktok.com", "reddit.com",
]

# Common consumer email providers (Social category email-provider dork).
EMAIL_PROVIDER_DORK = ('"@gmail.com" OR "@yahoo.com" OR "@hotmail.com" '
                       'OR "@outlook.com"')

# Loose (UNQUOTED) concept OR-blocks for Google dorks. Mode 6 rule: concepts
# like address / employment are expressed as loose single words, never as a
# stack of quoted phrases - quoting forces Google to require every phrase
# verbatim and the query returns nothing. Edit these to tune concept coverage.
ADDRESS_LOOSE = "address OR residence OR lives"
EMPLOYMENT_LOOSE = "employer OR works OR employed"

# ── BANNED SITES ────────────────────────────────────────────────────────────
# Sites that never yield usable subject data. Matched as a case-insensitive
# SUBSTRING against every generated URL, so a bare domain blocks all paths on
# it. Editable: add a domain here to ban it everywhere in one place. is_banned()
# is the single choke point every link list is filtered through.
BANNED_SITES = [
    # Mode 1 - low-yield SEO aggregators (generic ad-filled "records for NAME"
    # landing pages, not data).
    "countyoffice.org",
    "publicrecords.online",
    "propwire.com",          # name-only owner search returns a generic teaser
    # Mode 2 - paywall teases (blur the data, then charge). Listed defensively:
    # even if not currently emitted, they can never sneak back in.
    "spokeo.com",
    "beenverified.com",
    "intelius.com",
    "truthfinder.com",
    "peoplefinders.com",
    "instantcheckmate.com",
    # Mode 3 - monetized mugshot farms. Redundant with our dedicated
    # court/booking tools and low-value (ad-filled, pay-to-remove).
    "arrestfacts.com",
    "bustedmugshots.com",
    "mugshots.com",
    # Defunct - acquired/shut down via Daniel's Law settlement; now returns a
    # legal notice instead of subject data. Banned defensively so they can
    # never be regenerated.
    "peekyou.com",
    "radaris.com",
]


def dork_year(dob):
    """Extract a 4-digit year (19xx/20xx) from a full or partial DOB string,
    or '' if none is present. Used by precision co-occurrence dorks."""
    m = re.search(r"\b(19|20)\d{2}\b", dob or "")
    return m.group(0) if m else ""


def dork_url(dork):
    """Build the Google search URL for a dork string (human clicks it; nothing
    is executed here)."""
    return "https://www.google.com/search?q=" + urllib.parse.quote_plus(dork)


def phone_formats(digits):
    """Return the common written formats of a 10-digit US number for a single
    multi-format phone dork. Empty list if not exactly 10 digits."""
    d = re.sub(r"\D", "", digits or "")
    if len(d) != 10:
        return []
    a, p, l = d[:3], d[3:6], d[6:]
    return [d, f"({a}) {p}-{l}", f"{a}-{p}-{l}", f"{a}.{p}.{l}"]


def is_banned(url):
    """True if a URL points at a BANNED_SITES domain (Mode 1/2). Case-insensitive
    substring match, so any path on a banned domain is blocked. Every link list
    is filtered through this - a banned site can never reach output."""
    u = (url or "").lower()
    return any(b in u for b in BANNED_SITES)


def google_dork(name, phrase="", terms="", intext="", sites=None):
    """THE single Google-dork constructor. Every generated dork routes through
    here so the Mode 6 quoting rule cannot be violated dork-by-dork:

      • `name`   - the full name, the ONLY element hard-quoted automatically and
                   always as one phrase. State abbreviations and single common
                   words are NEVER auto-quoted; pass them via `terms` (loose).
      • `phrase` - at most ONE additional quoted phrase (scalar → stacking of
                   quoted phrases is structurally impossible).
      • `terms`  - loose, UNQUOTED words / OR-blocks / operators for concepts
                   (address, employer, voter) and for locations beyond the city.
      • `intext` - at most ONE intext: value (scalar → intext: cannot be stacked).
      • `sites`  - optional list of domains → "(site:a OR site:b)".

    Returns (dork_string, google_search_url). Executes nothing - text only."""
    parts = []
    if name:
        parts.append(f'"{name}"')
    if phrase:
        parts.append(f'"{phrase}"')
    if terms:
        parts.append(terms)
    if intext:
        parts.append(f'intext:"{intext}"' if " " in intext else f"intext:{intext}")
    if sites:
        parts.append("(" + " OR ".join(f"site:{d}" for d in sites) + ")")
    dork = " ".join(p for p in parts if p).strip()
    return dork, dork_url(dork)


def dedup_links(links, seen):
    """Filter a list of (label, url) pairs: drop BANNED_SITES and any URL already
    present in `seen` (report-wide dedup - across every category and both surname
    orderings). Mutates `seen`. Returns the surviving pairs in order."""
    out = []
    for label, url in links:
        if not url or is_banned(url) or url in seen:
            continue
        seen.add(url)
        out.append((label, url))
    return out


def emit_section(lines, title, links, seen, note="", rule="="):
    """Append a titled link section to `lines`, after filtering `links` through
    dedup_links(). If nothing survives, NOTHING is appended - no hollow header
    (per requirement (b)). Returns the number of links emitted."""
    kept = dedup_links(links, seen)
    if not kept:
        return 0
    bar = rule * 50
    lines.append(bar)
    lines.append(title)
    lines.append(bar)
    lines.append("")
    if note:
        lines.append(note)
        lines.append("")
    for label, url in kept:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")
    return len(kept)


# State abbreviation → full name (lower-hyphen), for sites whose location filter
# is a path segment using the spelled-out state (idcrawl). Editable.
STATE_NAMES = {
    "AL": "alabama", "AK": "alaska", "AZ": "arizona", "AR": "arkansas",
    "CA": "california", "CO": "colorado", "CT": "connecticut", "DE": "delaware",
    "DC": "district-of-columbia", "FL": "florida", "GA": "georgia",
    "HI": "hawaii", "ID": "idaho", "IL": "illinois", "IN": "indiana",
    "IA": "iowa", "KS": "kansas", "KY": "kentucky", "LA": "louisiana",
    "ME": "maine", "MD": "maryland", "MA": "massachusetts", "MI": "michigan",
    "MN": "minnesota", "MS": "mississippi", "MO": "missouri", "MT": "montana",
    "NE": "nebraska", "NV": "nevada", "NH": "new-hampshire", "NJ": "new-jersey",
    "NM": "new-mexico", "NY": "new-york", "NC": "north-carolina",
    "ND": "north-dakota", "OH": "ohio", "OK": "oklahoma", "OR": "oregon",
    "PA": "pennsylvania", "RI": "rhode-island", "SC": "south-carolina",
    "SD": "south-dakota", "TN": "tennessee", "TX": "texas", "UT": "utah",
    "VT": "vermont", "VA": "virginia", "WA": "washington",
    "WV": "west-virginia", "WI": "wisconsin", "WY": "wyoming",
}


def people_search_links(first, surname, full_name, city="", state=""):
    """Curated people-search links with each site's REAL location parameter baked
    in (Mode 3) - no name-only URLs for sites that support location filtering.
    Returns (primary, secondary): two lists of (label, url).

    PRIMARY  = free sources with confirmed real data (start here).
    SECONDARY = hit-or-miss free aggregators worth a look.

    BANNED_SITES are simply never listed here. All modules call this one function
    so location handling stays consistent across the whole report.

    ── LOCATION SCHEMES (⚑ = pattern I could not verify live per the no-scrape
    rule; flagged for you to confirm against real output; centralized here so a
    correction is a one-line edit):
      TruePeopleSearch  citystatezip=City, ST      (matches prior working code)
      FamilyTreeNow     &state=ST                  (param already in codebase)
      ZabaSearch        /state/ path               (param already in codebase)
      411.com           /ST path                   (param already in codebase)
      Nuwber            &city=&state=              (param already in codebase)
      FastPeopleSearch  _city-st path suffix       ⚑
      ThatsThem         /city-st path segment      ⚑
      IDCrawl           /<state-full-name> segment ⚑ (your named example)
      USPhoneBook       - location scheme unconfirmed → kept name-only ⚑
      SearchPeopleFree  - location scheme unconfirmed → kept name-only ⚑
      SortedByName      - name index, no location support → name-only (expected)
    """
    # People-finder sites index names WITHOUT accents (Munoz, not Muñoz), so fold
    # them here. Dorks keep the accented spelling (Google matches both).
    first, surname, full_name, city = (fold_accents(x) for x in (first, surname, full_name, city))
    st = (state or "").strip()
    st_l = st.lower()
    city_h = slugify(city)
    fn_plus = urllib.parse.quote_plus(full_name)
    fn_url = slugify(full_name)
    first_url = slugify(first)
    sur_url = slugify(surname)
    csz = ", ".join(w for w in [city.strip(), st] if w)
    csz_plus = urllib.parse.quote_plus(csz)

    # PRIMARY - confirmed reliable free sources, each carrying location.
    tps = f"https://www.truepeoplesearch.com/results?name={fn_plus}"
    if csz:
        tps += f"&citystatezip={csz_plus}"
    fps = f"https://www.fastpeoplesearch.com/name/{first_url}-{sur_url}"
    if city_h and st_l:
        fps += f"_{city_h}-{st_l}"          # ⚑ /name/first-last_city-st
    tt = f"https://thatsthem.com/name/{first_url}-{sur_url}"
    if city_h and st_l:
        tt += f"/{city_h}-{st_l}"           # ⚑ /name/first-last/city-st
    ftn = ("https://www.familytreenow.com/search/people/results?first="
           + urllib.parse.quote_plus(first) + "&last=" + urllib.parse.quote_plus(surname))
    if st:
        ftn += f"&state={st}"

    primary = [
        ("TruePeopleSearch ★ confirmed reliable", tps),
        ("FastPeopleSearch",                       fps),
        ("ThatsThem ★ 100% free",                  tt),
        ("FamilyTreeNow ★ best free",              ftn),
    ]

    # SECONDARY - hit-or-miss free aggregators. Kept broadly (drop only obvious
    # junk); location applied where the site's scheme is known.
    idc = f"https://www.idcrawl.com/name/{first_url}-{sur_url}"
    if st and STATE_NAMES.get(st.upper()):
        idc += f"/{STATE_NAMES[st.upper()]}"     # ⚑ /name/first-last/new-mexico
    zaba = f"https://www.zabasearch.com/people/{first_url}+{sur_url}/{st}/" if st \
        else f"https://www.zabasearch.com/people/{first_url}+{sur_url}/"
    foureleven = f"https://www.411.com/name/{first_url}-{sur_url}/{st}" if st \
        else f"https://www.411.com/name/{first_url}-{sur_url}"
    nuwber = ("https://nuwber.com/search?firstName=" + urllib.parse.quote_plus(first)
              + "&lastName=" + urllib.parse.quote_plus(surname))
    if city.strip():
        nuwber += "&city=" + urllib.parse.quote_plus(city.strip())
    if st:
        nuwber += f"&state={st}"
    addresses = f"https://www.addresses.com/people/{first_url}+{sur_url}/{st}/" if st \
        else f"https://www.addresses.com/people/{first_url}+{sur_url}/"

    secondary = [
        ("IDCrawl (social+records)",   idc),
        ("ZabaSearch (aliases+hist)",  zaba),
        ("411.com",                    foureleven),
        ("Nuwber",                     nuwber),
        ("Addresses.com",              addresses),
        ("USPhoneBook",                f"https://www.usphonebook.com/{first_url}-{sur_url}"),
        ("SearchPeopleFree",           f"https://www.searchpeoplefree.com/find/{first_url}-{sur_url}"),
        ("SortedByName",               f"https://www.sortedbyname.com/search?q={fn_plus}"),
    ]
    return primary, secondary


def build_person_dorks(p, extra=None, dob="", seen=None):
    """LAYER 2 - assembly. Weaves the subject's entered fields into the curated
    patterns above, grouped under category headers. Name-based categories emit
    BOTH surname orderings when both surnames are present. Returns a list of
    output lines (dork + its Google search URL) to extend a module's `lines`,
    preserving the joined-text return format. Executes nothing - text only.

    `seen` is an optional report-wide set of already-emitted URLs; pass the
    module's set so dork URLs are de-duplicated against the rest of the report."""
    ex = extra or {}
    orderings = [o for o in (p.get("name_orderings") or [p.get("primary_name", "")]) if o]
    surnames = [s for s in p.get("surnames", []) if s]
    state = p.get("state", "")
    city = p.get("city", "")
    location_part = p.get("location_part", "")
    phone_digits = re.sub(r"\D", "", (ex.get("phone") or ""))[-10:]
    email = (ex.get("email") or "").strip()
    employer = (ex.get("employer") or "").strip()
    username = (ex.get("username") or "").strip()
    year = dork_year(dob)
    spanish = bool(ex.get("spanish"))

    primary_name = p.get("primary_name", "")
    if seen is None:
        seen = set()
    out = []

    # ── assembly helpers ─────────────────────────────────────────────────────
    # Every dork is a (dork_string, url) tuple from google_dork(); emission
    # dedups on the URL (report-wide) and drops a category whose dorks all
    # vanished - no hollow headers.
    def _dedup(raw):
        items = []
        for it in raw:
            if not it:
                continue
            d, u = it
            if not d or u in seen:
                continue
            seen.add(u)
            items.append((d, u))
        return items

    def build_blocks(fn, targets):
        multi = len(targets) > 1
        blocks = []
        for nf in targets:
            items = _dedup(fn(nf))
            if items:
                blocks.append((nf if multi else None, items))
        return blocks

    def flush(title, blocks, note="", extra=None):
        extra_items = _dedup(extra or [])
        if not blocks and not extra_items:
            return
        out.append("-" * 50)
        out.append(title)
        out.append("-" * 50)
        if note:
            out.append(note)
        out.append("")
        for sub, items in blocks:
            if sub is not None:
                out.append(f"── {sub} ──")
                out.append("")
            for d, u in items:
                out.append(f"  {d}")
                out.append(f"  {u}")
                out.append("")
        for d, u in extra_items:
            out.append(f"  {d}")
            out.append(f"  {u}")
            out.append("")

    def dork_place(name, concept=""):
        # name + optional loose concept OR-block + location. Mode 6: the city
        # (when present) is the single quoted phrase; the state is ALWAYS loose
        # (never quoted); concepts stay loose. No location term at all when
        # neither city nor state was entered - never assume a state.
        terms = f"({concept})" if concept else ""
        if state:
            terms = (terms + " " + state).strip()
        if city:
            return google_dork(name, phrase=city, terms=terms)
        return google_dork(name, terms=terms)

    def loose_place(base=""):
        # loose (unquoted) location tokens, for dorks whose one quoted-phrase
        # slot is already spent (employer / phone / intext).
        bits = [base] if base else []
        if city:
            bits.append(city)
        if state:
            bits.append(state)
        return " ".join(bits).strip()

    # ── Identity & Address ──────────────────────────────────────────────────
    def _identity(nf):
        return [dork_place(nf), dork_place(nf, ADDRESS_LOOSE)]
    flush("IDENTITY & ADDRESS", build_blocks(_identity, orderings))

    # ── Phone (multi-format) ────────────────────────────────────────────────
    fmts = phone_formats(phone_digits)
    if fmts:
        pretty = fmts[1] if len(fmts) > 1 else fmts[0]      # "(575) 628-8535"
        # Exact-match OR alternatives of ONE number - broadening, not the Mode 6
        # over-constraint (that rule targets AND-ed quoted phrases).
        phone_or = " OR ".join(f'"{f}"' for f in fmts)
        def _phone_name(nf):
            return [google_dork(nf, phrase=pretty)]         # name + the number
        phone_extra = [
            google_dork("", terms=phone_or),                # the number, all formats
            google_dork("", phrase=pretty, terms=f"({ADDRESS_LOOSE})"),
        ]
        flush("PHONE (MULTI-FORMAT)",
              build_blocks(_phone_name, orderings), extra=phone_extra)

    # ── Employment ──────────────────────────────────────────────────────────
    def _employment(nf):
        ds = []
        if employer:                       # specific employer from the form field
            ds.append(google_dork(nf, phrase=employer, terms=state))
        ds.append(dork_place(nf, EMPLOYMENT_LOOSE))
        return ds
    flush("EMPLOYMENT", build_blocks(_employment, orderings))

    # ── Crash & Incident ─────────────────────────────────────────────────────
    crash_or = " OR ".join(CRASH_INCIDENT_TERMS)             # loose concepts
    def _crash(nf):
        return [dork_place(nf, crash_or),
                dork_place(nf, "accident OR crash OR incident")]
    flush("CRASH & INCIDENT", build_blocks(_crash, orderings))

    # ── Social ──────────────────────────────────────────────────────────────
    def _social(nf):
        return [google_dork(nf, sites=SOCIAL_DOMAINS),
                google_dork(nf, terms=EMAIL_PROVIDER_DORK)]
    social_extra = []
    if username:                                   # exact handle when provided
        social_extra.append(google_dork(username))
        social_extra.append(google_dork(username, sites=SOCIAL_DOMAINS))
    if email:
        social_extra.append(google_dork(email))
    flush("SOCIAL", build_blocks(_social, orderings), extra=social_extra)

    # ── Spanish-Language / Family (TOGGLE-GATED) ────────────────────────────
    # Emitted ONLY when the Spanish toggle is on - never inferred from the name.
    if spanish:
        span_or = " OR ".join(SPANISH_TERMS)                # loose concepts
        span_targets = [s for s in (surnames or [primary_name]) if s]
        def _span(sn):
            return [dork_place(sn, span_or)]
        flush("SPANISH-LANGUAGE / FAMILY",
              build_blocks(_span, span_targets),
              note="Shown because the Spanish-language toggle is on. "
                   "Targets obituaries, funeral notices, and family life events.")

    # ── Precision / Narrowing (intext: / inurl:) ────────────────────────────
    # intext: co-occurrence dorks - built ONLY when the identifier is on file
    # (DOB-year, phone), plus a single-intext address co-occurrence when a state
    # is known. Mode 6: at most ONE intext: per dork; state never quoted.
    def _precision(nf):
        ds = []
        if year:
            ds.append(google_dork(nf, intext=year, terms=loose_place()))
        if len(phone_digits) == 10:
            ph = phone_formats(phone_digits)[1]
            ds.append(google_dork(nf, intext=ph, terms=state))
        if state:
            ds.append(google_dork(nf, intext="address", terms=state))
        # inurl: fallbacks (operators, not intext) - slices of URL_PATH_KEYWORDS.
        ds.append(google_dork(nf, terms=f"({id_path})"))
        ds.append(google_dork(nf, terms=f"({obit_path})"))
        return ds
    id_path     = " OR ".join(f"inurl:{k}" for k in URL_PATH_KEYWORDS[0:4])   # profile/person/record/detail
    obit_path   = " OR ".join(f"inurl:{k}" for k in URL_PATH_KEYWORDS[4:7])   # obituary/obituaries/memorial
    arrest_path = " OR ".join(f"inurl:{k}" for k in URL_PATH_KEYWORDS[7:11])  # inmate/offender/booking/arrest
    # Full name (not bare surname) + entered state, so this doesn't return
    # every inmate nationwide who shares the surname.
    arrest_terms = f"({arrest_path})" + (f" {state}" if state else "")
    arrest_extra = [google_dork(nf, terms=arrest_terms) for nf in orderings]
    flush("PRECISION / NARROWING",
          build_blocks(_precision, orderings),
          note="Escalate here when broad dorks return too much noise. intext:/"
               "inurl: narrow hard and can over-filter - drop an operator if you "
               "get too few results.",
          extra=arrest_extra)

    return out


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PEOPLE SEARCH
# All sources verified free June 2026
# ══════════════════════════════════════════════════════════════════════════════

def module_people_search(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "people"})
    p = resolve_person(target, extra)
    name_part = p["primary_name"]
    location_part = p["location_part"]
    state = p["state"]
    city = p["city"]
    first = p["first"]
    orderings = p["name_orderings"]
    surnames = p["surnames"]

    name_plus = urllib.parse.quote_plus(name_part)
    loc_plus = urllib.parse.quote_plus(location_part)
    dob_full = dob_is_full_date(dob)

    # Pair each full-name ordering with a distinct surname so both surname
    # orderings AND both surnames (paternal + maternal) get searched - databases
    # index Hispanic subjects under either surname, so searching only the paternal
    # misses records filed under the maternal. Single-surname / legacy free-text
    # names produce exactly one variant (today's behavior).
    variants = []
    for i, nf in enumerate(orderings):
        sn = surnames[i] if i < len(surnames) else ""
        variants.append((nf, sn))
    if not variants:
        variants = [(name_part, "")]

    seen = set()   # report-wide URL dedup across every section below

    lines = []
    register_partial(job_id, "people", lines)
    lines.append(f"TARGET:   {name_part}")
    if location_part:
        lines.append(f"LOCATION: {location_part}")
    if dob:
        lines.append(f"DOB:      {dob}")
    if ssn:
        masked = mask_ssn(ssn)
        lines.append(f"SSN:      {masked}")
    if oln:
        lines.append(f"OLN:      {oln}")
    lines.append("")

    # People-finder sites, curated and grouped so reliable sources come first.
    # Location is baked into every URL by people_search_links() (Mode 3);
    # BANNED_SITES are filtered and URLs de-duplicated report-wide.
    def render_group(title, group_index, note=""):
        blocks = []
        for nf, surname in variants:
            links = people_search_links(first, surname, nf, city, state)[group_index]
            kept = dedup_links(links, seen)
            if kept:
                blocks.append((nf, surname, kept))
        if not blocks:
            return
        lines.append("=" * 50)
        lines.append(title)
        lines.append("=" * 50)
        lines.append("")
        if note:
            lines.append(note)
            lines.append("")
        for nf, surname, kept in blocks:
            if len(variants) > 1:
                tag = f"  (surname: {surname})" if surname else ""
                lines.append(f"── {nf}{tag} ──")
                lines.append("")
            for name, url in kept:
                lines.append(f"[{name}]")
                lines.append(f"  {url}")
                lines.append("")

    render_group("PRIMARY SOURCES (start here) - FREE, REAL DATA", 0)
    render_group("SECONDARY / HIT-OR-MISS - FREE AGGREGATORS", 1)

    social = [
        ("LinkedIn",  f"https://www.linkedin.com/search/results/people/?keywords={name_plus}"),
        ("Facebook",  f"https://www.facebook.com/search/people/?q={name_plus}"),
        ("Twitter/X", f"https://twitter.com/search?q=%22{name_plus}%22&f=user"),
        ("Instagram", f"https://www.instagram.com/explore/search/keyword/?q={name_plus}"),
        ("TikTok",    f"https://www.tiktok.com/search?q={name_plus}"),
        ("YouTube",   f"https://www.youtube.com/results?search_query={name_plus}"),
        ("Reddit",    "https://www.reddit.com/search/?q=" + urllib.parse.quote_plus(f'"{name_part}"') + "&type=user"),
    ]
    emit_section(lines, "SOCIAL MEDIA", social, seen)

    vine_url = f"https://vinelink.vineapps.com/search/{state.upper()}/Person" \
        if state else "https://vinelink.vineapps.com/"
    vine_label = f"VINE Offender Search ({state.upper()})" if state \
        else "VINE Offender Search (pick a state)"
    courts = [
        (vine_label, vine_url),
    ]
    emit_section(lines, "WATCHLIST & OFFENDER SEARCH", courts, seen)

    # GOOGLE DORKS - all routed through google_dork() so the Mode 6 quoting rule
    # holds (name quoted once, state never quoted, no stacked intext:). Emitted
    # per name ordering; de-duplicated and header-suppressed when empty.
    def dork_set(nf):
        loc = google_dork(nf, phrase=city, terms=state) if city \
            else google_dork(nf, terms=state)
        return [
            loc,
            google_dork(nf, terms="address phone"),
            google_dork(nf, sites=["familytreenow.com"]),
            google_dork(nf, sites=["truepeoplesearch.com"]),
            google_dork(nf, sites=["linkedin.com"]),
            google_dork(nf, terms="arrest OR mugshot"),
            google_dork(nf, terms="obituary"),
            google_dork(nf, terms="email OR contact"),
        ]
    dork_blocks = []
    for nf in orderings:
        kept = [(d, u) for d, u in dork_set(nf) if u not in seen and not seen.add(u)]
        if kept:
            dork_blocks.append((nf, kept))
    if dork_blocks:
        lines.append("=" * 50)
        lines.append("GOOGLE DORKS")
        lines.append("=" * 50)
        lines.append("")
        for nf, kept in dork_blocks:
            if len(orderings) > 1:
                lines.append(f"── DORKS FOR: {nf} ──")
                lines.append("")
            for dork, url in kept:
                lines.append(f"  {dork}")
                lines.append(f"  {url}")
                lines.append("")


    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "people", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PUBLIC RECORDS
# ══════════════════════════════════════════════════════════════════════════════

# ── Crash-case sources (Round 3) ──────────────────────────────────────────────
# Every URL below was opened and confirmed to load on an official government site before it was added.
TX_COURT_LINKS = [
    ("Texas appellate courts case search (Supreme Court, CCA, courts of appeals)", "https://search.txcourts.gov/CaseSearch.aspx?coa=cossup&s=c"),
    ("Harris County District Clerk - civil case search (offers a sign-in; a free account may be needed for documents)",    "https://www.hcdistrictclerk.com/Edocs/Public/Search.aspx"),
    ("Dallas County District Clerk - civil, family and juvenile", "https://www.dallascounty.org/government/district-clerk/civil-section.php"),
    ("Travis County - online court records (Odyssey portal; offers Register / Sign In, a free account may be needed)", "https://odysseyweb.traviscountytx.gov/Portal/"),
    ("El Paso County - civil search (Odyssey public access)", "https://apps.epcountytx.gov/odysseyCrsPublic/CivilFamilyProbateCase"),
    ("Lubbock County - online access to court records",     "https://www.lubbockcounty.gov/government/county_clerk/civil/online_access_to_court_records.php"),
]
TX_COURT_NOTE = ("Texas trial courts are searched county by county. Only the counties listed here were confirmed. "
                 "Tarrant, Bexar, Midland and Ector, and the statewide re:SearchTX, were not confirmed, so search those by hand.")
TDCJ_LINK = ("TDCJ Inmate Search (Texas prison system)", "https://inmate.tdcj.texas.gov/InmateSearch/start.action")
TX_REGULATOR_LINKS = [
    ("TDI license lookup (Texas Department of Insurance)", "https://www.tdi.texas.gov/agent/agent-lookup.html"),
    ("TxDMV motor carriers",                               "https://www.txdmv.gov/motor-carriers"),
    ("TxMCCS motor carrier credentialing (TxDMV)",         "https://txmccs.txdmv.gov/"),
]
NM_REGULATOR_LINKS = [
    ("NM insurance license lookup (Office of the Superintendent of Insurance)", "https://www.osi.state.nm.us/en/insurance-professionals/license-status-verification/"),
    ("NM motor carriers (Public Regulation Commission, Transportation)",        "https://www.nmprc.state.nm.us/transportation/"),
    ("NM commercial vehicles and motor carrier compliance (MVD)",               "https://www.mvd.newmexico.gov/commercial/commercial-vehicles/"),
]


NPPES_LIMIT = 50   # the API allows up to 200; 50 keeps the report readable


def nppes_lookup(lines, first, last, states, city=""):
    """Live provider lookup against the free CMS NPPES API (no key). One call per state. Anything that fails
    is said plainly; an empty answer is never presented as proof the provider does not exist."""
    lines.append("=" * 50)
    lines.append("NPI REGISTRY (CMS NPPES) - LIVE LOOKUP")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Provider registry match, confirm identity. A match is a name match only.")
    lines.append("The registry also returns similar first names.")
    if city:
        lines.append(f"City filter: {city} (the registry matches it against any address on the record, so a provider "
                     "can appear with a practice in another city).")
    lines.append("")
    if not (first and last):
        lines.append("Not run: it needs both a first and a last name. Use the NPPES link below by hand.")
        lines.append("")
        return
    for st in states:
        params = {"version": "2.1", "first_name": first, "last_name": last, "state": st, "limit": NPPES_LIMIT}
        if city:
            params["city"] = city
        q = urllib.parse.urlencode(params)
        try:
            data = http_get_json("https://npiregistry.cms.hhs.gov/api/?" + q, timeout=12, retry=True)
        except Exception as e:
            source_unavailable(lines, f"NPI Registry ({st})", e,
                               "Use the NPPES link below by hand.")
            continue
        if data.get("Errors"):
            record_unusable("npiregistry.cms.hhs.gov", "the registry rejected the request")
            lines.append(f"[!] NPI Registry ({st}): the registry rejected the request. This is NOT a negative result.")
            lines.append("")
            continue
        results = data.get("results") or []
        if not results:
            record_unusable("npiregistry.cms.hhs.gov", f"no match returned in {st}")
            where = f" in {city}, {st}" if city else f" in {st}"
            lines.append(f"NPI Registry ({st}): no match returned for {first} {last}{where}. This is not proof the person is not a")
            lines.append("provider: the registry lists only enumerated providers and matches names closely.")
            if city:
                lines.append("A provider may list a different city. Run the search again without the City field to check.")
            lines.append("")
            continue
        lines.append(f"NPI Registry ({st}): {len(results)} provider registry match(es), confirm identity")
        if len(results) >= NPPES_LIMIT:
            narrow = []
            if not city:
                narrow.append("a city")
            if len(states) > 1:
                narrow.append("a state")
            tip = (f"Narrow the search by adding {' or '.join(narrow)}." if narrow
                   else "The city and state are already used; check the practice addresses below to tell them apart.")
            lines.append(f"Showing the first {NPPES_LIMIT}, more may exist. {tip}")
        lines.append("")
        for r in results:
            b = r.get("basic", {}) or {}
            nm = " ".join(x for x in (b.get("first_name"), b.get("last_name")) if x)
            cred = b.get("credential")
            lines.append(f"  NPI {r.get('number', '?')}  {nm}{', ' + cred if cred else ''}")
            tax = next((t for t in (r.get("taxonomies") or []) if t.get("primary")), None) or \
                  next(iter(r.get("taxonomies") or []), None)
            if tax:
                lines.append(f"    Specialty: {tax.get('desc', 'not listed')}")
            addr = next((a for a in (r.get("addresses") or []) if a.get("address_purpose") == "LOCATION"), None) or \
                   next(iter(r.get("addresses") or []), None)
            if addr:
                lines.append(f"    Practice location: {addr.get('address_1', '')}, {addr.get('city', '')}, "
                             f"{addr.get('state', '')} {str(addr.get('postal_code', ''))[:5]}")
                if addr.get("telephone_number"):
                    lines.append(f"    Phone: {addr['telephone_number']}")
            lines.append(f"    Registry record: https://npiregistry.cms.hhs.gov/provider-view/{r.get('number', '')}")
            lines.append("")


def parse_carrier_target(target):
    """Work out what an investigator typed: a USDOT number, an MC/MX number, a bare number or a carrier name."""
    t = (target or "").strip()
    m = re.fullmatch(r"(?i)\s*(?:us\s*)?dot\s*(?:#|no\.?|number)?[\s:-]*(\d{1,8})\s*", t)
    if m:
        return "usdot", m.group(1), t
    m = re.fullmatch(r"(?i)\s*(mc|mx)\s*(?:#|no\.?|number)?[\s:-]*(\d{1,8})\s*", t)
    if m:
        return "mc", m.group(2), t
    if re.fullmatch(r"\d{1,8}", t):
        return "number", t, t
    return "name", t, t


def module_crash_sources(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "crash_sources"})
    lines = []
    register_partial(job_id, "crash_sources", lines)
    kind, val, raw = parse_carrier_target(target)
    lines.append(f"TARGET: {raw}")
    lines.append("All links. No live lookup is made here, so nothing in this section is a finding.")
    lines.append("")
    safer = "https://safer.fmcsa.dot.gov/query.asp?searchtype=ANY&query_type=queryCarrierSnapshot&query_param={p}&query_string={q}"
    seen = set()
    q = urllib.parse.quote_plus(val)
    confirm = "Confirm the legal name and address against the crash report or the vehicle before relying on this."
    both_warning = ("These open two different companies. Confirm the legal name and address against the crash report "
                    "or the vehicle before relying on either.")
    # (label, url, is_safer). Only SAFER links carry the confirm-the-name line.
    if kind == "usdot":
        links = [(f"FMCSA SAFER Company Snapshot - USDOT {val}", safer.format(p="USDOT", q=q), True)]
        what = f"USDOT {val}"
        warn = ""
    elif kind == "mc":
        links = [(f"FMCSA SAFER Company Snapshot - MC {val}", safer.format(p="MC_MX", q=q), True)]
        what = f"MC {val}"
        warn = ""
    elif kind == "number":
        links = [("If this is a USDOT number: FMCSA SAFER Company Snapshot", safer.format(p="USDOT", q=q), True),
                 ("If this is an MC number: FMCSA SAFER Company Snapshot", safer.format(p="MC_MX", q=q), True)]
        what = f"bare number {val}, not stated as USDOT or MC"
        warn = both_warning
    else:
        links = [("FMCSA SAFER Company Snapshot - name search (opens a list of matches)", safer.format(p="NAME", q=q), True)]
        what = f"carrier name {val}"
        warn = ""
    links.append(("FMCSA Licensing & Insurance - carrier search (insurance on file, authority)",
                  "https://li-public.fmcsa.dot.gov/LIVIEW/pkg_carrquery.prc_carrlist", False))
    lines.append("=" * 50)
    lines.append("TRUCKING - FMCSA (federal, free, no account)")
    lines.append("=" * 50)
    lines.append("")
    lines.append(f"Searching: {what}. SAFER links open the carrier directly. The Licensing & Insurance page cannot be "
                 "opened pre-filled and shows a CAPTCHA (no account): type the USDOT, MC number or name there. "
                 "A name search can match several carriers, so check the address and USDOT number.")
    lines.append("")
    if warn:
        lines.append("WARNING: " + warn)
        lines.append("")
    for label, url, is_safer in links:
        if url in seen:
            continue
        seen.add(url)
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        if is_safer:
            lines.append(f"  {confirm}")
        lines.append("")
    emit_section(lines, "TEXAS - REGULATORS", TX_REGULATOR_LINKS, seen)
    emit_section(lines, "TEXAS - COURT RECORDS", TX_COURT_LINKS, seen, note=TX_COURT_NOTE)
    emit_section(lines, "NEW MEXICO - REGULATORS", NM_REGULATOR_LINKS, seen)
    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "crash_sources", "result": result})
    return result


def module_public_records(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "public_records"})
    p = resolve_person(target, extra)
    name_part = p["primary_name"]
    first = p["first"]
    last = p["last_primary"]
    state = p["state"]
    city = p["city"]
    orderings = p["name_orderings"]
    surnames = p["surnames"]
    name_plus = urllib.parse.quote_plus(name_part)

    # Variant pairs (full-name ordering + surname) so the people-finder block
    # searches both surname orderings and under both surnames when present.
    variants = []
    for i, nf in enumerate(orderings):
        sn = surnames[i] if i < len(surnames) else ""
        variants.append((nf, sn))
    if not variants:
        variants = [(name_part, last)]

    seen = set()   # report-wide URL dedup across every section below

    lines = []
    register_partial(job_id, "public_records", lines)
    lines.append(f"TARGET: {name_part}")
    if dob:
        lines.append(f"DOB:    {dob}")
    if ssn:
        masked = mask_ssn(ssn)
        lines.append(f"SSN:    {masked}")
    if oln:
        lines.append(f"OLN:    {oln}")
    lines.append("")

    # Curated people-finder sites, reliable-first, location baked in (Mode 3),
    # BANNED_SITES filtered, URLs de-duplicated report-wide. JudyRecords is a
    # court-case index (not a people aggregator) and lives in the criminal block.
    def render_group(title, group_index):
        blocks = []
        for nf, surname in variants:
            links = people_search_links(first, surname, nf, city, state)[group_index]
            kept = dedup_links(links, seen)
            if kept:
                blocks.append((nf, surname, kept))
        if not blocks:
            return
        lines.append("=" * 50)
        lines.append(title)
        lines.append("=" * 50)
        lines.append("")
        for nf, surname, kept in blocks:
            if len(variants) > 1:
                tag = f"  (surname: {surname})" if surname else ""
                lines.append(f"── {nf}{tag} ──")
                lines.append("")
            for name, url in kept:
                lines.append(f"[{name}]")
                lines.append(f"  {url}")
                lines.append("")

    render_group("PRIMARY SOURCES (start here) - FREE PEOPLE & ADDRESS", 0)
    render_group("SECONDARY / HIT-OR-MISS - FREE AGGREGATORS", 1)

    vine_url = f"https://vinelink.vineapps.com/search/{state.upper()}/Person" \
        if state else "https://vinelink.vineapps.com/"
    vine_label = f"VINE Offender Search ({state.upper()})" if state \
        else "VINE Offender Search (pick a state)"
    criminal = [
        ("JudyRecords ★ 740M US Cases FREE",   f"https://www.judyrecords.com/search?q={name_plus}"),
        (vine_label,                            vine_url),
        ("NM Corrections Inmate",               "https://www.cd.nm.gov/divisions/oid/offender-search/"),
        ("Sex Offender Registry National",      f"https://www.nsopw.gov/Search/Results?firstName={first}&lastName={last}"),
    ]
    # NM's own registry is only relevant when the subject is NM-based (or no
    # state was entered at all) - for an out-of-state subject the national
    # NSOPW registry above already covers them; the NM-only one would mislead.
    if not state or state.upper() == "NM":
        criminal.insert(-1, ("Sex Offender Registry NM", "https://www.nmsexoffender.dps.nm.gov/"))
    emit_section(lines, "ARREST & CRIMINAL RECORDS", criminal, seen)

    vital = [
        ("FamilySearch (Free)",      f"https://www.familysearch.org/search/record/results?q.givenName={first}&q.surname={last}"),
        ("Ancestry (limited free)",  f"https://www.ancestry.com/search/?name={first}_{last}"),
        ("FindAGrave",               f"https://www.findagrave.com/memorial/search?firstname={first}&lastname={last}"),
        ("BillionGraves",            f"https://billiongraves.com/search/results/#firstname={first}&lastname={last}"),
        ("Legacy.com Obituaries",    f"https://www.legacy.com/obituaries/search?keyword={name_plus}"),
        ("NamUs Missing Persons",    "https://www.namus.gov/MissingPersons/Search#/results"),
    ]
    emit_section(lines, "VITAL RECORDS & GENEALOGY", vital, seen)

    if not state or state.upper() == "TX":
        emit_section(lines, "TEXAS - COURT AND PRISON RECORDS", TX_COURT_LINKS + [TDCJ_LINK], seen, note=TX_COURT_NOTE)

    nppes_lookup(lines, first, last, [state.upper()] if state else ["NM", "TX"], city=city)

    licenses = [
        ("NM License Lookup",        "https://www.rld.nm.gov/licensing-and-regulation/"),
        ("NM Medical Board",         "https://www.nmmb.state.nm.us/"),
        ("NM Bar Association",       "https://www.nmbar.org/"),
        ("NPPES (Medical NPI)",      f"https://npiregistry.cms.hhs.gov/search?search_type=ind&first_name={first}&last_name={last}"),
        ("BLS License Lookup",       "https://www.careeronestop.org/Toolkit/Credentials/find-licenses.aspx"),
    ]
    emit_section(lines, "PROFESSIONAL LICENSES", licenses, seen)

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "public_records", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PROPERTY RECORDS
# ══════════════════════════════════════════════════════════════════════════════

def module_property(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "property"})
    p = resolve_person(target, extra)
    name_part = p["primary_name"]
    location_part = p["location_part"]
    state = p["state"]
    first = p["first"]
    last = p["last_primary"]
    orderings = p["name_orderings"]
    surnames = p["surnames"]
    name_plus = urllib.parse.quote_plus(name_part)

    variants = []
    for i, nf in enumerate(orderings):
        sn = surnames[i] if i < len(surnames) else ""
        variants.append((nf, sn))
    if not variants:
        variants = [(name_part, last)]

    seen = set()   # report-wide URL dedup across every section below

    lines = []
    register_partial(job_id, "property", lines)
    lines.append(f"TARGET: {name_part}")
    if location_part:
        lines.append(f"LOCATION: {location_part}")
    lines.append("")

    # National owner-name search (both surname orderings). PropWire and County
    # Office are BANNED_SITES (Mode 1 - ad-filled owner-teaser pages) and are cut;
    # what remains is FamilyTreeNow address history plus the NETR/Zillow routers.
    ftn_state = f"&state={state}" if state else ""
    nat_blocks = []
    for nf, surname in variants:
        owner = [
            ("FamilyTreeNow - Address Hist",
             ("https://www.familytreenow.com/search/people/results?first=" + urllib.parse.quote_plus(fold_accents(first))
              + "&last=" + urllib.parse.quote_plus(fold_accents(surname)) + ftn_state)),
        ]
        kept = dedup_links(owner, seen)
        if kept:
            nat_blocks.append((nf, surname, kept))
    zillow_url = f"https://www.zillow.com/homes/{location_part.replace(' ','-')}_rb/" \
        if location_part else "https://www.zillow.com/"
    static_national = dedup_links([
        ("NETR - All 50 States Router",   "https://publicrecords.netronline.com/"),
        ("Zillow - Ownership Check",      zillow_url),
    ], seen)
    if nat_blocks or static_national:
        lines.append("=" * 50)
        lines.append("NATIONAL PROPERTY DATABASES - FREE")
        lines.append("=" * 50)
        lines.append("")
        for nf, surname, kept in nat_blocks:
            if len(variants) > 1:
                tag = f"  (surname: {surname})" if surname else ""
                lines.append(f"── OWNER SEARCH VARIANT: {nf}{tag} ──")
                lines.append("")
            for name, url in kept:
                lines.append(f"[{name}]")
                lines.append(f"  {url}")
                lines.append("")
        for name, url in static_national:
            lines.append(f"[{name}]")
            lines.append(f"  {url}")
            lines.append("")

    tax = [
        ("NM Taxation & Revenue",     "https://tap.state.nm.us/tap/_/"),
        ("UCC Filings NM",            "https://portal.sos.state.nm.us/BFS/online/UCCFilings/SearchUCC"),
    ]
    emit_section(lines, "TAX & LIENS - FREE", tax, seen)

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "property", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: SKIP TRACE
# All sources verified free June 2026 - paywall tools removed
# ══════════════════════════════════════════════════════════════════════════════

def module_skip_trace(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "skip_trace"})
    p = resolve_person(target, extra)
    name_part = p["primary_name"]
    location_part = p["location_part"]
    first = p["first"]
    last = p["last_primary"]
    state = p["state"]
    city = p["city"]
    orderings = p["name_orderings"]
    surnames = p["surnames"]
    name_plus = urllib.parse.quote_plus(name_part)
    name_url = name_part.replace(" ", "-").lower()
    city_plus = urllib.parse.quote_plus(city)

    ex = extra or {}
    phone_raw = (ex.get("phone") or "").strip()
    phone_clean = re.sub(r"\D", "", phone_raw)[-10:] if phone_raw else ""
    email = (ex.get("email") or "").strip()
    employer = (ex.get("employer") or "").strip()
    employer_plus = urllib.parse.quote_plus(employer)

    # Full-name ordering + surname pairs so people-search queries run under both
    # surname orderings and both surnames when paternal + maternal are present.
    variants = []
    for i, nf in enumerate(orderings):
        sn = surnames[i] if i < len(surnames) else ""
        variants.append((nf, sn))
    if not variants:
        variants = [(name_part, last)]

    seen = set()   # report-wide URL dedup across every section below

    lines = []
    register_partial(job_id, "skip_trace", lines)
    lines.append(f"TARGET:   {name_part}")
    if location_part:
        lines.append(f"LOCATION: {location_part}")
    if dob:
        lines.append(f"DOB:      {dob}")
    if ssn:
        masked = mask_ssn(ssn)
        lines.append(f"SSN:      {masked}")
    if oln:
        lines.append(f"OLN:      {oln}")
    lines.append("")
    lines.append("⚠ DPPA: Law firms qualify under 18 U.S.C. § 2721(b) for litigation & process serving.")
    lines.append("")

    if dob:
        lines.append(f"★ DOB PROVIDED: {dob} - use to disambiguate same-name results.")
        lines.append("  Filter results to subjects matching this date of birth.")
        lines.append("")
    if oln:
        lines.append(f"★ OLN PROVIDED: {oln} - run through NM MVD and state DMV records.")
        lines.append("  The OLN / driver's license number is often found in the court")
        lines.append("  system (traffic citations, criminal complaints, case dockets).")
        lines.append("")

    # Curated people-finder sites, reliable-first, location baked in (Mode 3),
    # BANNED_SITES filtered, URLs de-duplicated report-wide.
    def render_group(title, group_index, note=""):
        blocks = []
        for nf, surname in variants:
            links = people_search_links(first, surname, nf, city, state)[group_index]
            kept = dedup_links(links, seen)
            if kept:
                blocks.append((nf, surname, kept))
        if not blocks:
            return
        lines.append("=" * 50)
        lines.append(title)
        lines.append("=" * 50)
        lines.append("")
        if note:
            lines.append(note)
            lines.append("")
        for nf, surname, kept in blocks:
            if len(variants) > 1:
                tag = f"  (surname: {surname})" if surname else ""
                lines.append(f"── {nf}{tag} ──")
                lines.append("")
            for name, url in kept:
                lines.append(f"[{name}]")
                lines.append(f"  {url}")
                lines.append("")

    render_group("PRIMARY SOURCES (start here) - FREE, FULL RESULTS", 0,
                 note="Each result page also lists the subject's relatives & "
                      "associates - use them to locate the subject indirectly.")
    render_group("SECONDARY / HIT-OR-MISS - FREE AGGREGATORS", 1)

    lines.append("=" * 50)
    lines.append("VOTER REGISTRATION (GOVERNMENT-VERIFIED ADDRESS)")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Voter registration = most reliable free address source. The state")
    lines.append("lookups are interactive portals - see MANUAL LOOKUPS below.")
    lines.append("")
    if dob:
        lines.append(f"★ DOB {dob} - enter in the state voter portal to confirm identity.")
        lines.append("")
    lines.append("TIP: FEC political donations (see Tier 5) also give name + address + employer.")
    lines.append("")
    # Pre-fillable Google search for voter-registration web mentions (Mode 6:
    # name quoted, one extra quoted phrase, location loose, state never quoted).
    gv_dork, gv_url = google_dork(name_part, phrase="voter registration",
                                  terms=" ".join(w for w in [city, state] if w))
    if gv_url not in seen:
        seen.add(gv_url)
        lines.append("[Google - Voter Registration Mentions]")
        lines.append(f"  {gv_url}")
        lines.append("")

    # State-specific voter portals - all 50 states + DC
    voter_portals = {
        "AL": ("AL Voter Status",        "https://myinfo.alabamavotes.gov/VoterView/RegistrantSearch.do"),
        "AK": ("AK Voter Search",        "https://myvoterinformation.alaska.gov/"),
        "AZ": ("AZ Voter Registration",  "https://my.arizona.vote/VoterView/RegistrantSearch.do"),
        "AR": ("AR Voter Status",        "https://www.voterview.ar-nova.org/VoterView/RegistrantSearch.do"),
        "CA": ("CA Voter Status",        "https://voterstatus.sos.ca.gov/"),
        "CO": ("CO Voter Portal",        "https://www.sos.state.co.us/voter/pages/pub/olvr/findVoterReg.xhtml"),
        "CT": ("CT Voter Lookup",        "https://portaldir.ct.gov/sots/LookUpRegistration.aspx"),
        "DE": ("DE Voter Search",        "https://ivote.vote.org/voterinfo"),
        "DC": ("DC Voter Search",        "https://www.dcboe.org/Voters/Register-To-Vote/Check-Voter-Registration-Status"),
        "FL": ("FL Voter Lookup",        "https://registration.elections.myflorida.com/CheckVoterStatus"),
        "GA": ("GA Voter Status",        "https://mvp.sos.ga.gov/s/"),
        "HI": ("HI Voter Search",        "https://olvr.hawaii.gov/"),
        "ID": ("ID Voter Lookup",        "https://elections.sos.idaho.gov/ElectionLink/RobotsHome.aspx"),
        "IL": ("IL Voter Lookup",        "https://www.elections.il.gov/votinginformation/RegistrationLookup.aspx"),
        "IN": ("IN Voter Search",        "https://indianavoters.in.gov/"),
        "IA": ("IA Voter Registration",  "https://sos.iowa.gov/elections/voterreg/reglookup.aspx"),
        "KS": ("KS Voter Status",        "https://myvoteinfo.voteks.org/VoterView/RegistrantSearch.do"),
        "KY": ("KY Voter Search",        "https://vrsws.sos.ky.gov/VIC/"),
        "LA": ("LA Voter Search",        "https://voterportal.sos.la.gov/"),
        "ME": ("ME Voter Lookup",        "https://www.maine.gov/sos/cec/elec/voter-info/voterregcheck.html"),
        "MD": ("MD Voter Search",        "https://voterservices.elections.maryland.gov/VoterSearch"),
        "MA": ("MA Voter Lookup",        "https://www.sec.state.ma.us/ovr/"),
        "MI": ("MI Voter Info",          "https://mvic.sos.state.mi.us/"),
        "MN": ("MN Voter Status",        "https://mnvotes.sos.state.mn.us/VoterStatus.aspx"),
        "MS": ("MS Voter Lookup",        "https://www.sos.ms.gov/elections-voting/voter-registration-information"),
        "MO": ("MO Voter Search",        "https://voteroutreach.sos.mo.gov/VoterSearch/Search"),
        "MT": ("MT Voter Lookup",        "https://app.mt.gov/voterinfo/"),
        "NE": ("NE Voter Status",        "https://www.votercheck.necvr.ne.gov/"),
        "NV": ("NV Voter Status",        "https://www.nvsos.gov/voters/register-to-vote"),
        "NH": ("NH Voter Search",        "https://app.sos.nh.gov/Public/AbsenteeBallot.aspx"),
        "NJ": ("NJ Voter Status",        "https://voter.svrs.nj.gov/registration-check"),
        "NM": ("NM Voter Portal",        "https://voterportal.servis.sos.nm.gov/WhereToVote.aspx"),
        "NY": ("NY Voter Status",        "https://voterlookup.elections.ny.gov/"),
        "NC": ("NC Voter Lookup",        "https://vt.ncsbe.gov/RegLkup/"),
        "ND": ("ND Voter Portal",        "https://vip.sos.nd.gov/PortalList.aspx"),
        "OH": ("OH Voter Search",        "https://voterlookup.ohiosos.gov/voterlookup.aspx"),
        "OK": ("OK Voter Search",        "https://www.ok.gov/elections/Voter_Info/Voter_Search/index.html"),
        "OR": ("OR Voter Status",        "https://sos.oregon.gov/voting/pages/myvote.aspx"),
        "PA": ("PA Voter Status",        "https://www.pavoterservices.pa.gov/pages/voterregistrationstatus.aspx"),
        "RI": ("RI Voter Lookup",        "https://vote.sos.ri.gov/"),
        "SC": ("SC Voter Status",        "https://www.scvotes.gov/vote/voterregistrationstatus"),
        "SD": ("SD Voter Lookup",        "https://vip.sdsos.gov/viplogin.aspx"),
        "TN": ("TN Voter Lookup",        "https://tnmap.tn.gov/voterlookup/"),
        "TX": ("TX Voter Search",        "https://teamrv-mvp.sos.texas.gov/MVP/mvp.do"),
        "UT": ("UT Voter Status",        "https://votesearch.utah.gov/voter-search/search/search-by-name/voter-info"),
        "VT": ("VT Voter Lookup",        "https://mvp.sec.state.vt.us/"),
        "VA": ("VA Voter Lookup",        "https://vote.elections.virginia.gov/VoterInformation"),
        "WA": ("WA Voter Status",        "https://voter.votewa.gov/WhereToVote.aspx"),
        "WV": ("WV Voter Search",        "https://ovr.sos.wv.gov/Register/Landing"),
        "WI": ("WI Voter Lookup",        "https://myvote.wi.gov/en-us/"),
        "WY": ("WY Voter Search",        "https://sos.wyo.gov/elections/"),
    }

    # Interactive lookups that CANNOT be pre-filled from a URL - presented
    # honestly as manual steps (Mode 5). VoterRecords.com and the state voter
    # portal are stateful search forms; a link only reaches their front door,
    # not the subject.
    state_portal = voter_portals.get(state.upper()) if state else None
    manual = [
        ("VoterRecords.com - all states (type the name on the site)",
         "https://voterrecords.com/"),
    ]
    if state_portal:
        manual.append((f"{state_portal[0]} - official state portal (form; type the name)",
                       state_portal[1]))
    else:
        manual.append(("State Voter Portal Finder", "https://www.usa.gov/voter-registration-card"))
    emit_section(lines, "MANUAL LOOKUPS - SEARCH BY HAND (cannot be pre-filled)",
                 manual, seen,
                 note="These are interactive search portals. A URL only opens the "
                      "front page - open each and search by hand.")

    verify = [
        ("USPS Address Lookup",           "https://tools.usps.com/zip-code-lookup.htm?byaddress"),
        ("Melissa Address Check",         "https://www.melissa.com/v2/lookups/addresscheck/"),
        ("NETR Property Records",          "https://publicrecords.netronline.com/"),
    ]
    emit_section(lines, "TIER 4 - ADDRESS VERIFICATION (FREE)", verify, seen)

    # Google helper links routed through google_dork() (Mode 6: no quoted state,
    # single quoted phrase, no stacked intext:). NM SOS business search is a
    # business registry - it does NOT index people by personal name, so it is
    # generated ONLY from an actual employer/business name (below), never here.
    _, li_state_url = google_dork(name_part, sites=["linkedin.com"], terms=state)
    _, emp_dork_url = google_dork(name_part, terms="employer OR works OR employed")
    employment = [
        ("LinkedIn People Search",         f"https://www.linkedin.com/search/results/people/?keywords={name_plus}&origin=GLOBAL_SEARCH_HEADER"),
        ("Google LinkedIn + State" if state else "Google LinkedIn",        li_state_url),
        ("Google Employer Dork",           emp_dork_url),
        ("FEC Political Donations ★",      f"https://www.fec.gov/data/receipts/individual-contributions/?contributor_name={name_plus}"),
        ("OpenSecrets Donor Search ★",     f"https://www.opensecrets.org/donor-lookup/results?name={name_plus}"),
        ("NPPES Medical NPI (National)",   f"https://npiregistry.cms.hhs.gov/search?search_type=ind&first_name={first}&last_name={last}"),
        ("BLS License Lookup (National)",  f"https://www.careeronestop.org/Toolkit/Credentials/find-licenses.aspx?keyword={name_plus}"),
        ("NM Contractor License",          "https://www.rld.nm.gov/licensing-and-regulation/"),
        ("NM Bar (if NM attorney)",        "https://www.nmbar.org/"),
    ]
    emit_section(lines, "TIER 5 - WORKPLACE & EMPLOYMENT (FREE)", employment, seen,
                 note="Employer address = alternative service of process location.")

    # Employer routed inline (business module stays COMPANY-only): search the
    # free-text employer against NM SOS + OpenCorporates and tie subject↔employer.
    # NM SOS business searches are correct HERE because they run on a business
    # name, not the subject's personal name.
    if employer:
        _, subj_emp_url = google_dork(name_part, phrase=employer)
        emp_links = [
            ("Employer - NM SOS Business Search",  f"https://portal.sos.state.nm.us/BFS/online/CorporationFormation/SearchBusinesses?SearchCriteria={employer_plus}"),
            ("Employer - NM SOS (new portal)",     f"https://enterprise.sos.nm.gov/search/business?searchType=byName&searchValue={employer_plus}"),
            ("Employer - OpenCorporates (NM)",     f"https://opencorporates.com/companies?q={employer_plus}&jurisdiction_code=us_nm"),
            ("Employer - LinkedIn Company",        f"https://www.linkedin.com/search/results/companies/?keywords={employer_plus}"),
            ("Subject @ Employer (Google)",        subj_emp_url),
        ]
        kept = dedup_links(emp_links, seen)
        if kept:
            lines.append(f"★ EMPLOYER PROVIDED: {employer}")
            lines.append("  Employer is often known to the client/victim - ask them if unsure.")
            lines.append("  Employer address = alternative service-of-process location.")
            lines.append("")
            for name, url in kept:
                lines.append(f"[{name}]")
                lines.append(f"  {url}")
                lines.append("")

    # Phone routed inline into skip-trace reverse-lookup links (the live
    # pattern-analysis path stays in the Phone module - not replicated here).
    if phone_clean:
        phone_links = [
            ("TruePeopleSearch (phone)",   f"https://www.truepeoplesearch.com/results?phoneno={phone_clean}"),
            ("ThatsThem (phone)",          f"https://thatsthem.com/phone/{phone_clean}"),
            ("FastPeopleSearch (phone)",   f"https://www.fastpeoplesearch.com/phone/{phone_clean}"),
            ("USPhoneBook (phone)",        f"https://www.usphonebook.com/{phone_clean}"),
            ("NumLookup (carrier/owner)",  f"https://www.numlookup.com/?number={phone_clean}"),
            ("SpyDialer (voicemail name)", f"https://www.spydialer.com/default.aspx?phone={phone_clean}"),
        ]
        emit_section(lines, "PHONE (PROVIDED) - REVERSE LOOKUP", phone_links, seen,
                     note=f"★ PHONE PROVIDED: {phone_clean} - reverse-lookup for "
                          "name/address confirmation.")

    # Email routed inline into skip-trace (the live account-detection path stays
    # in the Email module; breach_leak does the live breach check on the email).
    if email:
        email_enc = urllib.parse.quote(email, safe="")
        email_links = [
            ("ThatsThem (email)",          f"https://thatsthem.com/email/{email_enc}"),
            ("IntelTechniques Email",      f"https://inteltechniques.com/tools/Email.html"),
            ("Have I Been Pwned",          f"https://haveibeenpwned.com/account/{email_enc}"),
            ("EmailRep.io",                f"https://emailrep.io/{email_enc}"),
        ]
        emit_section(lines, "EMAIL (PROVIDED) - IDENTITY & REVERSE LOOKUP",
                     email_links, seen,
                     note=f"★ EMAIL PROVIDED: {email} - confirms identity and "
                          "surfaces linked accounts.")


    lines.append("=" * 50)
    lines.append("SKIP TRACE GOOGLE DORKS")
    lines.append("=" * 50)
    lines.append("")

    # Caseload-tuned, category-grouped PERSON dorks. Reference constants and
    # assembly live in build_person_dorks() near the top of the dork logic so
    # this stays tunable over time. `seen` is threaded so dork URLs de-duplicate
    # against the links already emitted above.
    lines.extend(build_person_dorks(p, extra, dob=dob, seen=seen))

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "skip_trace", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: SOCIAL MEDIA SEARCH
# ══════════════════════════════════════════════════════════════════════════════

def module_social_media(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "social_media"})

    p = resolve_person(target, extra)
    name_quoted = p["primary_name"]
    parts = name_quoted.split()
    first = p["first"] or (parts[0] if parts else target)
    last = p["last_primary"] or (parts[-1] if len(parts) > 1 else "")
    name_plus = urllib.parse.quote_plus(name_quoted)
    city = p["city"]

    ex = extra or {}
    username = (ex.get("username") or "").strip()
    # Exact handle when provided; else fall back to a first+last guess for the
    # handle-based platforms (Snapchat/Venmo/Cash App).
    handle = username.lower() if username else f"{first.lower()}{last.lower()}"

    lines = []
    register_partial(job_id, "social_media", lines)
    lines.append(f"TARGET: {name_quoted}")
    if username:
        lines.append(f"USERNAME: {username}")
    lines.append("")

    lines.append("=" * 50)
    lines.append("FACEBOOK INTELLIGENCE")
    lines.append("=" * 50)
    lines.append("")
    fb = [
        ("People Search",    f"https://www.facebook.com/search/people/?q={name_plus}"),
        ("Posts mentioning", f"https://www.facebook.com/search/posts/?q={name_plus}"),
        ("Photos tagged",    f"https://www.facebook.com/search/photos/?q={name_plus}"),
        ("Check-ins",        f"https://www.facebook.com/search/places/?q={name_plus}"),
        ("Groups",           f"https://www.facebook.com/search/groups/?q={name_plus}"),
        ("Events",           f"https://www.facebook.com/search/events/?q={name_plus}"),
        ("Marketplace",      f"https://www.facebook.com/marketplace/search/?query={name_plus}"),
        ("Sowsearch (Deep)", f"https://sowsearch.info/search?q={name_plus}"),
        ("Google FB Search", google_dork(name_quoted, sites=["facebook.com"])[1]),
    ]
    for label, url in fb:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("INSTAGRAM INTELLIGENCE")
    lines.append("=" * 50)
    lines.append("")
    ig = [
        ("Profile Search",   f"https://www.instagram.com/explore/search/keyword/?q={name_plus}"),
        ("Hashtag Search",   f"https://www.instagram.com/explore/tags/{name_plus.replace('+','')}/"),
        ("Google IG Search", google_dork(name_quoted, sites=["instagram.com"])[1]),
    ]
    for label, url in ig:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("TWITTER/X INTELLIGENCE")
    lines.append("=" * 50)
    lines.append("")
    tw = [
        ("People Search",  f"https://twitter.com/search?q=%22{name_plus}%22&f=user"),
        ("Recent Posts",   f"https://twitter.com/search?q=%22{name_plus}%22&f=live"),
        ("Top Posts",      f"https://twitter.com/search?q=%22{name_plus}%22&f=top"),
    ]
    if city:
        tw.append(("Near Location", f"https://twitter.com/search?q=%22{name_plus}%22+near%3A%22{city}%22"))
    for label, url in tw:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("LINKEDIN INTELLIGENCE")
    lines.append("=" * 50)
    lines.append("")
    li = [
        ("People Search",    f"https://www.linkedin.com/search/results/people/?keywords={name_plus}"),
        ("Posts Search",     f"https://www.linkedin.com/search/results/content/?keywords={name_plus}"),
        ("Google LI Search", google_dork(name_quoted, sites=["linkedin.com/in"])[1]),
    ]
    for label, url in li:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("TIKTOK / YOUTUBE / REDDIT")
    lines.append("=" * 50)
    lines.append("")
    other = [
        ("TikTok User",    f"https://www.tiktok.com/search/user?q={name_plus}"),
        ("YouTube Channel",f"https://www.youtube.com/results?search_query={name_plus}&sp=EgIQAg%253D%253D"),
        ("Reddit User",    f"https://www.reddit.com/search/?q=%22{name_plus}%22&type=user"),
        ("Reddit Posts",   f"https://www.reddit.com/search/?q=%22{name_plus}%22"),
    ]
    for label, url in other:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("OTHER PLATFORMS")
    lines.append("=" * 50)
    lines.append("")
    misc = [
        ("Snapchat",    f"https://www.snapchat.com/add/{handle}"),
        ("Pinterest",   f"https://www.pinterest.com/search/people/?q={name_plus}"),
        ("Nextdoor",    "https://nextdoor.com/find-neighbors/"),
        ("Meetup",      f"https://www.meetup.com/find/?keywords={name_plus}"),
        ("Venmo",       f"https://venmo.com/{handle}"),
        ("Cash App",    f"https://cash.app/${handle}"),
    ]
    for label, url in misc:
        lines.append(f"[{label}]")
        lines.append(f"  {url}")
        lines.append("")

    try:
        ddg_url = ("https://api.duckduckgo.com/?q="
                   + urllib.parse.quote_plus(f"{name_quoted} social media")
                   + "&format=json&no_html=1")
        ddg_data = http_get_json(ddg_url, timeout=10, retry=True)
        if ddg_data.get("Abstract"):
            lines.append("=" * 50)
            lines.append("PUBLIC PROFILE SUMMARY")
            lines.append("=" * 50)
            lines.append("")
            lines.append(ddg_data["Abstract"])
            if ddg_data.get("AbstractURL"):
                lines.append(f"Source: {ddg_data['AbstractURL']}")
            lines.append("")
        else:
            record_unusable("api.duckduckgo.com", "answered with no summary")
            lines.append("DuckDuckGo profile summary: the service answered but had no summary for this name, so "
                         "nothing usable came from it. The links above are search links to open by hand.")
            lines.append("")
    except Exception as e:
        source_unavailable(lines, "DuckDuckGo profile summary", e)

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "social_media", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: SOCIAL FOOTPRINT
# ══════════════════════════════════════════════════════════════════════════════

def module_social_footprint(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "social_footprint"})
    p = resolve_person(target, extra)
    name_part = p["primary_name"]
    location_part = p["location_part"]
    state = p["state"]
    first = p["first"]
    last = p["last_primary"]
    name_plus = urllib.parse.quote_plus(name_part)
    loc_plus = urllib.parse.quote_plus(location_part)

    ex = extra or {}
    username = (ex.get("username") or "").strip()
    email = (ex.get("email") or "").strip()

    # When an exact handle is provided, feed it in directly and SKIP name-guessed
    # permutations. Permutations are kept only when no username is given.
    handle_for_tools = username.lower() if username else f"{first.lower()}{last.lower()}"
    if username:
        username_variants = [username]
    elif first and last:
        username_variants = [
            f"{first.lower()}{last.lower()}",
            f"{first.lower()}.{last.lower()}",
            f"{first.lower()}_{last.lower()}",
            f"{first.lower()}{last.lower()[:3]}",
            f"{first.lower()[0]}{last.lower()}",
        ]
    else:
        username_variants = []

    lines = []
    register_partial(job_id, "social_footprint", lines)
    lines.append(f"TARGET:   {name_part}")
    if location_part:
        lines.append(f"LOCATION: {location_part}")
    if username:
        lines.append(f"USERNAME: {username} (exact handle - permutations skipped)")
    lines.append("")

    lines.append("=" * 50)
    lines.append("DIRECT PROFILE ATTEMPTS - USERNAME VARIATIONS")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Click each to check if profile exists.")
    lines.append("")

    if username_variants:
        for uname in username_variants[:4]:
            lines.append(f"Username: {uname}")
            direct = [
                ("Facebook",   f"https://www.facebook.com/{uname}"),
                ("Instagram",  f"https://www.instagram.com/{uname}/"),
                ("Twitter/X",  f"https://twitter.com/{uname}"),
                ("TikTok",     f"https://www.tiktok.com/@{uname}"),
                ("LinkedIn",   f"https://www.linkedin.com/in/{uname}"),
            ]
            for platform, url in direct:
                lines.append(f"  [{platform}]  {url}")
            lines.append("")

    lines.append("=" * 50)
    lines.append("REAL-TIME SOCIAL SEARCH - FREE TOOLS")
    lines.append("=" * 50)
    lines.append("")
    # IDCrawl carries location (Mode 3) via its state-name path segment.
    idcrawl_sf = f"https://www.idcrawl.com/name/{first.lower()}-{last.lower()}"
    if state and STATE_NAMES.get(state.upper()):
        idcrawl_sf += f"/{STATE_NAMES[state.upper()]}"
    realtime = [
        ("Social Searcher ★ FREE",        f"https://www.social-searcher.com/social-buzz/?q={name_plus}"),
        ("Social Catfish (PAID for results)",   f"https://socialcatfish.com/search/?q={name_plus}"),
        ("Sowsearch (FB Deep)",           f"https://sowsearch.info/search?q={name_plus}"),
        ("Boardreader (forums)",          f"https://boardreader.com/s/{name_plus}.html"),
        ("WhatsMyName web interface (OSINT Combine)", f"https://whatsmyname.app/?q={handle_for_tools}"),
        ("IDCrawl (social+records)",      idcrawl_sf),
        ("Epieos (limited free)",         f"https://epieos.com/?q={name_plus}&t=name"),
    ]
    for name, url in realtime:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("LINKEDIN DEEP SEARCH")
    lines.append("=" * 50)
    lines.append("")
    # Google LinkedIn dorks routed through google_dork() (Mode 6: name quoted
    # once, state/location loose - never quoted).
    _, li_exact = google_dork(name_part, sites=["linkedin.com/in"])
    _, li_loc = google_dork(name_part, sites=["linkedin.com"],
                            terms=location_part)
    li = [
        ("LinkedIn People Search",     f"https://www.linkedin.com/search/results/people/?keywords={name_plus}"),
        ("Google LI Profile (exact)",  li_exact),
        *([("Google LI + Location",       li_loc)] if location_part else []),
    ]
    for name, url in li:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("REVERSE IMAGE & FACE SEARCH - FREE")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Upload subject photo to find additional profiles.")
    lines.append("")
    face = [
        ("Yandex ★ BEST for faces",  "https://yandex.com/images/"),
        ("PimEyes (PAID for results)",     "https://pimeyes.com/en"),
        ("Lenso.ai (face search)",    "https://lenso.ai/en"),
        ("Google Reverse Image",      "https://images.google.com/"),
        ("TinEye",                    "https://tineye.com/"),
        ("Bing Visual Search",        "https://www.bing.com/images/search?view=detailv2&iss=sbi"),
    ]
    for name, url in face:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("SOCIAL FOOTPRINT DORKS")
    lines.append("=" * 50)
    lines.append("")
    # Name-based social dorks run under BOTH surname orderings when present
    # (consistent with the other person modules).
    for nf in p["name_orderings"]:
        if len(p["name_orderings"]) > 1:
            lines.append(f"── DORKS FOR: {nf} ──")
            lines.append("")
        dorks = [
            f'"{nf}" site:facebook.com',
            f'"{nf}" site:instagram.com',
            f'"{nf}" site:twitter.com',
            f'"{nf}" site:linkedin.com',
            (f'"{nf}" "{location_part}" social media' if location_part else f'"{nf}" social media'),
            f'"{nf}" @gmail.com OR @yahoo.com OR @hotmail.com',
        ]
        for dork in dorks:
            encoded = urllib.parse.quote_plus(dork)
            lines.append(f"  {dork}")
            lines.append(f"  https://www.google.com/search?q={encoded}")
            lines.append("")

    # Identifier-specific dorks (not name-ordering dependent).
    id_dorks = []
    if username:
        id_dorks.append(f'"{username}"')
        id_dorks.append(f'"{username}" site:instagram.com OR site:twitter.com OR site:tiktok.com')
    if email:
        id_dorks.append(f'"{email}"')
    for dork in id_dorks:
        encoded = urllib.parse.quote_plus(dork)
        lines.append(f"  {dork}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "social_footprint", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: HIT & RUN / VEHICLE INVESTIGATION
# PLATE and LOCATION types only - not PERSON
# ══════════════════════════════════════════════════════════════════════════════

def module_hit_and_run(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "hit_and_run"})

    target_clean = target.upper().strip()
    parts = target_clean.split()
    NM_STATES = ["NM","TX","AZ","CO","CA","FL","NY","IL","OH","GA","NC","MI","PA","WA","OR"]

    state_assumed = False
    if len(parts) >= 2 and parts[-1] in NM_STATES:
        plate = parts[0].replace("-", "").replace(",", "").strip()
        state = parts[-1]
    elif len(parts) == 1 and 3 <= len(target_clean) <= 8 and target_clean.replace("-","").replace(",","").isalnum():
        plate = target_clean.replace("-", "").replace(",", "").strip()
        state = "NM"
        state_assumed = True
    else:
        plate = target_clean.replace(" ", "").replace("-", "").replace(",", "").strip()
        state = "NM"
        state_assumed = True

    is_vin = len(plate) == 17
    state_name = STATE_NAMES.get(state, "new-mexico").replace("-", " ").title()

    lines = []
    register_partial(job_id, "hit_and_run", lines)
    lines.append(f"TARGET:  {target}")
    if is_vin:
        lines.append(f"PARSED:  VIN={plate}")
    else:
        lines.append(f"PARSED:  Plate={plate}  State={state}"
                     + (" (ASSUMED, none given; add it like 'ABC123 TX' if different)" if state_assumed else ""))
    lines.append("")
    lines.append("⚠ NOTE: Free tools return make/model/theft data only.")
    lines.append("  Owner name/address requires state MVD DPPA request.")
    lines.append("")

    lines.append("=" * 50)
    lines.append("STEP 1 - IDENTIFY THE VEHICLE FROM PHOTO/VIDEO (FREE)")
    lines.append("=" * 50)
    lines.append("")
    lines.append("If you have a photo or partial image of the vehicle:")
    lines.append("")
    image_tools = [
        ("Carnet.ai - ID make/model from photo ★",   "https://carnet.ai/"),
        ("Remini - clean blurry/dark images",         "https://app.remini.ai/"),
        ("LetsEnhance - upscale low-res image",       "https://letsenhance.io/"),
        ("Google Reverse Image Search",               "https://images.google.com/"),
        ("Yandex Reverse Image (better for vehicles)","https://yandex.com/images/"),
        ("TinEye - find where image appears online",  "https://tineye.com/"),
    ]
    for name, url in image_tools:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("STEP 2 - VIN & PLATE LOOKUP (FREE)")
    lines.append("=" * 50)
    lines.append("")

    if is_vin:
        try:
            decoded = nhtsa_decode_vin(plate)
            if decoded:
                lines.append("LIVE NHTSA vPIC DECODE:")
                lines.extend("  " + d for d in decoded)
                lines.append("")
        except Exception as e:
            source_unavailable(lines, "NHTSA vPIC VIN decode", e)
        vin_links = [
            ("NHTSA VIN Decoder ★ FREE - specs/recalls",    f"https://vpic.nhtsa.dot.gov/decoder/Car/{plate}/0"),
            ("Driving-Tests.org VIN - 100% free no signup", f"https://driving-tests.org/vin-decoder/?vin={plate}"),
            ("EpicVIN - free basic decode",                 f"https://epicvin.com/vin-decoder?vin={plate}"),
            ("VinFreeCheck - free specs",                   f"https://www.vinfreecheck.com/?vin={plate}"),
            ("NICB VINCheck ★ FREE - stolen/salvage",      "https://www.nicb.org/vincheck"),
            ("NHTSA Recalls by VIN",                        f"https://www.nhtsa.gov/vehicle/{plate}///complaints"),
            ("NMVTIS Title Check",                          "https://www.vehiclehistory.gov/"),
        ]
    else:
        vin_links = [
            ("NHTSA VIN Decoder ★ FREE",                    "https://vpic.nhtsa.dot.gov/decoder/"),
            ("Driving-Tests.org VIN - 100% free no signup", "https://driving-tests.org/vin-decoder/"),
            ("EpicVIN Plate Lookup - free basic",           f"https://epicvin.com/license-plate-lookup?plate={plate}&state={state}"),
            ("Faxvin Plate Search - free decode",           f"https://www.faxvin.com/license-plate-lookup/{state.lower()}/{plate}"),
            ("VehicleHistory.com Plate",                    f"https://www.vehiclehistory.com/license-plate-search?plate={plate}&state={state}"),
            ("NICB VINCheck ★ FREE - stolen/salvage",      "https://www.nicb.org/vincheck"),
            ("NMVTIS Title Check",                          "https://www.vehiclehistory.gov/"),
            ("NHTSA Recalls",                               "https://www.nhtsa.gov/recalls"),
        ]
    for name, url in vin_links:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("STEP 3 - SOCIAL MEDIA PLATE SEARCH (FREE)")
    lines.append("=" * 50)
    lines.append("")
    lines.append("People post crash photos, road rage clips, and dashcam footage.")
    lines.append("")
    social_plate = [
        ("Facebook Posts",                f"https://www.facebook.com/search/posts/?q={plate}"),
        ("Instagram",                     f"https://www.instagram.com/explore/search/keyword/?q={plate}"),
        ("Twitter/X Live",                f"https://twitter.com/search?q=%22{plate}%22&f=live"),
        ("Reddit",                        f"https://www.reddit.com/search/?q=%22{plate}%22"),
        ("YouTube",                       f"https://www.youtube.com/results?search_query=%22{plate}%22"),
        ("Google Images Plate",           f"https://www.google.com/search?tbm=isch&q=%22{plate}%22+New+Mexico"),
        ("Nextdoor - local witness posts","https://nextdoor.com/"),
    ]
    for name, url in social_plate:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("STEP 4 - WITNESS & DASHCAM SOURCING (FREE)")
    lines.append("=" * 50)
    lines.append("")
    witness = [
        ("r/NewMexico - local hit & run reports",     "https://www.reddit.com/r/newmexico/search/?q=hit+and+run&sort=new"),
        ("r/Albuquerque",                             "https://www.reddit.com/r/Albuquerque/search/?q=hit+and+run&sort=new"),
        ("Google News - ABQ hit and run",             f"https://www.google.com/search?q=%22hit+and+run%22+%22albuquerque%22&tbm=nws"),
        ("ABQ Journal Search",                        f"https://www.abqjournal.com/?s=hit+run"),
        ("Waze Incident Map",                         "https://www.waze.com/livemap"),
    ]
    for name, url in witness:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("STEP 5 - OWNER IDENTIFICATION")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Once make/model/plate confirmed:")
    lines.append("  → NM MVD DPPA request for registered owner (staff handles)")
    lines.append("  → Run owner name through SKIP TRACE module")
    lines.append("  → Run owner name through PEOPLE SEARCH module")
    lines.append("  → NM Courts prior incidents:")
    lines.append("    https://caselookup.nmcourts.gov/caselookup/app")
    lines.append("")

    lines.append("=" * 50)
    lines.append("GOOGLE DORKS")
    lines.append("=" * 50)
    lines.append("")
    dorks = [
        f'"{plate}" {state_name} accident OR crash OR "hit and run"',
        f'"{plate}" {state} plate dashcam OR witness OR footage',
        f'"{plate}" site:facebook.com',
        f'"{plate}" site:reddit.com',
        f'"{target}" "hit and run" Albuquerque OR "New Mexico"',
        f'"{target}" accident OR crash "{state_name}"',
    ]
    for dork in dorks:
        encoded = urllib.parse.quote_plus(dork)
        lines.append(f"  {dork}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "hit_and_run", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PHOTO FORENSICS
# ══════════════════════════════════════════════════════════════════════════════

# ── Pure-Python EXIF reader (works without the exiftool binary) ──────────────
def _exif_gps_decimal(tags):
    """Judge the GPS position in ExifRead tags. Returns (state, lat, lon):
    "none"  - the file carries no GPS latitude/longitude tags at all
    "blank" - the tags are there but hold no usable position (0,0, a zero denominator, a missing
              hemisphere, or a value outside -90..90 / -180..180). Phones do this when a photo is shared.
    "ok"    - a real position, as signed decimal degrees."""
    if "GPS GPSLatitude" not in tags and "GPS GPSLongitude" not in tags:
        return "none", None, None
    try:
        def to_deg(tag, limit):
            parts = list(tag.values[:3])
            if len(parts) != 3:
                raise ValueError("incomplete")
            deg = []
            for v in parts:
                if not v.den:                      # zero denominator: the value is not a number
                    raise ValueError("zero denominator")
                deg.append(float(v.num) / float(v.den))
            d, m, sec = deg
            if not (0 <= m < 60 and 0 <= sec < 60):
                raise ValueError("minutes or seconds out of range")
            out = d + m / 60.0 + sec / 3600.0
            if out > limit:
                raise ValueError("out of range")
            return out
        lat = to_deg(tags["GPS GPSLatitude"], 90.0)
        lon = to_deg(tags["GPS GPSLongitude"], 180.0)
        lat_ref = str(tags["GPS GPSLatitudeRef"]).strip().upper()[:1]
        lon_ref = str(tags["GPS GPSLongitudeRef"]).strip().upper()[:1]
        if lat_ref not in ("N", "S") or lon_ref not in ("E", "W"):
            raise ValueError("hemisphere missing")
        if lat == 0.0 and lon == 0.0:              # "null island": what a blanked location looks like
            raise ValueError("0,0")
        return "ok", (-lat if lat_ref == "S" else lat), (-lon if lon_ref == "W" else lon)
    except Exception:
        return "blank", None, None


def _exif_gps_fix_time(tags):
    """The GPS fix date and time stored in the file (UTC by the EXIF standard), or None."""
    try:
        ts = tags.get("GPS GPSTimeStamp")
        ds = str(tags.get("GPS GPSDate", "")).strip()
        hms = None
        if ts is not None:
            vals = list(ts.values[:3])
            if len(vals) == 3 and all(v.den for v in vals):
                h, m, sec = [float(v.num) / float(v.den) for v in vals]
                if 0 <= h < 24 and 0 <= m < 60 and 0 <= sec < 61:
                    hms = f"{int(h):02d}:{int(m):02d}:{int(sec):02d}"
        date = None
        if re.fullmatch(r"\d{4}[:\-]\d{2}[:\-]\d{2}", ds):
            try:
                date = datetime.strptime(ds.replace("-", ":"), "%Y:%m:%d").strftime("%Y-%m-%d")
            except ValueError:
                date = None                         # e.g. 0000:00:00
        if date and hms:
            return f"{date} {hms} UTC"
        if date:
            return f"{date} (time not recorded)"
        if hms and hms != "00:00:00":
            return f"{hms} UTC (date not recorded)"
    except Exception:
        pass
    return None


def read_exif_summary(img_bytes):
    """Read EXIF with ExifRead. Returns (state, lines):
    state "ok"      - EXIF found, lines hold the summary
    state "none"    - file parsed but carries no EXIF
    state "unavailable" - ExifRead missing or could not parse; caller falls back."""
    try:
        import io
        import exifread
    except Exception:
        return "unavailable", []
    try:
        tags = exifread.process_file(io.BytesIO(img_bytes), details=False)
    except Exception as e:
        log_err("ExifRead parse", e)
        tags = None
        # HEIC/HEIF (iPhone): if ExifRead's container parser rejects the file,
        # find the embedded EXIF (a plain TIFF block after "Exif\0\0") and read that.
        if img_bytes[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1", b"ftyphevc", b"ftypmsf1"):
            pos = img_bytes.find(b"Exif\x00\x00")
            while pos != -1 and tags is None:
                tiff = img_bytes[pos + 6:pos + 10]
                if tiff in (b"MM\x00*", b"II*\x00"):
                    try:
                        tags = exifread.process_file(io.BytesIO(img_bytes[pos + 6:]), details=False)
                    except Exception as e2:
                        log_err("ExifRead HEIC fallback", e2)
                pos = img_bytes.find(b"Exif\x00\x00", pos + 1)
        if tags is None:
            return "unavailable", []
    tags = {k: v for k, v in tags.items() if not k.startswith("Thumbnail")}
    if not tags:
        head = img_bytes[:12]
        is_image = (head[:3] == b"\xff\xd8\xff" or head[:4] in (b"II*\x00", b"MM\x00*", b"\x89PNG")
                    or (head[:4] == b"RIFF" and head[8:12] == b"WEBP") or head[4:8] == b"ftyp")
        # Only claim "no EXIF" for a recognised image; anything else is "could not read".
        return ("none" if is_image else "unavailable"), []

    def val(*keys):
        for k in keys:
            if k in tags and str(tags[k]).strip():
                return str(tags[k]).strip(), k
        return None, None

    out = []
    # Date exactly as stored; never converted. Only an offset tag can say more.
    d, dk = val("EXIF DateTimeOriginal", "EXIF DateTimeDigitized", "Image DateTime")
    if d:
        label = {"EXIF DateTimeOriginal": "date taken", "EXIF DateTimeDigitized": "date digitized",
                 "Image DateTime": "file modified date (date taken not recorded)"}[dk]
        off, _ = val("EXIF OffsetTimeOriginal", "EXIF OffsetTimeDigitized", "EXIF OffsetTime")
        zone = f"UTC offset tag in file: {off}" if off else "camera clock, time zone not recorded"
        out.append(f"{'Date taken:' if dk == 'EXIF DateTimeOriginal' else label.capitalize() + ':':<15}{d}  ({zone})")
    else:
        out.append(f"{'Date taken:':<15}not recorded")
    make, _ = val("Image Make")
    model, _ = val("Image Model")
    out.append(f"{'Camera:':<15}{' '.join(x for x in (make, model) if x) or 'not recorded'}")
    sw, _ = val("Image Software")
    out.append(f"{'Software:':<15}{sw or 'not recorded'}")
    gps_state, glat, glon = _exif_gps_decimal(tags)
    if gps_state == "ok":
        out.append(f"{'GPS:':<15}{glat:.6f}, {glon:.6f}")
        out.append(f"{'Map:':<15}https://www.google.com/maps?q={glat:.6f},{glon:.6f}")
    elif gps_state == "blank":
        out.append(f"{'GPS:':<15}no valid position in the file")
        out.append("Location data was present but blanked. Phones often remove it when a photo is shared by text,")
        out.append("email or an app. Get the original file by cable or from the phone's cloud backup.")
    else:
        out.append(f"{'GPS:':<15}not recorded")
    fix = _exif_gps_fix_time(tags)
    if fix:
        out.append(f"{'GPS fix time:':<15}{fix}  (as stored in the file)")
    out.append("")
    out.append("Metadata can be edited or stripped. Treat as a lead and preserve the original file.")
    return "ok", out


def exif_report_lines(img_bytes, allow_exiftool=True):
    """The EXIF text shown under AUTOMATED METADATA EXTRACTION. One function so a photo fetched from a
    URL and a photo uploaded by an investigator read the same. With allow_exiftool False nothing is
    ever written to disk (uploads), and the fallback is skipped with a plain statement."""
    lines = []
    ex_state, ex_lines = read_exif_summary(img_bytes)
    if ex_state == "ok":
        lines.append("Source: ExifRead (built-in EXIF reader)")
        lines.append("")
        lines.extend(ex_lines)
    elif ex_state == "none":
        lines.append("No EXIF metadata found in this file.")
        lines.append("Social media and messaging apps usually strip EXIF, so this is common and does not")
        lines.append("mean the original photo had none. Ask for the original file from the source.")
        lines.append("")
        lines.append("Metadata can be edited or stripped. Treat as a lead and preserve the original file.")
    elif not allow_exiftool:
        lines.append("The built-in EXIF reader could not read this file, so no metadata was extracted.")
        lines.append("This is not a finding. Run the original file through one of the EXIF tools listed in the")
        lines.append("Photo & Video Forensics section.")
    elif not tool_available("exiftool"):
        lines.append("exiftool is NOT installed on this server, so no metadata was extracted.")
        lines.append("This is not a finding. Download the image and run it through the EXIF tools above.")
    else:
        with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as tf:
            tf.write(img_bytes)
            img_path = tf.name
        try:
            out, _, _ = run_cmd(["exiftool", img_path], timeout=15)
        finally:
            try:
                os.remove(img_path)
            except OSError:
                pass
        out = "\n".join(out.splitlines()[:40])
        lines.append(out if out else "No metadata found in this file. The image may have had its metadata stripped. "
                                  "This covers only this file and is not proof the original had none.")
    return ex_state, lines


def module_photo_forensics(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "photo_forensics"})
    from urllib.parse import quote
    lines = []
    register_partial(job_id, "photo_forensics", lines)
    lines.append(f"TARGET: {target}")
    lines.append("")
    is_url = target.startswith("http")
    target_encoded = quote(target, safe='') if is_url else target

    lines.append("=" * 50)
    lines.append("REVERSE IMAGE SEARCH - FREE")
    lines.append("=" * 50)
    lines.append("")

    if is_url:
        rev = [
            ("Google Reverse Image",    f"https://images.google.com/searchbyimage?image_url={target_encoded}"),
            ("TinEye",                  f"https://tineye.com/search?url={target_encoded}"),
            ("Yandex (Best for faces)", f"https://yandex.com/images/search?url={target_encoded}&rpt=imageview"),
            ("Bing Visual Search",      f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{target_encoded}"),
            ("Lenso.ai (Face Search)",  f"https://lenso.ai/en?url={target_encoded}"),
            ("PimEyes (PAID for results)",   "https://pimeyes.com/en"),
        ]
    else:
        rev = [
            ("Google Reverse Image",    "https://images.google.com/"),
            ("TinEye",                  "https://tineye.com/"),
            ("Yandex (Best for faces)", "https://yandex.com/images/"),
            ("Bing Visual Search",      "https://www.bing.com/images/search?view=detailv2&iss=sbi"),
            ("Lenso.ai (Face Search)",  "https://lenso.ai/en"),
            ("PimEyes (PAID for results)",   "https://pimeyes.com/en"),
        ]
    for name, url in rev:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("PHOTO METADATA EXTRACTION - FREE")
    lines.append("=" * 50)
    lines.append("")
    meta = [
        ("Jeffrey EXIF Viewer",            "http://exif.regex.info/exif.cgi"),
        ("ExifTool Online",                "https://exiftool.org/"),
        ("Metadata2Go",                    "https://www.metadata2go.com/"),
        ("FotoForensics (manipulation)",   "https://fotoforensics.com/"),
        ("Forensically (clone detection)", "https://29a.ch/photo-forensics/"),
        ("ImageEdited (edit detect)",      "https://imageedited.com/"),
    ]
    for name, url in meta:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("VIDEO FORENSICS - FREE")
    lines.append("=" * 50)
    lines.append("")
    video = [
        ("InVID WeVerify",      "https://www.invid-project.eu/tools-and-services/invid-verification-plugin/"),
        ("YouTube DataViewer",  "https://citizenevidence.amnestyusa.org/"),
        ("TrueMedia.org",       "https://www.truemedia.org/"),
    ]
    for name, url in video:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("GEOLOCATION FROM PHOTOS - FREE")
    lines.append("=" * 50)
    lines.append("")
    geo = [
        ("SunCalc (shadow/time analysis)", "https://www.suncalc.org/"),
        ("Google Maps Street View",        "https://www.google.com/maps"),
        ("Bing Maps Bird's Eye",           "https://www.bing.com/maps"),
        ("Google Earth Web",               "https://earth.google.com/web/"),
        ("Overpass Turbo (OpenStreetMap)", "https://overpass-turbo.eu/"),
        ("GeoHack",                        "https://geohack.toolforge.org/"),
    ]
    for name, url in geo:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    if is_url:
        lines.append("=" * 50)
        lines.append("AUTOMATED METADATA EXTRACTION")
        lines.append("=" * 50)
        lines.append("")
        try:
            img_bytes = fetch_public_bytes(target, max_bytes=10 * 1024 * 1024, timeout=15)
            lines.extend(exif_report_lines(img_bytes, allow_exiftool=True)[1])
        except ValueError as e:
            lines.append(f"Image not fetched: {e}.")
        except Exception as e:
            log_err("photo_forensics image fetch", e)
            lines.append(f"Could not fetch the image for automated extraction ({short_err(e)}).")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "photo_forensics", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: GEOLOCATION
# ══════════════════════════════════════════════════════════════════════════════

def module_geolocation(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "geolocation"})
    lines = []
    register_partial(job_id, "geolocation", lines)
    lines.append(f"TARGET: {target}")
    lines.append("")
    loc_plus = urllib.parse.quote_plus(target)

    lines.append("=" * 50)
    lines.append("MAP INTELLIGENCE - FREE")
    lines.append("=" * 50)
    lines.append("")
    maps = [
        ("Google Maps",        f"https://www.google.com/maps/search/{loc_plus}"),
        ("Google Street View", f"https://www.google.com/maps?q={loc_plus}&layer=c"),
        ("Google Earth Web",   f"https://earth.google.com/web/search/{loc_plus}"),
        ("Bing Maps",          f"https://www.bing.com/maps?q={loc_plus}"),
        ("OpenStreetMap",      f"https://www.openstreetmap.org/search?query={loc_plus}"),
        ("Apple Maps",         f"https://maps.apple.com/?q={loc_plus}"),
    ]
    for name, url in maps:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("SATELLITE & HISTORICAL IMAGERY - FREE")
    lines.append("=" * 50)
    lines.append("")
    satellite = [
        ("Google Earth Historical",  f"https://earth.google.com/web/search/{loc_plus}"),
        ("Sentinel Hub (Satellite)", "https://www.sentinel-hub.com/explore/eobrowser/"),
        ("USGS EarthExplorer",       "https://earthexplorer.usgs.gov/"),
        ("NASA Worldview",           "https://worldview.earthdata.nasa.gov/"),
        ("Bing Birds Eye",           f"https://www.bing.com/maps?q={loc_plus}&style=b"),
    ]
    for name, url in satellite:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("SPECIALIZED LOCATION TOOLS - FREE")
    lines.append("=" * 50)
    lines.append("")
    special = [
        ("Wigle.net (WiFi Networks)", "https://wigle.net/search#fullSearch"),
        ("Overpass Turbo",            "https://overpass-turbo.eu/"),
        ("SunCalc (Sun Position)",    "https://www.suncalc.org/"),
        ("CalcMaps (Distance/Area)",  "https://www.calcmaps.com/map-distance/"),
    ]
    for name, url in special:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    if valid_ip(target.strip()):
        try:
            g = geoip_lookup(target.strip())
            lines.append("=" * 50)
            lines.append("IP GEOLOCATION (LIVE)")
            lines.append("=" * 50)
            lines.append("")
            lines.append(f"IP:       {g.get('ip', target)}")
            lines.append(f"City:     {g.get('city') or 'N/A'}")
            lines.append(f"Region:   {g.get('region') or 'N/A'}")
            lines.append(f"Country:  {g.get('country') or 'N/A'}")
            lines.append(f"Org/ISP:  {g.get('org') or 'N/A'}")
            lines.append(f"Lat/Lon:  {g.get('lat', 'N/A')}, {g.get('lon', 'N/A')}")
            if g.get("lat") and g.get("lon"):
                lines.append(f"Maps:     https://www.google.com/maps?q={g['lat']},{g['lon']}")
            lines.append("Approximate (ISP or hosting location), not a street address.")
            lines.append("")
        except Exception as e:
            source_unavailable(lines, "IP geolocation", e)

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "geolocation", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: USERNAME SEARCH
# ══════════════════════════════════════════════════════════════════════════════

def module_username_search(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "username_search"})
    lines = []
    register_partial(job_id, "username_search", lines)
    lines.append(f"TARGET USERNAME: {target}")
    lines.append("")

    lines.append("=" * 50)
    lines.append("AUTOMATED SCANNER")
    lines.append("=" * 50)
    lines.append("")
    sherlock_checked = set()
    lines.extend(run_username_scanners(target, job_id, sherlock_checked))

    lines.append("=" * 50)
    lines.append("MANUAL USERNAME SEARCH - FREE")
    lines.append("=" * 50)
    lines.append("")
    sites = [
        ("WhatsMyName web interface (OSINT Combine), no install", f"https://whatsmyname.app/?q={target}"),
        ("Sherlock Online ★ browser-based",          f"https://sherlock-osint.com/?username={target}"),
        ("Forensic OSINT Username Search",           f"https://www.forensicosint.com/free-tools/username-search?username={target}"),
        ("IDCrawl ★ FREE",                           f"https://www.idcrawl.com/{target}"),
        ("UserSearch.org",                           f"https://usersearch.org/results_normal.php?q={target}"),
        ("Namechk",                                  f"https://namechk.com/{target}"),
        ("Instant Username",                         f"https://instantusername.com/#/{target}"),
    ]
    for name, url in sites:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("PLATFORM DIRECT CHECKS")
    lines.append("=" * 50)
    lines.append("")
    # (label, address, the name Sherlock uses for the same site)
    platforms = [
        ("Twitter/X",      f"https://twitter.com/{target}", "Twitter"),
        ("Instagram",      f"https://www.instagram.com/{target}/", "Instagram"),
        ("TikTok",         f"https://www.tiktok.com/@{target}", "TikTok"),
        ("YouTube",        f"https://www.youtube.com/@{target}", "YouTube"),
        ("Reddit",         f"https://www.reddit.com/user/{target}", "Reddit"),
        ("GitHub",         f"https://github.com/{target}", "GitHub"),
        ("LinkedIn",       f"https://www.linkedin.com/in/{target}", "LinkedIn"),
        ("Pinterest",      f"https://www.pinterest.com/{target}/", "Pinterest"),
        ("Twitch",         f"https://www.twitch.tv/{target}", "Twitch"),
        ("Snapchat",       f"https://www.snapchat.com/add/{target}", "Snapchat"),
        ("Venmo",          f"https://venmo.com/{target}", "Venmo"),
        ("Cash App",       f"https://cash.app/${target}", "CashApp"),
        ("Telegram",       f"https://t.me/{target}", "Telegram"),
        ("Patreon",        f"https://www.patreon.com/{target}", "Patreon"),
        ("Linktree",       f"https://linktr.ee/{target}", "Linktree"),
        ("Chess.com ★",    f"https://www.chess.com/member/{target}", "Chess"),
        ("SoundCloud",     f"https://soundcloud.com/{target}", "SoundCloud"),
        ("Spotify",        f"https://open.spotify.com/user/{target}", "Spotify"),
        ("Steam",          f"https://steamcommunity.com/id/{target}", "Steam Community (User)"),
        ("Xbox Gamertag",  f"https://xboxgamertag.com/search/{target}", "Xbox Gamertag"),
        ("PSN Profiles",   f"https://psnprofiles.com/{target}", "PSNProfiles.com"),
        ("Flickr",         f"https://www.flickr.com/people/{target}", "Flickr"),
        ("Medium",         f"https://medium.com/@{target}", "Medium"),
        ("Substack",       f"https://{target}.substack.com", "Substack"),
        ("About.me",       f"https://about.me/{target}", "About.me"),
        ("Gravatar",       f"https://gravatar.com/{target}", "Gravatar"),
    ]
    # Only sites the scanner did not check, or could not reach. The ones it did check are
    # already reported above, so repeating them here only adds clutter.
    checked_lc = {n.lower() for n in sherlock_checked}
    remaining = [(n, u) for n, u, sn in platforms if sn.lower() not in checked_lc]
    if not remaining:
        lines.append("Every site in this list was checked by the scanner above.")
        lines.append("")
    else:
        lines.append("Only sites the scanner did not check or could not reach are listed here.")
        lines.append("")
        for name, url in remaining:
            lines.append(f"[{name}]")
            lines.append(f"  {url}")
            lines.append("")

    lines.append("=" * 50)
    lines.append("NOT CHECKED BY THE SCANNER - OPEN BY HAND")
    lines.append("=" * 50)
    lines.append("Sherlock has no check for these sites. Some need a login to show anything, and a page")
    lines.append("that loads is not proof the account belongs to your subject.")
    lines.append("")
    q = urllib.parse.quote(target, safe="")
    by_hand = [
        ("Facebook (profile address)",   f"https://www.facebook.com/{q}"),
        ("PayPal.me",                    f"https://www.paypal.me/{q}"),
        ("eBay (seller page)",           f"https://www.ebay.com/usr/{q}"),
        ("Etsy (member page)",           f"https://www.etsy.com/people/{q}"),
        ("Tinder (web profile, if public)", f"https://tinder.com/@{q}"),
        ("Quora (profile)",              f"https://www.quora.com/profile/{q}"),
        ("Mercari (search the name on the site)",   f"https://www.google.com/search?q=site%3Amercari.com+%22{q}%22"),
        ("OfferUp (search the name on the site)",   f"https://www.google.com/search?q=site%3Aofferup.com+%22{q}%22"),
        ("Craigslist (search the name on the site)", f"https://www.google.com/search?q=site%3Acraigslist.org+%22{q}%22"),
        ("Nextdoor (search the name on the site)",  f"https://www.google.com/search?q=site%3Anextdoor.com+%22{q}%22"),
    ]
    for name, url in by_hand:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "username_search", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PHONE LOOKUP
# ══════════════════════════════════════════════════════════════════════════════

_PHONE_STOP = {"Phone", "Number", "Numbers", "Search", "Lookup", "Call", "Calls", "Caller", "Free",
               "Reverse", "Directory", "Address", "Report", "Reports", "Spam", "Scam", "Who", "Results",
               "People", "Public", "Records", "Info", "Information", "Details", "Number:"}


def phone_pattern_analysis(number):
    """
    Telespot-inspired pattern analysis.
    Runs 10 phone format variations through DuckDuckGo HTML endpoint,
    parses results, extracts names/locations/usernames with frequency counts.
    No API key required.
    """
    import re
    from urllib.parse import quote

    clean = number.replace("-","").replace("(","").replace(")","").replace(" ","").replace("+1","").strip()
    if len(clean) != 10:
        return None

    # Generate 10 format variations
    formats = [
        f"{clean}",
        f"{clean[:3]}-{clean[3:6]}-{clean[6:]}",
        f"({clean[:3]}) {clean[3:6]}-{clean[6:]}",
        f"({clean[:3]}){clean[3:6]}-{clean[6:]}",
        f"+1{clean}",
        f"+1-{clean[:3]}-{clean[3:6]}-{clean[6:]}",
        f"1-{clean[:3]}-{clean[3:6]}-{clean[6:]}",
        f"1{clean}",
        f"{clean[:3]}.{clean[3:6]}.{clean[6:]}",
        f"{clean[:3]} {clean[3:6]} {clean[6:]}",
    ]

    all_text = []
    searched = 0
    blocked = 0

    def one_query(fmt):
        """Return ("text", snippet) | ("empty", "") | ("blocked", "")."""
        try:
            html = http_post(
                "https://html.duckduckgo.com/html/",
                data={"q": f'"{fmt}"'},
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=12,
            )
            # Data-center addresses are often served a challenge page instead of
            # results. That is a blocked query, not "nothing found".
            if re.search(r"anomaly|captcha|unusual traffic|are you a human", html, re.I) \
                    and "result__snippet" not in html:
                record_source("html.duckduckgo.com", "fail", "blocked by a challenge page")
                return "blocked", ""
            matches = re.findall(r'class=.result__snippet.[^>]*>([^<]+)<', html)
            snippet = " ".join(matches[:15])
            if not snippet:
                record_unusable("html.duckduckgo.com", "answered with no results")
            return ("text", snippet) if snippet else ("empty", "")
        except Exception as e:
            log_err("DuckDuckGo phone scrape (number not logged)", e)
            return "blocked", ""  # a failed query is "not completed", never "nothing found"

    # Three number formats, searched at the same time (was six, one after another,
    # up to about 72 seconds). Three formats cover the common ways pages print a number.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as pool:
        outcomes = list(pool.map(ctx_wrap(one_query), formats[:3]))
    for kind, snippet in outcomes:
        if kind == "text":
            all_text.append(snippet)
            searched += 1
        elif kind == "blocked":
            blocked += 1

    if not all_text:
        return {"confidence": "INSUFFICIENT DATA", "names": [],
                "locations": [], "usernames": [], "formats_searched": 0, "blocked": blocked}

    combined = " ".join(all_text).lower()

    # Name extraction - capitalized word pairs common in name contexts
    name_pattern = re.compile(r'\b([A-Z][a-z]{1,15})\s+([A-Z][a-z]{1,20})\b')
    raw_names = {}
    for chunk in all_text:
        for match in name_pattern.finditer(chunk):
            name = f"{match.group(1)} {match.group(2)}"
            # Filter common false positives
            skip = ['Search Results','Phone Number','White Pages','People Search',
                    'Real People','Find People','Public Records','United States',
                    'New Mexico','North America','South America','East Coast',
                    'West Coast','Phone Book','Reverse Lookup','Free Search']
            if name not in skip and len(name) > 6 and not (_PHONE_STOP & set(name.split())):
                raw_names[name] = raw_names.get(name, 0) + 1

    # Location extraction - city/state patterns
    us_states = ['Alabama','Alaska','Arizona','Arkansas','California','Colorado',
                 'Connecticut','Delaware','Florida','Georgia','Hawaii','Idaho',
                 'Illinois','Indiana','Iowa','Kansas','Kentucky','Louisiana',
                 'Maine','Maryland','Massachusetts','Michigan','Minnesota',
                 'Mississippi','Missouri','Montana','Nebraska','Nevada',
                 'New Hampshire','New Jersey','New Mexico','New York',
                 'North Carolina','North Dakota','Ohio','Oklahoma','Oregon',
                 'Pennsylvania','Rhode Island','South Carolina','South Dakota',
                 'Tennessee','Texas','Utah','Vermont','Virginia','Washington',
                 'West Virginia','Wisconsin','Wyoming','District of Columbia']
    state_abbrevs = ['AL','AK','AZ','AR','CA','CO','CT','DE','FL','GA','HI','ID',
                     'IL','IN','IA','KS','KY','LA','ME','MD','MA','MI','MN','MS',
                     'MO','MT','NE','NV','NH','NJ','NM','NY','NC','ND','OH','OK',
                     'OR','PA','RI','SC','SD','TN','TX','UT','VT','VA','WA','WV',
                     'WI','WY','DC']

    raw_locs = {}
    joined = " ".join(all_text)
    # Full state names: word-boundary, case-insensitive.
    for state in us_states:
        count = len(re.findall(r'\b' + re.escape(state) + r'\b', joined, re.IGNORECASE))
        if count > 0:
            raw_locs[state] = count
    for abbr in state_abbrevs:
        count = len(re.findall(r'\b' + abbr + r'\b', " ".join(all_text)))
        if count > 0:
            existing = raw_locs.get(abbr, 0)
            raw_locs[abbr] = existing + count

    # City extraction - look for "city, ST" patterns
    city_pattern = re.compile(r'\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?),\s*([A-Z]{2})\b')
    for chunk in all_text:
        for match in city_pattern.finditer(chunk):
            city_state = f"{match.group(1)}, {match.group(2)}"
            raw_locs[city_state] = raw_locs.get(city_state, 0) + 2  # weight city+state higher

    # Username extraction - @handle patterns
    username_pattern = re.compile(r'@([a-zA-Z0-9_]{3,20})')
    raw_usernames = {}
    for chunk in all_text:
        for match in username_pattern.finditer(chunk):
            uname = f"@{match.group(1)}"
            raw_usernames[uname] = raw_usernames.get(uname, 0) + 1

    # Score confidence
    top_names = sorted(raw_names.items(), key=lambda x: x[1], reverse=True)[:5]
    top_locs = sorted(raw_locs.items(), key=lambda x: x[1], reverse=True)[:5]
    top_users = sorted(raw_usernames.items(), key=lambda x: x[1], reverse=True)[:5]

    max_name_count = top_names[0][1] if top_names else 0
    if max_name_count >= 8:
        confidence = "HIGH"
    elif max_name_count >= 4:
        confidence = "MEDIUM"
    elif max_name_count >= 2:
        confidence = "LOW"
    else:
        confidence = "INSUFFICIENT DATA"

    return {
        "confidence": confidence,
        "names": top_names,
        "locations": top_locs,
        "usernames": top_users,
        "formats_searched": searched,
        "blocked": blocked,
    }


def module_phone(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "phone"})
    clean = target.replace("-","").replace("(","").replace(")","").replace(" ","").replace("+1","").strip()
    formatted = f"({clean[:3]}) {clean[3:6]}-{clean[6:]}" if len(clean) == 10 else target
    phone_plus1 = f"+1{clean}" if len(clean) == 10 else target

    lines = []
    register_partial(job_id, "phone", lines)
    lines.append(f"TARGET:    {formatted}")
    lines.append(f"CLEANED:   {clean}")
    lines.append("")

    # Run Telespot-inspired pattern analysis
    if len(clean) == 10:
        try:
            analysis = phone_pattern_analysis(clean)
            if analysis and analysis["confidence"] != "INSUFFICIENT DATA":
                lines.append("=" * 50)
                lines.append("PATTERN ANALYSIS - LIVE CROSS-ENGINE CORRELATION")
                lines.append("=" * 50)
                lines.append("")
                top = analysis["names"][0] if analysis["names"] else None
                if top:
                    lines.append(f"Repetition:  the most repeated name, {top[0]}, appeared {top[1]}x in the search snippets.")
                lines.append("             That counts how often a name appeared. It is NOT a confidence that the name belongs to this number's owner.")
                lines.append(f"Formats searched: {analysis['formats_searched']} variations across DuckDuckGo")
                lines.append("Names are pulled from snippets by pattern and include false positives. Treat as leads only.")
                lines.append("")
                if analysis["names"]:
                    lines.append("NAMES FOUND:")
                    for name, count in analysis["names"]:
                        star = " ★" if count == analysis["names"][0][1] else ""
                        lines.append(f"  {name} - {count}x{star}")
                    lines.append("")
                if analysis["locations"]:
                    lines.append("LOCATIONS:")
                    for loc, count in analysis["locations"]:
                        star = " ★" if count == analysis["locations"][0][1] else ""
                        lines.append(f"  {loc} - {count}x{star}")
                    lines.append("")
                if analysis["usernames"]:
                    lines.append("USERNAMES:")
                    for uname, count in analysis["usernames"]:
                        lines.append(f"  {uname} - {count}x")
                    lines.append("")
                lines.append("NOTE: Cross-reference top names through Skip Trace module.")
                lines.append("")
            elif analysis and analysis.get("blocked"):
                lines.append("Pattern analysis: NOT COMPLETED. The search engine blocked or failed the queries from this server.")
                lines.append("This is NOT a negative result. Search the number by hand (see Google dorks below).")
                lines.append("")
            else:
                lines.append("Pattern analysis: insufficient public data for this number. This covers only the search "
                             "snippets returned and is not proof the number has no public listings.")
                lines.append("")
        except Exception as e:
            log_err("phone pattern analysis", e)
            lines.append(f"Pattern analysis unavailable: {str(e)}")
            lines.append("")

    ipqs_key = os.environ.get("IPQS_API_KEY", "")
    nv_key = os.environ.get("NUMVERIFY_API_KEY", "")

    def _ipqs(lines):
        try:
            ipqs_url = ("https://www.ipqualityscore.com/api/json/phone/"
                        + urllib.parse.quote(ipqs_key, safe="")
                        + "/" + urllib.parse.quote(clean, safe=""))
            ipqs_data = http_get_json(ipqs_url, timeout=10)
            if ipqs_data.get("success"):
                lines.append("=== CARRIER INTELLIGENCE (IPQS) ===")
                lines.append(f"Valid:        {ipqs_data.get('valid', 'N/A')}")
                lines.append(f"Line Type:    {ipqs_data.get('line_type', 'N/A')}")
                lines.append(f"Carrier:      {ipqs_data.get('carrier', 'N/A')}")
                lines.append(f"Country:      {ipqs_data.get('country', 'N/A')}")
                lines.append(f"Risky:        {ipqs_data.get('risky', False)}")
                lines.append(f"Spam Score:   {ipqs_data.get('fraud_score', 'N/A')}")
                lines.append(f"VoIP:         {ipqs_data.get('VOIP', False)}")
                lines.append(f"Prepaid:      {ipqs_data.get('prepaid', False)}")
                lines.append("")
            else:
                raise RuntimeError("IPQS returned an error: " + str(ipqs_data.get("message", "no success flag"))[:120])
        except Exception as e:
            source_unavailable(lines, "IPQS carrier lookup", e)

    def _numverify(lines):
        try:
            nv_url = ("http://apilayer.net/api/validate?access_key="
                      + urllib.parse.quote_plus(nv_key)
                      + "&number=" + urllib.parse.quote_plus(clean)
                      + "&country_code=US&format=1")
            nv_data = http_get_json(nv_url, timeout=10)
            if nv_data.get("valid"):
                lines.append("=== CARRIER INTELLIGENCE (NUMVERIFY) ===")
                lines.append(f"Line Type:    {nv_data.get('line_type', 'N/A')}")
                lines.append(f"Carrier:      {nv_data.get('carrier', 'N/A')}")
                lines.append(f"Location:     {nv_data.get('location', 'N/A')}")
                lines.append("")
            elif nv_data.get("success") is False or "error" in nv_data:
                raise RuntimeError("Numverify returned an error: " + str((nv_data.get("error") or {}).get("info", "unknown"))[:120])
        except Exception as e:
            source_unavailable(lines, "Numverify carrier lookup", e)

    # The two carrier lookups run at the same time, and only if their key is set.
    carrier = []
    if ipqs_key:
        carrier.append(_ipqs)
    if nv_key:
        carrier.append(_numverify)
    if carrier:
        outs = [[] for _ in carrier]
        workers = [threading.Thread(target=ctx_wrap(fn), args=(buf,)) for fn, buf in zip(carrier, outs)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        for buf in outs:
            lines.extend(buf)

    if not ipqs_key and not nv_key:
        lines.append("Add IPQS_API_KEY or NUMVERIFY_API_KEY to Render env vars for live carrier data.")
        lines.append("")

    lines.append("=" * 50)
    lines.append("FREE REVERSE LOOKUP SITES")
    lines.append("=" * 50)
    lines.append("")
    lines.append("⚠ NOTE: SpyDialer calls the number silently to retrieve voicemail.")
    lines.append("  Target may see a missed call. Use intentionally.")
    lines.append("")
    sites = [
        ("SPYDIALER ★ FREE - name via voicemail",   f"https://www.spydialer.com/default.aspx?phone={clean}"),
        ("NUMLOOKUP ★ FREE - owner name, carrier",   f"https://www.numlookup.com/?number={clean}"),
        ("ANYWHO (free directory)",                 f"https://www.anywho.com/reverse-lookup/{clean}"),
        ("TRUEPEOPLESEARCH ★ FREE",                  f"https://www.truepeoplesearch.com/results?phoneno={clean}"),
        ("THATSTHEM ★ FREE",                         f"https://thatsthem.com/phone/{clean}"),
        ("FASTPEOPLESEARCH",                          f"https://www.fastpeoplesearch.com/phone/{clean}"),
        ("FONEFINDER (carrier lookup)",              f"https://fonefinder.net/findphone.php?areacode={clean[:3]}&exchange={clean[3:6]}&thenumber={clean[6:]}"),
        ("USPHONEBOOK",                              f"https://www.usphonebook.com/{clean}"),
        ("411.COM",                                  f"https://www.411.com/phone/{clean}"),
        ("TRUECALLER (login required, limited)",                f"https://www.truecaller.com/search/us/{clean}"),
    ]
    for name, url in sites:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("SPAM & REPORT DATABASES - FREE")
    lines.append("=" * 50)
    lines.append("")
    spam_sites = [
        ("800NOTES",       f"https://800notes.com/Phone.aspx/{clean}"),
        ("CALLERCENTER",   f"https://callercenter.com/{clean}"),
        ("NOMOROBO",       f"https://www.nomorobo.com/lookup/{clean}"),
        ("SPAMCALLS",      f"https://spamcalls.net/en/search?n={clean}"),
        ("WHOCALLEDUS",    f"https://whocalledus.com/calls/{clean}/"),
    ]
    for name, url in spam_sites:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("GOOGLE DORKS")
    lines.append("=" * 50)
    lines.append("")
    dorks = [
        f'"{formatted}"',
        f'"{clean}"',
        f'"{phone_plus1}"',
        f'"{formatted}" name address',
        f'"{clean}" site:facebook.com',
        f'"{clean}" spam OR scam OR fraud',
    ]
    for dork in dorks:
        encoded = urllib.parse.quote_plus(dork)
        lines.append(f"  {dork}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "phone", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: EMAIL INVESTIGATION
# ══════════════════════════════════════════════════════════════════════════════

def module_email_investigate(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "email_investigate"})
    lines = []
    register_partial(job_id, "email_investigate", lines)
    lines.append(f"TARGET EMAIL: {target}")
    lines.append("")

    used, hh_status = run_holehe(target, job_id)
    lines.append("=" * 50)
    lines.append("HOLEHE - ACCOUNT DETECTION (120+ SITES)")
    lines.append("=" * 50)
    lines.append("")
    lines.append(f"Status: {hh_status}")
    if used:
        lines.append(f"{len(used)} site(s) report an account for this email (existence only; confirm by hand):")
        lines.extend(used)
    lines.append("")

    # EmailRep: live call removed. emailrep.io rejects keyless requests and is
    # closed to new users, so there is no way to get a key.
    lines.append("=" * 50)
    lines.append("EMAIL REPUTATION - EMAILREP")
    lines.append("=" * 50)
    lines.append("")
    lines.append("EmailRep unavailable: service closed to new users")
    lines.append("")

    try:
        domain = target.split("@")[1].strip()
        if valid_hostname(domain):
            a_recs, _ = dns_lookup(domain, "A")
            mx_recs, _ = dns_lookup(domain, "MX")
            if a_recs or mx_recs:
                lines.append("=" * 50)
                lines.append(f"EMAIL DOMAIN INTEL: {domain}")
                lines.append("=" * 50)
                lines.append("")
                if a_recs:
                    lines.append(f"Domain IP:   {a_recs[0]}")
                if mx_recs:
                    lines.append("Mail Server: " + ", ".join(mx_recs[:4]))
                lines.append("")
    except Exception as e:
        source_unavailable(lines, "Email domain DNS lookup", e)

    lines.append("=" * 50)
    lines.append("FREE LOOKUP SITES")
    lines.append("=" * 50)
    lines.append("")
    # Generate MD5 hash of email for Gravatar lookup
    import hashlib
    email_hash = hashlib.md5(target.lower().strip().encode()).hexdigest()
    lines.append("TIP: Gravatar - if this email has a Gravatar account, the avatar URL")
    lines.append("  returns their photo. Reverse image search it for more leads.")
    lines.append(f"  Avatar direct: https://www.gravatar.com/avatar/{email_hash}?d=404")
    lines.append("")

    sites = [
        ("GRAVATAR ★ FREE - photo+name+socials",  f"https://gravatar.com/{email_hash}"),
        ("GRAVATAR AVATAR CHECK",                  f"https://www.gravatar.com/avatar/{email_hash}?d=404"),
        ("TRUEPEOPLESEARCH ★ FREE",                f"https://www.truepeoplesearch.com/results?emailaddress={target}"),
        ("THATSTHEM ★ FREE",                       f"https://thatsthem.com/email/{target}"),
        ("EMAILREP (reputation)",                  f"https://emailrep.io/{target}"),
        ("HUNTER.IO (free account, limited)",                     f"https://hunter.io/email-verifier/{target}"),
        ("EPIEOS (limited free)",                 f"https://epieos.com/?q={target}&t=email"),
        ("GHunt (Google account OSINT)",           f"https://www.google.com/search?q=%22{target}%22+site:accounts.google.com"),
    ]
    lines.append("NOTE: Breach/leak data for this email is covered in the")
    lines.append("      dedicated Breach & Leak module - run it alongside this one.")
    lines.append("")
    for name, url in sites:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("GOOGLE DORKS")
    lines.append("=" * 50)
    lines.append("")
    dorks = [
        f'"{target}"',
        f'"{target}" name address phone',
        f'"{target}" site:linkedin.com',
        f'"{target}" site:facebook.com',
        f'"{target}" resume OR CV OR "contact me"',
        f'"{target}" inurl:profile OR inurl:account',
    ]
    for dork in dorks:
        encoded = urllib.parse.quote_plus(dork)
        lines.append(f"  {dork}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "email_investigate", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: BREACH & LEAK
# Standalone breach intelligence - live XposedOrNot API (free, no key required)
# plus verified free breach-checking resources and unique leak-focused dorks.
# Available for PERSON, EMAIL, USERNAME target types.
# ══════════════════════════════════════════════════════════════════════════════

def module_breach_leak(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "breach_leak"})
    lines = []
    register_partial(job_id, "breach_leak", lines)

    ex = extra or {}
    provided_email = (ex.get("email") or "").strip()

    # The breach check runs against an email. Use the target when it is itself an
    # email; otherwise fall back to an email supplied alongside a PERSON search.
    if "@" in target and "." in target.split("@")[-1]:
        email_subject = target
    else:
        email_subject = provided_email
    is_email = bool(email_subject) and "@" in email_subject and "." in email_subject.split("@")[-1]

    lines.append(f"TARGET: {target}")
    if email_subject and email_subject != target:
        lines.append(f"EMAIL:  {email_subject}")
    lines.append("")

    # ── LIVE API CALL - XposedOrNot (genuinely free, no key, no signup) ──
    if is_email:
        try:
            xon_url = ("https://api.xposedornot.com/v1/check-email/"
                       + urllib.parse.quote(email_subject, safe=""))
            data = http_get_json(xon_url, timeout=10, ok_statuses=(404,), retry=True)
            lines.append("=" * 50)
            lines.append("LIVE BREACH CHECK - XPOSEDORNOT (FREE API)")
            lines.append("=" * 50)
            lines.append("")
            if data.get("status") == "success" and data.get("breaches"):
                breach_list = data["breaches"][0] if isinstance(data["breaches"][0], list) else data["breaches"]
                lines.append(f"⚠ FOUND IN {len(breach_list)} BREACH(ES):")
                for b in breach_list:
                    lines.append(f"  • {b}")
                lines.append("")
                lines.append("This confirms the email is real and has been used to register")
                lines.append("accounts on these specific platforms - useful for identity confirmation")
                lines.append("and finding additional accounts tied to the same subject.")
            elif data.get("Error") == "Not found":
                lines.append("No breaches found for this email in XposedOrNot's database. This covers only that one "
                             "source and is not proof the email was never in a breach.")
            else:
                lines.append("No conclusive result returned by XposedOrNot. This is NOT a negative result.")
            lines.append("")
        except Exception as e:
            log_err("XposedOrNot breach check", e)
            lines.append(f"[!] XposedOrNot live check UNAVAILABLE ({short_err(e)}). NOT a negative result; use the manual sites below.")
            lines.append("")
    else:
        lines.append("NOTE: Live XposedOrNot API check requires an email address.")
        lines.append("If you have a suspected email for this subject, run it through")
        lines.append("the Email Investigation module or re-run this module with the email.")
        lines.append("")

    # ── FREE BREACH CHECK SITES ──
    lines.append("=" * 50)
    lines.append("FREE BREACH CHECK SITES")
    lines.append("=" * 50)
    lines.append("")

    if is_email:
        breach_sites = [
            ("XposedOrNot ★ FREE - no signup",       f"https://xposedornot.com/"),
            ("Have I Been Pwned ★ FREE (site only)",  f"https://haveibeenpwned.com/account/{email_subject}"),
            ("Mozilla Monitor ★ FREE",                 f"https://monitor.mozilla.org/"),
            ("BreachDirectory ★ FREE",                 f"https://breachdirectory.org/"),
            ("LeakCheck.net (1 free lookup)",          f"https://leakcheck.net/"),
        ]
    else:
        breach_sites = [
            ("XposedOrNot ★ FREE - no signup",       "https://xposedornot.com/"),
            ("Mozilla Monitor ★ FREE",                 "https://monitor.mozilla.org/"),
            ("BreachDirectory ★ FREE",                 "https://breachdirectory.org/"),
            ("LeakCheck.net (1 free lookup)",          "https://leakcheck.net/"),
        ]

    for name, url in breach_sites:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("PAID / PROFESSIONAL TOOLS (for reference - not verified free)")
    lines.append("=" * 50)
    lines.append("")
    lines.append("These require payment for full results - use only if free sources")
    lines.append("are insufficient and the case justifies the cost:")
    lines.append("")
    paid_note = [
        ("DeHashed - per-query pricing",   "https://www.dehashed.com/"),
        ("Intelligence X - paid full results", "https://intelx.io/"),
        ("LeakCheck Pro - subscription",   "https://leakcheck.io/"),
    ]
    for name, url in paid_note:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    # ── UNIQUE BREACH-FOCUSED DORKS - not duplicated anywhere else in FIVE T ──
    lines.append("=" * 50)
    lines.append("BREACH & LEAK DORKS - UNIQUE TO THIS MODULE")
    lines.append("=" * 50)
    lines.append("")
    lines.append("These target leak/dump-specific patterns not covered by")
    lines.append("People Search, Skip Trace, or the general Dorks module.")
    lines.append("")

    # A city/state entered with the name arrives as "Name, City ST". Quoting that
    # whole string matches nothing, so the leak dorks use the name alone.
    dork_subject = target
    if "@" not in target and "," in target and (ex.get("city") or ex.get("state")):
        dork_subject = target.split(",")[0].strip() or target
    dorks = [
        f'"{dork_subject}" "combolist" OR "combo list"',
        f'"{dork_subject}" "database dump" OR "db dump"',
        f'"{dork_subject}" intext:password site:pastebin.com',
        f'"{dork_subject}" site:rentry.co OR site:controlc.com',
        f'"{dork_subject}" "leaked" filetype:txt OR filetype:csv OR filetype:sql',
        f'"{dork_subject}" site:scylla.sh OR site:snusbase.com',
        f'"{dork_subject}" "stealer log" OR "stealer logs"',
        f'"{dork_subject}" site:intelx.io',
    ]
    # When an email was supplied alongside a name target, add email-keyed leak dorks.
    if email_subject and email_subject != target:
        dorks.append(f'"{email_subject}" "combolist" OR "database dump"')
        dorks.append(f'"{email_subject}" intext:password')
    for dork in dorks:
        encoded = urllib.parse.quote_plus(dork)
        lines.append(f"  {dork}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("HOW TO USE THIS MODULE")
    lines.append("=" * 50)
    lines.append("")
    lines.append("1. If subject's email is known - confirms it's real and active")
    lines.append("2. Breach names reveal OTHER platforms subject has accounts on")
    lines.append("   (e.g. found in 'LinkedIn2021' breach = confirms LinkedIn account)")
    lines.append("3. Cross-reference breach platform names with Social Footprint module")
    lines.append("4. A subject with zero breaches across a common email is unusual -")
    lines.append("   may indicate a newer or rarely-used address")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "breach_leak", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: LICENSE PLATE LOOKUP
# ══════════════════════════════════════════════════════════════════════════════

def module_plate_lookup(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "plate_lookup"})
    target_clean = target.upper().strip()
    parts = target_clean.split()
    states = ["NM","TX","AZ","CO","CA","FL","NY","IL","OH","GA","NC","MI","PA","WA","OR"]
    if len(parts) >= 2 and parts[-1] in states:
        plate = parts[0].replace("-", "").replace(",", "").strip()
        state = parts[-1]
    else:
        plate = target_clean.replace(" ", "").replace("-", "").replace(",", "").strip()
        state = "NM"

    lines = []
    register_partial(job_id, "plate_lookup", lines)
    lines.append(f"TARGET PLATE: {plate}")
    lines.append(f"STATE:        {state}")
    lines.append(f"NOTE: DPPA permissible purpose required. Law firms qualify.")
    lines.append("")

    lines.append("=" * 50)
    lines.append("FREE VEHICLE LOOKUP")
    lines.append("=" * 50)
    lines.append("")
    free = [
        ("VehicleHistory.com",              f"https://www.vehiclehistory.com/license-plate-search?plate={plate}&state={state}"),
        ("Faxvin Plate Search",             f"https://www.faxvin.com/license-plate-lookup/{state.lower()}/{plate}"),
        ("NICB VINCheck (stolen check)",    "https://www.nicb.org/vincheck"),
        ("NHTSA Recalls",                   "https://www.nhtsa.gov/recalls"),
        ("NMVTIS Vehicle History",          "https://www.vehiclehistory.gov/"),
    ]
    for name, url in free:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append(f"{state} MVD RECORDS REQUEST")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Submit DPPA request to state MVD for registered owner info.")
    lines.append("")
    mvd_links = {
        "NM": ("NM MVD", "https://www.mvd.newmexico.gov/", "(888) 683-4636"),
        "AZ": ("AZ MVD", "https://www.azdot.gov/motor-vehicles", "(602) 712-7355"),
        "TX": ("TX DMV", "https://www.txdmv.gov/", "(888) 368-4689"),
        "CO": ("CO DMV", "https://dmv.colorado.gov/", "(303) 205-5600"),
        "CA": ("CA DMV", "https://www.dmv.ca.gov/", "(800) 777-0133"),
    }
    mvd_name, mvd_url, mvd_phone = mvd_links.get(state, ("State MVD", "https://www.vehiclehistory.gov/", "Check state DMV website"))
    lines.append(f"[{mvd_name} (DPPA request)]")
    lines.append(f"  {mvd_url}")
    lines.append(f"  Phone: {mvd_phone}")
    lines.append("")

    lines.append("=" * 50)
    lines.append("SOCIAL MEDIA PLATE SEARCH")
    lines.append("=" * 50)
    lines.append("")
    social = [
        ("Facebook",  f"https://www.facebook.com/search/posts/?q={plate}"),
        ("Instagram", f"https://www.instagram.com/explore/search/keyword/?q={plate}"),
        ("Twitter/X", f"https://twitter.com/search?q=%22{plate}%22&f=live"),
        ("Reddit",    f"https://www.reddit.com/search/?q=%22{plate}%22"),
    ]
    for name, url in social:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("DPPA PERMISSIBLE PURPOSES (Law Firm)")
    lines.append("=" * 50)
    lines.append("")
    lines.append("  • Litigation or investigation in anticipation of litigation")
    lines.append("  • Service of process")
    lines.append("  • Licensed private investigator research")
    lines.append("  • Insurance claims investigation")
    lines.append("  • Locating missing persons or witnesses")
    lines.append("")
    lines.append("Cite: 18 U.S.C. § 2721(b)")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "plate_lookup", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: BUSINESS SEARCH
# ══════════════════════════════════════════════════════════════════════════════

def module_business(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "business"})
    name_plus = urllib.parse.quote_plus(target)
    name_url = target.replace(" ", "-").lower()

    lines = []
    register_partial(job_id, "business", lines)
    lines.append(f"TARGET: {target}")
    lines.append("")

    # OpenCorporates API now requires a paid key: no live call, manual link only.
    lines.append("=" * 50)
    lines.append("OPENCORPORATES - MANUAL SEARCH")
    lines.append("=" * 50)
    lines.append("")
    lines.append("[OpenCorporates search - open by hand]")
    lines.append(f"  https://opencorporates.com/companies?q={name_plus}")
    lines.append("")

    lines.append("=" * 50)
    lines.append("SECRETARY OF STATE - FREE")
    lines.append("=" * 50)
    lines.append("")
    sos = [
        ("NM SOS Business Search",   f"https://portal.sos.state.nm.us/BFS/online/CorporationFormation/SearchBusinesses?SearchCriteria={name_plus}"),
        ("NM SOS (alternate)",       "https://businessportal.sos.nm.gov/"),
        ("AZ SOS",                   f"https://ecorp.azcc.gov/BusinessSearch/BusinessSearch?SearchTerm={name_plus}"),
        ("CO SOS",                   f"https://www.sos.state.co.us/biz/BusinessEntityCriteriaExt.do?nameTyp=ENT&entityName={name_plus}"),
        ("TX SOS",                   "https://mycpa.cpa.state.tx.us/coa/Index.html"),
    ]
    for name, url in sos:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("FEDERAL DATABASES - FREE")
    lines.append("=" * 50)
    lines.append("")
    federal = [
        ("SAM.gov (Federal Contractors)", f"https://sam.gov/search/?keywords={name_plus}&sort=relevanceScore&index=ei&is_active=true&page=1"),
        ("SEC EDGAR (Public Companies)",  f"https://www.sec.gov/cgi-bin/browse-edgar?company={name_plus}&CIK=&type=&dateb=&owner=include&count=40&search_text=&action=getcompany"),
        ("OpenCorporates All States",     f"https://opencorporates.com/companies?q={name_plus}&jurisdiction_code=us"),
        ("PACER Business Search",         "https://pcl.uscourts.gov/pcl/pages/search/findParty.jsf"),
        ("BBB Albuquerque",               f"https://www.bbb.org/search?find_text={name_plus}&find_loc=Albuquerque%2C+NM"),
    ]
    for name, url in federal:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("BUSINESS INTELLIGENCE - FREE")
    lines.append("=" * 50)
    lines.append("")
    intel = [
        ("LinkedIn Company",     f"https://www.linkedin.com/search/results/companies/?keywords={name_plus}"),
        ("Yelp Business",        f"https://www.yelp.com/search?find_desc={name_plus}&find_loc=Albuquerque%2C+NM"),
        ("Google Business",      f"https://www.google.com/search?q={name_plus}+Albuquerque+NM+business"),
        ("Bizapedia NM",         "https://www.bizapedia.com/nm/"),
        ("Corporationwiki",      f"https://www.corporationwiki.com/search/results?term={name_plus}"),
        ("OpenCorporates Officers", f"https://opencorporates.com/officers?q={name_plus}"),
    ]
    for name, url in intel:
        lines.append(f"[{name}]")
        lines.append(f"  {url}")
        lines.append("")

    try:
        ddg_url = ("https://api.duckduckgo.com/?q="
                   + urllib.parse.quote_plus(f"{target} company")
                   + "&format=json&no_html=1")
        ddg_data = http_get_json(ddg_url, timeout=10, retry=True)
        if ddg_data.get("Abstract"):
            lines.append("=" * 50)
            lines.append("PUBLIC BUSINESS SUMMARY")
            lines.append("=" * 50)
            lines.append("")
            lines.append(ddg_data["Abstract"])
            if ddg_data.get("AbstractURL"):
                lines.append(f"Source: {ddg_data['AbstractURL']}")
            lines.append("")
        else:
            record_unusable("api.duckduckgo.com", "answered with no summary")
            lines.append("DuckDuckGo business summary: the service answered but had no summary for this name, so "
                         "nothing usable came from it. The links above are search links to open by hand.")
            lines.append("")
    except Exception as e:
        source_unavailable(lines, "DuckDuckGo business summary", e)

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "business", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: WHOIS
# ══════════════════════════════════════════════════════════════════════════════

def module_whois(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "whois"})
    t = (target or "").strip()
    kind = "ip" if valid_ip(t) else "domain"
    errors = []
    lines = []
    register_partial(job_id, "whois", lines)
    if kind == "domain" and not valid_hostname(t):
        result = "Not a valid domain name or IP address."
    else:
        try:
            lines = rdap_lookup(kind, t)
            lines.append("")
            lines.append("Source: RDAP (registry data). Registrant details are often redacted.")
        except Exception as e:
            errors.append(f"RDAP: {short_err(e)}")
            log_err("RDAP lookup", e)
        key = os.environ.get("WHOIS_API_KEY", "").strip()
        if not lines and key and kind == "domain":
            try:
                data = http_get_json("https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey="
                                     + urllib.parse.quote_plus(key) + "&domainName="
                                     + urllib.parse.quote_plus(t) + "&outputFormat=JSON", timeout=15)
                record = data.get("WhoisRecord", {})
                registrant = record.get("registrant", {})
                lines = [
                    f"Domain:      {record.get('domainName', t)}",
                    f"Registrar:   {record.get('registrarName', 'N/A')}",
                    f"Created:     {record.get('createdDate', 'N/A')}",
                    f"Expires:     {record.get('expiresDate', 'N/A')}",
                    f"Registrant:  {registrant.get('organization', registrant.get('name', 'N/A'))}",
                    "",
                    "Source: WhoisXML API",
                ]
            except Exception as e:
                errors.append(f"WhoisXML: {short_err(e)}")
                log_err("WhoisXML API", e)
        if not lines and tool_available("whois") and safe_arg(t):
            out, _, _ = run_cmd(["whois", t])
            out = "\n".join(out.splitlines()[:40])
            if out:
                lines = out.splitlines() + ["", "Source: whois command"]
        if lines:
            result = "\n".join(lines)
        else:
            result = ("WHOIS/RDAP lookup FAILED (" + "; ".join(errors or ["no provider available"])
                      + "). This is NOT a negative result.")
    emit(job_id, "module_done", {"module": "whois", "result": result})
    return result

# ══════════════════════════════════════════════════════════════════════════════
# MODULE: DNS RECORDS
# ══════════════════════════════════════════════════════════════════════════════

def module_dns(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "dns"})
    t = (target or "").strip()
    if not valid_hostname(t):
        result = "Not a valid domain name."
    else:
        lines, errs, src = [], [], ""
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
            try:
                recs, src = dns_lookup(t, rtype)
            except Exception as e:
                errs.append(f"{rtype}: {short_err(e)}")
                continue
            if recs:
                lines.append(f"[{rtype}] " + "\n      ".join(recs))
        if lines:
            result = "\n".join(lines) + f"\n\nSource: {src}"
            if errs:
                result += "\nSome record types could not be queried: " + "; ".join(errs[:3])
        elif errs:
            result = "DNS lookup FAILED (" + "; ".join(errs[:3]) + "). This is NOT a negative result."
        else:
            result = ("No DNS records were returned for this name. This covers only this lookup and is not "
                      "proof the name has none.")
    emit(job_id, "module_done", {"module": "dns", "result": result})
    return result

# ══════════════════════════════════════════════════════════════════════════════
# MODULE: PORT SCAN
# ══════════════════════════════════════════════════════════════════════════════

def module_nmap(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "nmap"})
    common_ports = {
        21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP",
        110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt", 8443: "HTTPS-Alt"
    }
    t = (target or "").strip()
    role = (extra or {}).get("_role")
    if role != "admin":
        result = "Port checks are restricted to admin accounts."
    elif not (valid_hostname(t) or valid_ip(t)):
        result = "Not a valid host name or IP address."
    else:
        try:
            ip = t if valid_ip(t) else socket.getaddrinfo(t, None, socket.AF_INET)[0][4][0]
            if not ip_is_public(ip):
                result = "Blocked: target resolves to a private, loopback, or reserved address."
            else:
                open_ports = []
                for port, service in common_ports.items():
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(1)
                        if sock.connect_ex((ip, port)) == 0:
                            open_ports.append(f"  {port}/tcp  OPEN  {service}")
                        sock.close()
                    except OSError:
                        pass
                result = (f"Host: {t} ({ip})\n"
                          "TCP connect check of 13 common ports from the FIVE T server (not a full Nmap scan).\n"
                          "Use only on systems you are authorized to test.\n\n"
                          + ("\n".join(open_ports) if open_ports else
                             "No common ports answered. This covers only these 13 ports, checked once from the "
                             "FIVE T server (a firewall can hide open ports), and is not proof that nothing is open."))
        except Exception as e:
            result = f"Port check FAILED ({short_err(e)}). This is NOT a negative result."
    emit(job_id, "module_done", {"module": "nmap", "result": result})
    return result

# ══════════════════════════════════════════════════════════════════════════════
# MODULE: GEOIP
# ══════════════════════════════════════════════════════════════════════════════

def module_geoip(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "geoip"})
    t = (target or "").strip()
    try:
        if valid_ip(t):
            ip = t
        elif valid_hostname(t):
            ip = socket.gethostbyname(t)
        else:
            raise ValueError("not a valid IP address or domain")
        g = geoip_lookup(ip)
        lines = [
            f"IP:       {g.get('ip', ip)}",
            f"City:     {g.get('city') or 'N/A'}",
            f"Region:   {g.get('region') or 'N/A'}",
            f"Country:  {g.get('country') or 'N/A'}",
            f"Org/ISP:  {g.get('org') or 'N/A'}",
            f"Timezone: {g.get('timezone') or 'N/A'}",
            f"Lat/Lon:  {g.get('lat', 'N/A')}, {g.get('lon', 'N/A')}",
            "",
            "GeoIP is approximate (ISP or hosting location), not a street address.",
            f"Source:   {g.get('source')}",
        ]
        result = "\n".join(lines)
    except Exception as e:
        log_err("geoip", e)
        result = f"GeoIP lookup FAILED ({short_err(e)}). This is NOT a negative result."
    emit(job_id, "module_done", {"module": "geoip", "result": result})
    return result

# ══════════════════════════════════════════════════════════════════════════════
# MODULE: SHODAN
# ══════════════════════════════════════════════════════════════════════════════

def module_shodan(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "shodan"})
    api_key = os.environ.get("SHODAN_API_KEY", "")
    if not api_key:
        result = "Add SHODAN_API_KEY to Render Environment Variables."
    else:
        try:
            t = target.strip()
            ip = t if valid_ip(t) else socket.gethostbyname(t)
            url = f"https://api.shodan.io/shodan/host/{ip}?key=" + urllib.parse.quote(api_key, safe="")
            data = http_get_json(url, timeout=12, ok_statuses=(404,))
            if "error" in data:
                result = (f"Shodan: {data['error']}\nThis covers only Shodan's database and is not proof "
                          "of absence.")
            else:
                ports = data.get("ports", [])
                lines = [
                    f"IP:      {ip}",
                    f"Org:     {data.get('org', 'N/A')}",
                    f"ISP:     {data.get('isp', 'N/A')}",
                    f"Country: {data.get('country_name', 'N/A')}",
                    f"City:    {data.get('city', 'N/A')}",
                    f"Ports:   {', '.join(map(str, ports)) or 'None'}",
                    f"Vulns:   {', '.join(data.get('vulns', {}).keys()) or 'None'}",
                    "",
                    "'None' means Shodan lists none. This covers only Shodan and is not proof that no ports "
                    "are open or that there are no vulnerabilities.",
                ]
                result = "\n".join(lines)
        except Exception as e:
            result = f"Shodan lookup FAILED ({short_err(e)}). This is NOT a negative result."
    emit(job_id, "module_done", {"module": "shodan", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: VIRUSTOTAL
# ══════════════════════════════════════════════════════════════════════════════

def module_virustotal(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "virustotal"})
    api_key = os.environ.get("VT_API_KEY", "")
    t = (target or "").strip()
    note = ""
    if "@" in t:
        t = t.split("@")[-1]
        note = f"Checked the email's domain: {t}\n"
    if not api_key:
        result = "Add VT_API_KEY to Render Environment Variables."
    elif valid_ip(t):
        path = "ip_addresses/" + urllib.parse.quote(t, safe="")
    elif valid_hostname(t):
        path = "domains/" + urllib.parse.quote(t, safe="")
    else:
        path = ""
        result = "Not a valid domain name or IP address."
    if api_key and path:
        try:
            data = http_get_json("https://www.virustotal.com/api/v3/" + path,
                                 headers={"x-apikey": api_key}, timeout=15)
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            cats = attrs.get("categories", {})
            result = (
                note +
                f"Malicious:   {stats.get('malicious', 0)}\n"
                f"Suspicious:  {stats.get('suspicious', 0)}\n"
                f"Harmless:    {stats.get('harmless', 0)}\n"
                f"Reputation:  {attrs.get('reputation', 'N/A')}\n"
                f"Categories:  {', '.join(set(cats.values())) if cats else 'N/A'}\n\n"
                "A count of 0 means no scanning engine flagged it in VirusTotal's last analysis. This covers "
                "only VirusTotal and is not proof it is safe."
            )
        except Exception as e:
            log_err("VirusTotal lookup", e)
            result = f"VirusTotal lookup FAILED ({short_err(e)}). This is NOT a negative result."
    emit(job_id, "module_done", {"module": "virustotal", "result": result})
    return result

# ══════════════════════════════════════════════════════════════════════════════
# MODULE: GOOGLE DORKS
# ══════════════════════════════════════════════════════════════════════════════

def module_google_dorks(target, job_id, dob="", ssn="", oln="", extra=None):
    emit(job_id, "module_start", {"module": "dorks"})

    lines = []
    register_partial(job_id, "dorks", lines)
    lines.append(f"TARGET: {target}")
    lines.append("")
    lines.append("Advanced dork operators - these go beyond what other modules generate.")
    lines.append("Copy each into Google. Open multiple tabs for parallel searching.")
    lines.append("")

    lines.append("=" * 50)
    lines.append("IDENTITY & CONTACT")
    lines.append("=" * 50)
    lines.append("")
    identity = [
        f'"{target}" filetype:pdf',
        f'"{target}" filetype:doc OR filetype:docx',
        f'"{target}" inurl:about OR inurl:contact OR inurl:staff',
        f'"{target}" inurl:profile OR inurl:user OR inurl:member',
        f'"{target}" "@gmail.com" OR "@yahoo.com" OR "@hotmail.com" OR "@outlook.com"',
        f'"{target}" phone OR "cell" OR "mobile" OR "tel:"',
    ]
    for d in identity:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("LEGAL & COURT")
    lines.append("=" * 50)
    lines.append("")
    legal = [
        f'"{target}" court OR lawsuit OR plaintiff OR defendant OR judgment',
        f'"{target}" "case number" OR "docket" OR "filing"',
        f'"{target}" arrest OR indicted OR convicted OR "criminal record"',
        f'"{target}" bankruptcy OR "chapter 7" OR "chapter 13"',
        f'"{target}" lien OR "tax lien" OR "mechanic lien"',
        f'"{target}" divorce OR "dissolution of marriage"',
    ]
    for d in legal:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("EMPLOYMENT & BUSINESS")
    lines.append("=" * 50)
    lines.append("")
    employment = [
        f'"{target}" employer OR "works at" OR "employed by" OR "job title"',
        f'"{target}" CEO OR owner OR president OR director OR manager',
        f'"{target}" "LLC" OR "Inc" OR "Corp" OR "DBA"',
        f'"{target}" resume OR CV OR "curriculum vitae"',
        f'"{target}" site:linkedin.com',
        f'"{target}" site:glassdoor.com',
    ]
    for d in employment:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("PROPERTY & ASSETS")
    lines.append("=" * 50)
    lines.append("")
    assets = [
        f'"{target}" property OR deed OR parcel OR assessor',
        f'"{target}" "real estate" OR "home owner" OR mortgage',
        f'"{target}" vehicle OR "license plate" OR VIN OR registration',
        f'"{target}" boat OR watercraft OR aircraft OR "FAA"',
    ]
    for d in assets:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("SOCIAL & FORUMS")
    lines.append("=" * 50)
    lines.append("")
    social = [
        f'"{target}" site:reddit.com',
        f'"{target}" site:nextdoor.com',
        f'"{target}" site:quora.com',
        f'"{target}" site:medium.com',
        f'"{target}" site:pastebin.com OR site:ghostbin.com OR site:rentry.co',
        f'"{target}" site:github.com',
    ]
    for d in social:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("NEWS & MEDIA")
    lines.append("=" * 50)
    lines.append("")
    news = [
        f'"{target}" site:abqjournal.com',
        f'"{target}" site:krqe.com OR site:koat.com OR site:kob.com',
        f'"{target}" accident OR crash OR injury OR "hit and run"',
        f'"{target}" obituary OR memorial OR "passed away"',
        f'"{target}" arrested OR charged OR sentenced',
    ]
    for d in news:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    lines.append("=" * 50)
    lines.append("CACHED & ARCHIVED")
    lines.append("=" * 50)
    lines.append("")
    lines.append("  Wayback Machine (archived pages):")
    lines.append(f"  https://web.archive.org/web/*/{target.replace(' ', '+')}")
    lines.append("")
    lines.append("  Google Cache search:")
    lines.append(f"  https://www.google.com/search?q=cache:{target.replace(' ', '+')}")
    lines.append("")
    lines.append("  Cached profiles / removed pages:")
    cached = [f'cache:"{target}" profile OR bio OR about']
    for d in cached:
        encoded = urllib.parse.quote_plus(d)
        lines.append(f"  {d}")
        lines.append(f"  https://www.google.com/search?q={encoded}")
        lines.append("")

    result = "\n".join(lines)
    emit(job_id, "module_done", {"module": "dorks", "result": result})
    return result


# ══════════════════════════════════════════════════════════════════════════════
# MODULE REGISTRY
# sherlock is NOT listed standalone - runs inside username_search
# ══════════════════════════════════════════════════════════════════════════════

MODULE_MAP = {
    "people":            module_people_search,
    "public_records":    module_public_records,
    "property":          module_property,
    "skip_trace":        module_skip_trace,
    "social_media":      module_social_media,
    "social_footprint":  module_social_footprint,
    "photo_forensics":   module_photo_forensics,
    "hit_and_run":       module_hit_and_run,
    "username_search":   module_username_search,
    "phone":             module_phone,
    "email_investigate": module_email_investigate,
    "breach_leak":       module_breach_leak,
    "plate_lookup":      module_plate_lookup,
    "geolocation":       module_geolocation,
    "business":          module_business,
    "crash_sources":     module_crash_sources,
    "whois":             module_whois,
    "dns":               module_dns,
    "nmap":              module_nmap,
    "geoip":             module_geoip,
    "shodan":            module_shodan,
    "virustotal":        module_virustotal,
    "dorks":             module_google_dorks,
}

DOMAIN_IP_MODULES = {"whois", "dns", "nmap", "geoip", "shodan", "virustotal"}
PERSON_ONLY_MODULES = {"people", "public_records", "property", "skip_trace",
                       "social_media", "social_footprint", "photo_forensics"}
# breach_leak is intentionally NOT in PERSON_ONLY_MODULES since it also
# serves EMAIL and USERNAME target types


MODULE_DEADLINE_SECONDS = int(os.environ.get("MODULE_DEADLINE_SECONDS", 140))
MAX_JOBS = 200


def purge_old_jobs():
    """Drop finished jobs older than an hour and cap total jobs held in memory."""
    cutoff = time.time() - 3600
    with _jobs_lock:
        for jid in [j for j, v in jobs.items() if v["started"] < cutoff and v["status"] != "running"]:
            del jobs[jid]
        if len(jobs) > MAX_JOBS:
            oldest = sorted(jobs, key=lambda k: jobs[k]["started"])
            for jid in oldest[: len(jobs) - MAX_JOBS]:
                if jobs[jid]["status"] != "running":
                    del jobs[jid]
        with _ledger_lock:
            for key in [k for k in _ledger if k[0] not in jobs]:
                _ledger.pop(key, None)


def _module_worker(fn, mod_id, job_id, args, extra):
    """Run one module. A crash is reported to the investigator instead of leaving
    the card spinning forever or, worse, looking like an empty result."""
    ledger_context(job_id, mod_id)
    try:
        fn(*args, extra=extra)
    except Exception as e:
        log_err(f"module {mod_id}", e)
        emit(job_id, "module_error", {
            "module": mod_id,
            "message": f"Module crashed ({type(e).__name__}: {str(e)[:160]}). This is NOT a negative result."})


def _finished_modules(job_id):
    job = jobs.get(job_id)
    if not job:
        return set()
    with job["cond"]:
        return {ev["data"].get("module") for ev in job["events"]
                if ev["type"] in ("module_done", "module_error")}


def run_investigation(job_id, target, target_type, selected_modules, dob="", ssn="", oln="", extra=None):
    try:
        purge_old_jobs()

        tt = (target_type or "PERSON").upper()
        if tt == "PERSON":
            selected_modules = [m for m in selected_modules if m not in DOMAIN_IP_MODULES]
        elif tt in ("DOMAIN", "IP"):
            selected_modules = [m for m in selected_modules if m not in PERSON_ONLY_MODULES]

        deadline = time.time() + MODULE_DEADLINE_SECONDS
        if job_id in jobs:
            jobs[job_id]["deadline"] = deadline
        threads, started = [], []
        for mod_id in selected_modules:
            fn = MODULE_MAP.get(mod_id)
            if fn:
                t = threading.Thread(target=_module_worker,
                                     args=(fn, mod_id, job_id, (target, job_id, dob, ssn, oln), extra),
                                     daemon=True)
                threads.append(t)
                started.append(mod_id)
                t.start()

        # One shared deadline for the whole job, not 130 seconds per module.
        for t in threads:
            t.join(timeout=max(0.0, deadline - time.time()))

        reported = _finished_modules(job_id)
        for mod_id in started:
            if mod_id not in reported:
                buf = _partials.get((job_id, mod_id))
                if buf:
                    # Report what was collected instead of discarding it.
                    text = (f"[!] PARTIAL RESULT. This module did not finish within {MODULE_DEADLINE_SECONDS}s. "
                            "What follows was collected before the cutoff. Anything missing was NOT searched. "
                            "This is NOT a negative result.\n\n" + "\n".join(list(buf)))
                    emit(job_id, "module_done", {"module": mod_id, "result": text, "partial": True})
                else:
                    emit(job_id, "module_error", {
                        "module": mod_id,
                        "message": f"Timed out after {MODULE_DEADLINE_SECONDS}s with no result. This is NOT a negative result."})
                jobs[job_id]["closed"].add(mod_id)
        for key in [k for k in _partials if k[0] == job_id]:
            _partials.pop(key, None)
        with _ledger_lock:
            for key in [k for k in _ledger if k[0] == job_id]:
                _ledger.pop(key, None)

        emit(job_id, "done", {"message": f"Complete: {target}"})
        jobs[job_id]["status"] = "complete"
    except Exception as e:
        emit(job_id, "error", {"message": str(e)})
        if job_id in jobs:
            jobs[job_id]["status"] = "error"


# ── Authentication ────────────────────────────────────────────────────────────
# Stateless auth: tokens are HMAC-SHA256 signed payloads (username, role, name,
# issued-at). No server-side session store - a token is valid on any instance
# as long as the signature verifies and it hasn't expired.
import secrets, hmac, hashlib, base64

SECRET_KEY = os.environ.get("SECRET_KEY", "")
if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)
    print("[AUTH][WARNING] SECRET_KEY env var is NOT set - using a randomly "
          "generated key. All tokens will be invalidated on every restart/"
          "redeploy and will NOT be shared across instances. Set SECRET_KEY in "
          "the environment (e.g. Render env vars) for stable auth.")
_SECRET_KEY_BYTES = SECRET_KEY.encode()

# How long a token stays valid (seconds). Override with TOKEN_TTL_SECONDS.
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", 12 * 3600))

# ── Login Rate Limiting (in-memory, per-username) ──────────────────────────
# The old client-side-only lockout (a JS variable) was trivially bypassed by
# calling /api/auth/login directly. This enforces the same policy server-side.
LOGIN_MAX_ATTEMPTS = int(os.environ.get("LOGIN_MAX_ATTEMPTS", 5))
LOGIN_LOCKOUT_SECONDS = int(os.environ.get("LOGIN_LOCKOUT_SECONDS", 15 * 60))
_login_attempts = {}   # username -> {"count": int, "locked_until": float}
_login_lock = threading.Lock()


def _seconds_until_unlocked(username):
    """Seconds remaining on an active lockout for `username`, or 0 if not
    locked. A lockout whose window has fully elapsed resets the attempt
    count so the next try starts fresh."""
    with _login_lock:
        entry = _login_attempts.get(username)
        if not entry:
            return 0
        remaining = entry["locked_until"] - time.time()
        if remaining <= 0:
            if entry["locked_until"]:
                _login_attempts.pop(username, None)
            return 0
        return remaining


def _record_failed_login(username):
    with _login_lock:
        entry = _login_attempts.setdefault(username, {"count": 0, "locked_until": 0})
        entry["count"] += 1
        if entry["count"] >= LOGIN_MAX_ATTEMPTS:
            entry["locked_until"] = time.time() + LOGIN_LOCKOUT_SECONDS


def _clear_login_attempts(username):
    with _login_lock:
        _login_attempts.pop(username, None)


def _b64u_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_decode(s):
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def make_token(username, role, name, issued_at=None):
    if issued_at is None:
        issued_at = int(time.time())
    # "j" is a random id so that two logins in the same second still get different tokens, and logging
    # one out cannot log the other out.
    payload = {"u": username, "r": role, "n": name, "iat": issued_at, "j": secrets.token_hex(8)}
    payload_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(_SECRET_KEY_BYTES, payload_b64.encode(), hashlib.sha256).digest()
    return payload_b64 + "." + _b64u_encode(sig)


# ── Session revocation (logout) ──────────────────────────────────────────────
# A token is a signed statement that stays valid until it expires. Logout adds the token's fingerprint to
# this list so that it is refused from then on. The list is kept in memory and rebuilt at startup from the
# LOGOUT entries in the audit log (see _restore_revocations), so a restart does not bring revoked tokens back.
_revoked = {}                      # fingerprint -> time (epoch seconds) after which the token has expired anyway
_revoked_lock = threading.Lock()
_revocation_state = {"restored": "not run yet"}   # shown on /api/health; holds no token data


def _session_id(token):
    """A short fingerprint of a token (SHA-256, first 32 hex characters). It cannot be turned back into the
    token, so it is safe to write in the audit log."""
    return hashlib.sha256(str(token).encode()).hexdigest()[:32]


def _revoke_session_id(sid, until):
    now = time.time()
    with _revoked_lock:
        for k in [k for k, v in _revoked.items() if v <= now]:
            del _revoked[k]
        if until > now:
            _revoked[sid] = until


def _is_revoked(token):
    sid = _session_id(token)
    now = time.time()
    with _revoked_lock:
        until = _revoked.get(sid)
        if until is None:
            return False
        if until <= now:
            _revoked.pop(sid, None)
            return False
        return True


def verify_session_token(token):
    """Return a session dict {username, role, name, created} for a valid,
    unexpired, correctly-signed token; otherwise None."""
    if not token or "." not in token:
        return None
    if _is_revoked(token):
        return None
    payload_b64, _, sig_b64 = token.partition(".")
    try:
        expected = hmac.new(_SECRET_KEY_BYTES, payload_b64.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64u_decode(sig_b64), expected):
            return None
        payload = json.loads(_b64u_decode(payload_b64))
    except Exception:
        return None
    iat = payload.get("iat", 0)
    if not isinstance(iat, (int, float)) or (time.time() - iat) > TOKEN_TTL_SECONDS:
        return None
    # The user must still exist in the Render settings. Deleting a USER_ entry
    # ends that person's access at once, not when the token expires. Role and
    # name come from the current settings, so a role change also takes effect.
    user = get_users().get(str(payload.get("u", "")).lower())
    if not user:
        return None
    return {
        "username": payload.get("u", ""),
        "role": user["role"],
        "name": user["name"],
        "created": iat,
    }


def get_users():
    users = {}
    for key, val in os.environ.items():
        if key.startswith('USER_'):
            # Format: password:role:Display Name. rsplit keeps ':' legal in a password.
            # Only a genuine account is loaded (role on a fixed list, plain name, nothing empty); see passwords.parse_account.
            account, _why = passwords.parse_account(key, val)
            if account:
                users[key[5:].lower()] = account
    return users


def skipped_user_settings():
    """{variable name: reason} for USER_ settings that were not loaded as accounts. Names and fixed reasons only."""
    out = {}
    for key, val in os.environ.items():
        if key.startswith('USER_'):
            account, why = passwords.parse_account(key, val)
            if not account:
                out[key] = why
    return out


def startup_account_line():
    """One log line: how many USER_ variables became accounts, and their variable names.
    Names only. Never any part of a value, a role or a display name. USER_ variables that were not loaded
    are listed by name with a fixed reason phrase."""
    loaded = sorted(k for k in os.environ if k.startswith('USER_') and passwords.parse_account(k, os.environ[k])[0])
    skipped = skipped_user_settings()
    sk = ', '.join(f"{k} ({skipped[k]})" for k in sorted(skipped)) or 'none'
    return (f"[AUTH] Accounts loaded from settings: {len(loaded)} ({', '.join(loaded) or 'none'}); "
            f"USER_ settings not loaded: {len(skipped)} ({sk})")

# ── Persistent Audit Log ────────────────────────────────────────────────────
# Primary: Supabase (persistent, SOC 2 compliant, survives deploys)
# Fallback: local file (used only if Supabase env vars are not set)
import urllib.request
import urllib.error

AUDIT_LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fivet_audit_log.json")
AUDIT_LOG_MAX_ENTRIES = 5000
_audit_lock = threading.Lock()

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_SERVICE_KEY = os.environ.get("SUPABASE_SERVICE_KEY", "")
SUPABASE_ENABLED = bool(SUPABASE_URL and SUPABASE_SERVICE_KEY)


def _supabase_request(method, path, body=None, params=None):
    url = f"{SUPABASE_URL}/rest/v1/{path}"
    if params:
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        url += f"?{qs}"
    headers = {
        "apikey": SUPABASE_SERVICE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=minimal" if method == "POST" else "return=representation",
    }
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=8) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else []


# What the admin view must be told: where the records really are, and whether any were
# written somewhere that is erased on redeploy. Counters reset when the server restarts.
_audit_health = {"write_fallbacks": 0, "last_write_error": "", "last_write_error_at": "",
                 "last_read_error": ""}
_audit_health_lock = threading.Lock()


def _audit_err_text(e):
    # Status code or a short kind of failure only. Never the URL or any key.
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timed out"
    if isinstance(e, urllib.error.URLError):
        return "could not connect"
    return type(e).__name__


def _read_audit_file():
    try:
        if os.path.exists(AUDIT_LOG_FILE):
            with open(AUDIT_LOG_FILE, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return []


def load_audit_log_ex():
    """Returns (entries_oldest_first, source, read_error). source is 'supabase' or 'file'."""
    if SUPABASE_ENABLED:
        try:
            entries = _supabase_request(
                "GET", "audit_log",
                params={"order": "timestamp.desc", "limit": AUDIT_LOG_MAX_ENTRIES}
            )
            with _audit_health_lock:
                _audit_health["last_read_error"] = ""
            return list(reversed(entries)), "supabase", ""   # oldest first, as the file was
        except Exception as e:
            why = _audit_err_text(e)
            with _audit_health_lock:
                _audit_health["last_read_error"] = why
            print(f"[AUDIT] Supabase read failed, falling back to file: {why}")
            return _read_audit_file(), "file", why
    return _read_audit_file(), "file", ""


def load_audit_log():
    return load_audit_log_ex()[0]


def save_audit_log(log_list):
    # Only used by file fallback path
    try:
        with open(AUDIT_LOG_FILE, "w") as f:
            json.dump(log_list[-AUDIT_LOG_MAX_ENTRIES:], f)
    except Exception as e:
        print(f"[AUDIT WRITE ERROR] {e}")


def _write_audit_entry(entry):
    if SUPABASE_ENABLED:
        try:
            _supabase_request("POST", "audit_log", body=entry)
            return
        except Exception as e:
            why = _audit_err_text(e)
            with _audit_health_lock:
                _audit_health["write_fallbacks"] += 1
                _audit_health["last_write_error"] = why
                _audit_health["last_write_error_at"] = datetime.utcnow().isoformat(timespec="seconds") + "Z"
            print(f"[AUDIT] Supabase write failed, falling back to file: {why}")
    # Fallback: local file (erased on every redeploy or restart on Render)
    with _audit_lock:
        log_list = _read_audit_file()
        log_list.append(entry)
        save_audit_log(log_list)


def audit_warnings(source, read_error):
    """Plain-language problems for the admin view. Empty list means records are safe."""
    out = []
    if not SUPABASE_ENABLED:
        out.append("Supabase is NOT configured. Audit records are kept in a file on the server that is ERASED "
                   "on every redeploy or restart. Set SUPABASE_URL and SUPABASE_SERVICE_KEY on Render.")
        return out
    with _audit_health_lock:
        h = dict(_audit_health)
    if source == "file":
        out.append(f"Could not read the audit table in Supabase ({read_error or 'unknown error'}). "
                   "The list below comes from the temporary local file and is INCOMPLETE. "
                   "The real records are in Supabase.")
    if h["write_fallbacks"]:
        out.append(f"{h['write_fallbacks']} audit entries since the last restart could NOT be saved to Supabase "
                   f"(last error: {h['last_write_error'] or 'unknown'} at {h['last_write_error_at'] or '?'}). "
                   "They were written to a temporary local file that is erased on the next redeploy. "
                   "They are shown below marked [NOT IN SUPABASE]. Copy them somewhere safe now.")
    return out


def append_audit_entry(entry):
    # Write on a background daemon thread so a slow or unreachable audit
    # backend never blocks the login/search request path.
    threading.Thread(target=_write_audit_entry, args=(entry,), daemon=True).start()


def log_auth_event(username, action, detail, ip="unknown", name="", target=""):
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "username": username,
        "name": name,
        "action": action,
        "detail": detail,
        "target": target,
        "ip": ip,
    }
    print(f"[AUTH] {action} | user={username} | {detail} | ip={ip} | time={entry['timestamp']}")
    append_audit_entry(entry)

def _parse_audit_time(value):
    """Epoch seconds for an audit timestamp such as 2026-12-30T15:26:48.445706Z, or None."""
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if t.tzinfo is None:
            return t.replace(tzinfo=timezone.utc).timestamp()
        return t.timestamp()
    except Exception:
        return None


def _restore_revocations():
    """Rebuild the list of logged-out tokens after a restart, from the LOGOUT entries of the last token
    lifetime in the Supabase audit log. Without Supabase nothing survives a restart, and /api/health says so."""
    if not SUPABASE_ENABLED:
        _revocation_state["restored"] = "not available (no Supabase): logouts are forgotten when the server restarts"
        return
    since = time.time() - TOKEN_TTL_SECONDS - 120
    try:
        iso = datetime.utcfromtimestamp(since).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = _supabase_request("GET", "audit_log", params={
            "action": "eq.LOGOUT", "timestamp": f"gte.{iso}", "select": "timestamp,detail", "limit": "5000"})
        n = 0
        for r in rows or []:
            m = re.search(r"session=([0-9a-f]{32})", str(r.get("detail", "")))
            ts = _parse_audit_time(r.get("timestamp"))
            if m and ts:
                _revoke_session_id(m.group(1), ts + TOKEN_TTL_SECONDS + 60)
                n += 1
        _revocation_state["restored"] = f"restored from the audit log ({n} logout(s) in the last {TOKEN_TTL_SECONDS // 3600} h)"
    except Exception as e:
        _revocation_state["restored"] = "FAILED: " + _audit_err_text(e) + ". Logouts before this restart are not enforced."
        print("[AUTH][WARNING] Could not restore logged-out sessions from the audit log: " + _revocation_state["restored"])


# Where the visitor's address comes from. Behind Render the app only ever sees Render's own internal
# address (10.x) as the connection, so the real visitor has to come from the headers the proxy sets.
# Order of trust:
#   1. CF-Connecting-IP / True-Client-IP: written by the edge proxy itself, so a visitor cannot set them.
#      (Override the list with TRUSTED_IP_HEADER, e.g. "CF-Connecting-IP", comma separated.)
#   2. X-Forwarded-For read from the RIGHT, skipping internal addresses. Entries on the left are whatever
#      the caller sent, so they are never used. The right-most public entry is the one the proxy appended.
#   3. The connection address, as a last resort.
_IP_HEADERS = [h.strip() for h in os.environ.get("TRUSTED_IP_HEADER", "CF-Connecting-IP,True-Client-IP").split(",") if h.strip()]
_ip_diag_done = False


def _public_ip_or_none(text):
    """The address as a string if it is a valid public one, else None. Internal ranges (10.x, 172.16-31.x,
    192.168.x, 127.x, link-local, carrier-grade NAT) are skipped because they are proxy hops, not visitors."""
    try:
        ip = ipaddress.ip_address(str(text).strip().strip("[]"))
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        return str(ip) if ip.is_global else None
    except ValueError:
        return None


def _client_ip():
    for h in _IP_HEADERS:
        ip = _public_ip_or_none(request.headers.get(h, ""))
        if ip:
            return ip
    for part in reversed([p for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]):
        ip = _public_ip_or_none(part)
        if ip:
            return ip
    _ip_diagnostic_once()
    return request.remote_addr or "unknown"


def _ip_diagnostic_once():
    """If no public visitor address could be found, say so once in the server console, naming only which
    headers were present. No addresses are printed."""
    global _ip_diag_done
    if _ip_diag_done:
        return
    _ip_diag_done = True
    seen = [h for h in list(_IP_HEADERS) + ["X-Forwarded-For"] if request.headers.get(h)]
    print(f"[IP][WARNING] No public client address found. Headers present: {seen or 'none'}. "
          "Logging the connection address instead. Set TRUSTED_IP_HEADER if the proxy uses another header.")


# Per-address throttle, so locking one username does not depend on the attacker
# reusing it, and one address cannot hammer every account.
LOGIN_MAX_PER_IP = int(os.environ.get("LOGIN_MAX_PER_IP", 20))
LOGIN_IP_WINDOW = 15 * 60
_ip_failures = {}


def _ip_blocked(ip):
    now = time.time()
    with _login_lock:
        hits = [t for t in _ip_failures.get(ip, []) if now - t < LOGIN_IP_WINDOW]
        if hits:
            _ip_failures[ip] = hits
        else:
            _ip_failures.pop(ip, None)
        return len(hits) >= LOGIN_MAX_PER_IP


def _ip_record_failure(ip):
    with _login_lock:
        _ip_failures.setdefault(ip, []).append(time.time())


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()[:64]
    password = str(data.get("password", ""))[:256]
    ip = _client_ip()

    if _ip_blocked(ip):
        log_auth_event(username, "LOGIN_BLOCKED", "Too many failed attempts from this address", ip)
        return jsonify({"success": False,
                        "error": "Too many failed attempts from this address. Try again later."}), 429

    remaining = _seconds_until_unlocked(username)
    if remaining > 0:
        wait_min = int(remaining // 60) + 1
        log_auth_event(username, "LOGIN_BLOCKED", f"Account locked, {wait_min} min remaining", ip)
        return jsonify({"success": False,
                        "error": f"Account locked. Try again in {wait_min} minute(s)."}), 429

    users = get_users()
    user = users.get(username)
    # A value on a hash is checked with the hash; a plain value (still accepted until switched) in constant
    # time. A damaged hash never matches and is never read as plain text.
    password_ok = False
    try:
        if user and user["kind"] == passwords.HASHED:
            password_ok = passwords.check_hashed(password, user["password"])
        elif user and user["kind"] == passwords.PLAIN:
            password_ok = hmac.compare_digest(password.encode(), user["password"].encode())
        if not password_ok and not (user and user["kind"] == passwords.HASHED):
            passwords.burn_equal_time()    # a wrong login takes as long for an unknown or plain-text user
    except passwords.Busy:
        return jsonify({"success": False, "error": "The server is busy. Try again in a moment."}), 503
    if user and password_ok:
        _clear_login_attempts(username)
        token = make_token(username, user["role"], user["name"])
        log_auth_event(username, "LOGIN_SUCCESS", f"User {user['name']} authenticated", ip, name=user["name"])
        return jsonify({"success": True, "token": token, "username": username,
                        "role": user["role"], "name": user["name"]})
    _record_failed_login(username)
    _ip_record_failure(ip)
    log_auth_event(username, "LOGIN_FAILED", "Invalid credentials", ip)
    return jsonify({"success": False, "error": "Invalid credentials"}), 401


@app.route("/api/auth/verify", methods=["POST"])
def verify_token():
    data = request.get_json(silent=True) or {}
    session = verify_session_token(str(data.get("token", "")))
    if session:
        return jsonify({"valid": True, "username": session["username"],
                        "role": session["role"], "name": session["name"]})
    return jsonify({"valid": False}), 401


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", ""))
    session = verify_session_token(token)
    if session:
        # End the session for real: refuse this token from now on, and any stream ticket it asked for.
        sid = _session_id(token)
        _revoke_session_id(sid, session["created"] + TOKEN_TTL_SECONDS + 60)
        _drop_tickets_for(sid)
        log_auth_event(session["username"], "LOGOUT", f"User logged out | session={sid}",
                       _client_ip(), name=session.get("name", ""))
    return jsonify({"success": True, "revoked": bool(session)})


# ── Admin deep check ──────────────────────────────────────────────────────────
# One harmless, non-personal request to each live source, to see which answer and how long they take.
# Admin only, rate limited (cooldown and a daily cap), one attempt per source (no retries), and every
# run is written to the audit log (counts only, never the queries or any key).
DEEP_CHECK_COOLDOWN_SECONDS = int(os.environ.get("DEEP_CHECK_COOLDOWN_SECONDS", 600))
DEEP_CHECK_DAILY_MAX = int(os.environ.get("DEEP_CHECK_DAILY_MAX", 10))
DEEP_CHECK_TIMEOUT = 10             # seconds for one source
DEEP_CHECK_TOTAL_SECONDS = 25       # the whole check stops here
DEEP_CHECK_WORKERS = 4              # at most this many at once, so investigators still get threads
# WhoisXML's documentation does not say its balance check is free of credits, so it stays off until an
# administrator turns it on. Shodan's and VirusTotal's key checks are on.
WHOISXML_BALANCE_CHECK = os.environ.get("DEEP_CHECK_WHOISXML_BALANCE", "").strip() == "1"

# The exact queries. None is a real person: reserved example names, a public DNS server, a wildcard
# vehicle pattern, a hospital category and a plain topic. SETUP.md lists the same values (a test checks).
DC_DOMAIN = "example.com"
DC_IP = "8.8.8.8"
DC_VIN = "1HGCM82633A*******"
DC_EMAIL = "test@example.com"
DC_TOPIC = "python programming language"
DC_HTML_QUERY = '"iana example domains"'
DC_NPPES = {"version": "2.1", "taxonomy_description": "Hospital", "state": "NM", "limit": "1"}

_deep = {"lock": threading.Lock(), "running": False, "last_run": 0.0, "runs": [], "last_result": None}


def _dc_scrub(text, secrets_):
    """Remove any key (and its address-encoded form) from text before it is shown or stored."""
    text = str(text)
    for s in secrets_:
        if s:
            text = text.replace(s, "[key]").replace(urllib.parse.quote(s, safe=""), "[key]")
    return text


def _dc_dns():
    d = http_get_json("https://cloudflare-dns.com/dns-query?name=" + DC_DOMAIN + "&type=A",
                      headers={"Accept": "application/dns-json"}, timeout=DEEP_CHECK_TIMEOUT)
    n = len(d.get("Answer") or []) if isinstance(d, dict) else 0
    return ("ANSWERED", f"{n} record(s)") if n else ("FAILED", "the reply held no answer")


def _dc_rdap():
    d = http_get_json("https://rdap.org/domain/" + DC_DOMAIN,
                      headers={"Accept": "application/rdap+json, application/json"}, timeout=DEEP_CHECK_TIMEOUT)
    ok = isinstance(d, dict) and d.get("objectClassName") == "domain"
    return ("ANSWERED", "") if ok else ("FAILED", "the reply was not a domain record")


def _dc_ipwho():
    d = http_get_json("https://ipwho.is/" + DC_IP, timeout=DEEP_CHECK_TIMEOUT)
    ok = isinstance(d, dict) and d.get("success") is True and d.get("ip")
    return ("ANSWERED", "") if ok else ("FAILED", str((d or {}).get("message", "the reply was not a location"))[:100])


def _dc_ipapi():
    d = http_get_json("https://ipapi.co/" + DC_IP + "/json/", timeout=DEEP_CHECK_TIMEOUT)
    ok = isinstance(d, dict) and not d.get("error") and d.get("ip")
    return ("ANSWERED", "") if ok else ("FAILED", str((d or {}).get("reason", "the reply was not a location"))[:100])


def _dc_nhtsa():
    d = http_get_json("https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/" + urllib.parse.quote(DC_VIN, safe="*")
                      + "?format=json", timeout=DEEP_CHECK_TIMEOUT)
    ok = isinstance(d, dict) and isinstance(d.get("Results"), list) and d.get("Results")
    return ("ANSWERED", "") if ok else ("FAILED", "the reply held no decode result")


def _dc_nppes():
    d = http_get_json("https://npiregistry.cms.hhs.gov/api/?" + urllib.parse.urlencode(DC_NPPES),
                      timeout=DEEP_CHECK_TIMEOUT)
    ok = isinstance(d, dict) and isinstance(d.get("result_count"), int)
    return ("ANSWERED", f"{d['result_count']} result(s)") if ok else ("FAILED", "the reply was not a registry result")


def _dc_ddg_instant():
    d = http_get_json("https://api.duckduckgo.com/?q=" + urllib.parse.quote_plus(DC_TOPIC)
                      + "&format=json&no_html=1", timeout=DEEP_CHECK_TIMEOUT)
    return ("ANSWERED", "") if isinstance(d, dict) and "Abstract" in d else ("FAILED", "the reply was not an answer record")


def _dc_ddg_html():
    html = http_post("https://html.duckduckgo.com/html/", data={"q": DC_HTML_QUERY},
                     headers={"User-Agent": "Mozilla/5.0"}, timeout=DEEP_CHECK_TIMEOUT)
    # Same test the phone lookup uses: a challenge page is a block, not a result.
    if re.search(r"anomaly|captcha|unusual traffic|are you a human", html, re.I) and "result__snippet" not in html:
        return "BLOCKED", "served a challenge page (common from data-center addresses; not an app fault)"
    if re.findall(r'class=.result__snippet.[^>]*>([^<]+)<', html):
        return "ANSWERED", ""
    return "FAILED", "answered with a page that held no results"


def _dc_xposed():
    d = http_get_json("https://api.xposedornot.com/v1/check-email/" + urllib.parse.quote(DC_EMAIL, safe=""),
                      timeout=DEEP_CHECK_TIMEOUT, ok_statuses=(404,))
    ok = isinstance(d, dict) and ("breaches" in d or "Error" in d or "error" in d)
    return ("ANSWERED", "") if ok else ("FAILED", "the reply was not a breach-check record")


def _dc_sherlock_list():
    d = http_get_json(SHERLOCK_LIVE_LIST_URL, timeout=DEEP_CHECK_TIMEOUT)
    ok = _sherlock_list_ok(d)
    return ("ANSWERED", f"{len(d) - ('$schema' in d)} sites") if ok else ("FAILED", "the file did not look like a site list")


def _dc_key_call(url, headers=None):
    """Returns ('rejected'|'ok'|'failed', json_or_text). Never raises."""
    try:
        return "ok", http_get_json(url, headers=headers, timeout=DEEP_CHECK_TIMEOUT)
    except HTTPFetchError as e:
        return ("rejected" if e.status in (401, 403) else "failed"), f"HTTP {e.status}"
    except Exception as e:
        return "failed", short_err(e)


def _dc_shodan(key):
    kind, d = _dc_key_call("https://api.shodan.io/api-info?key=" + urllib.parse.quote(key, safe=""))
    if kind == "rejected":
        return "KEY REJECTED", f"Shodan refused this key ({d})"
    if kind == "ok" and isinstance(d, dict) and "plan" in d:
        credits = d.get("query_credits")
        extra = f", query credits left: {credits}" if isinstance(credits, int) else ""
        return "KEY VALID", f"plan: {str(d.get('plan'))[:30]}{extra}"
    return "STATUS CHECK FAILED", d if kind == "failed" else "the reply was not a plan record"


def _dc_virustotal(key):
    kind, d = _dc_key_call("https://www.virustotal.com/api/v3/users/" + urllib.parse.quote(key, safe="")
                           + "/overall_quotas", headers={"x-apikey": key})
    if kind == "rejected":
        return "KEY REJECTED", f"VirusTotal refused this key ({d})"
    if kind == "ok" and isinstance(d, dict) and "data" in d:
        return "KEY VALID", "the quota check answered (VirusTotal does not count it against quota)"
    return "STATUS CHECK FAILED", d if kind == "failed" else "the reply was not a quota record"


def _dc_whoisxml(key):
    kind, d = _dc_key_call("https://user.whoisxmlapi.com/user-service/account-balance?apiKey="
                           + urllib.parse.quote(key, safe=""))
    if kind == "rejected":
        return "KEY REJECTED", ("WhoisXML refused the key, or the account has no credits left "
                                f"(it sends the same reply for both) ({d})")
    if kind == "ok" and isinstance(d, (dict, list)):
        return "KEY VALID", "the balance check answered"
    return "STATUS CHECK FAILED", d if kind == "failed" else "the reply was not a balance record"


def _tool_present(program, package=""):
    if shutil.which(program):
        return True
    if package:
        try:
            from importlib import metadata
            metadata.version(package)
            return True
        except Exception:
            return False
    return False


def _deep_check_plan():
    """The list of checks, in the order they are shown. group: live | key | tool | other.
    A check with a fn is run (one attempt); one with a fixed result is only reported."""
    env = lambda n: os.environ.get(n, "").strip()
    plan = [
        dict(group="live", name="Cloudflare DNS-over-HTTPS", query=f"{DC_DOMAIN}, type A", fn=_dc_dns),
        dict(group="live", name="RDAP (rdap.org)", query=f"domain {DC_DOMAIN}", fn=_dc_rdap),
        dict(group="live", name="ipwho.is", query=DC_IP, fn=_dc_ipwho),
        dict(group="live", name="ipapi.co", query=DC_IP, fn=_dc_ipapi),
        dict(group="live", name="NHTSA VIN decode", query=f"VIN pattern {DC_VIN} (wildcards, not a vehicle)", fn=_dc_nhtsa),
        dict(group="live", name="NPI Registry (NPPES)",
             query="taxonomy Hospital, state NM, limit 1 (no name)", fn=_dc_nppes),
        dict(group="live", name="DuckDuckGo instant answer", query=DC_TOPIC, fn=_dc_ddg_instant),
        dict(group="live", name="DuckDuckGo HTML search", query=DC_HTML_QUERY, fn=_dc_ddg_html),
        dict(group="live", name="XposedOrNot breach check", query=DC_EMAIL, fn=_dc_xposed),
        dict(group="live", name="Sherlock site list (GitHub)", query="the site list the app downloads", fn=_dc_sherlock_list),
    ]
    keyed = [
        ("Shodan key check", "SHODAN_API_KEY", "GET api.shodan.io/api-info (your key is sent, never shown)", _dc_shodan, True),
        ("VirusTotal key check", "VT_API_KEY", "GET /api/v3/users/<your key>/overall_quotas (your key is sent, never shown)",
         _dc_virustotal, True),
        ("WhoisXML key check", "WHOIS_API_KEY", "GET user.whoisxmlapi.com account-balance (your key is sent, never shown)",
         _dc_whoisxml, WHOISXML_BALANCE_CHECK),
        ("IPQS key check", "IPQS_API_KEY", "", None, False),
        ("Numverify key check", "NUMVERIFY_API_KEY", "", None, False),
    ]
    why_not = {
        "WHOIS_API_KEY": "WhoisXML's documentation does not say its balance check is free of credits, so it is switched off",
        "IPQS_API_KEY": "no free status check was confirmed for this provider",
        "NUMVERIFY_API_KEY": "no free status check was confirmed for this provider",
    }
    for name, var, query, fn, enabled in keyed:
        key = env(var)
        if not key:
            plan.append(dict(group="key", name=name, query="", result="NO KEY SET", note=""))
        elif fn and enabled:
            plan.append(dict(group="key", name=name, query=query, fn=(lambda f=fn, k=key: f(k)),
                             fail_result="STATUS CHECK FAILED", secrets=[key]))
        else:
            plan.append(dict(group="key", name=name, query="", result="NOT TESTED",
                             note="a key is set, but its status was not checked: " + why_not.get(var, "")))
    for name, program, package in (("dig", "dig", ""), ("whois", "whois", ""),
                                   ("ExifTool", "exiftool", ""), ("Sherlock", "sherlock", "sherlock-project"),
                                   ("Holehe", "holehe", "holehe"), ("Maigret", "maigret", "maigret")):
        present = _tool_present(program, package)
        plan.append(dict(group="tool", name=name, query="", result="INSTALLED" if present else "NOT INSTALLED",
                         note="installed check only, no lookup made"))
    pw = passwords.counts(get_users())
    plan.append(dict(group="other", name="User passwords", query="", result="NOT TESTED",
                     note=(f"{pw['hashed']} on a hash, {pw['plain_text']} still plain text"
                           + (f", {pw['unreadable']} unreadable (cannot log in)" if pw["unreadable"] else "")
                           + "; counts only, read from the settings, no login tried")))
    with _audit_health_lock:
        fallbacks = _audit_health["write_fallbacks"]
    plan.append(dict(group="other", name="Supabase audit log", query="", result="NOT TESTED",
                     note=("not queried here; " + (f"{fallbacks} save(s) fell back to the local file since the last restart"
                           if SUPABASE_ENABLED else "Supabase is not configured"))))
    return plan


def _dc_run_one(item):
    t0 = time.monotonic()
    secrets_ = item.get("secrets", [])
    try:
        result, note = item["fn"]()
    except Exception as e:
        result, note = item.get("fail_result", "FAILED"), short_err(e)
    return result, _dc_scrub(note, secrets_), int((time.monotonic() - t0) * 1000)


def run_deep_check():
    """Runs every check once and returns the rows. Never raises."""
    from concurrent.futures import ThreadPoolExecutor, wait
    plan = _deep_check_plan()
    pool = ThreadPoolExecutor(max_workers=DEEP_CHECK_WORKERS)
    futures = {i: pool.submit(_dc_run_one, item) for i, item in enumerate(plan) if "fn" in item}
    wait(list(futures.values()), timeout=DEEP_CHECK_TOTAL_SECONDS)
    pool.shutdown(wait=False, cancel_futures=True)
    rows = []
    for i, item in enumerate(plan):
        row = {"group": item["group"], "name": item["name"], "query": item.get("query", ""),
               "result": item.get("result", ""), "ms": None, "note": item.get("note", "")}
        if i in futures:
            f = futures[i]
            if f.done():
                row["result"], row["note"], row["ms"] = f.result()
            else:
                row["result"] = item.get("fail_result", "FAILED")
                row["note"] = f"did not finish within {DEEP_CHECK_TOTAL_SECONDS} s"
                row["ms"] = DEEP_CHECK_TOTAL_SECONDS * 1000
        rows.append(row)
    return rows


def _deep_summary(rows):
    live = [r for r in rows if r["group"] == "live"]
    answered = sum(1 for r in live if r["result"] == "ANSWERED")
    keys = [r for r in rows if r["group"] == "key"]
    tools = [r for r in rows if r["group"] == "tool"]
    timed = [r for r in live if r["ms"] is not None]
    slowest = max(timed, key=lambda r: r["ms"]) if timed else None
    text = f"{answered} of {len(live)} live sources answered"
    if slowest:
        text += f", slowest {slowest['name']} {slowest['ms'] / 1000:.1f} s"
    text += "; keys: " + (", ".join(f"{r['name'].replace(' key check', '')} {r['result'].lower()}" for r in keys) or "none")
    text += f"; tools: {sum(1 for r in tools if r['result'] == 'INSTALLED')} of {len(tools)} installed"
    failed = [r["name"] for r in live if r["result"] != "ANSWERED"]
    return text, failed


@app.route("/api/admin/deep-check", methods=["POST"])
def deep_check():
    data = request.get_json(silent=True) or {}
    session = verify_session_token(str(data.get("token", "")))
    if not session or session.get("role") != "admin":
        return jsonify({"error": "Unauthorized, admin access required"}), 403
    ip = _client_ip()
    who = session.get("name", "")
    refused = None
    with _deep["lock"]:
        now = time.time()
        _deep["runs"] = [t for t in _deep["runs"] if now - t < 86400]
        if _deep["running"]:
            refused = ("a deep check is already running", 30)
        elif _deep["last_run"] and now - _deep["last_run"] < DEEP_CHECK_COOLDOWN_SECONDS:
            refused = ("the cooldown has not finished", int(DEEP_CHECK_COOLDOWN_SECONDS - (now - _deep["last_run"])) + 1)
        elif len(_deep["runs"]) >= DEEP_CHECK_DAILY_MAX:
            refused = (f"the limit of {DEEP_CHECK_DAILY_MAX} deep checks in 24 hours is reached",
                       int(86400 - (now - min(_deep["runs"]))) + 1)
        else:
            _deep["running"] = True
            _deep["last_run"] = now
            _deep["runs"].append(now)
        last = _deep["last_result"]
    if refused:
        log_auth_event(session["username"], "DEEP_CHECK_BLOCKED", f"Deep check refused: {refused[0]}", ip, name=who,
                       target="system")
        return jsonify({"error": f"Deep check refused: {refused[0]}.", "retry_in": refused[1], "last": last}), 429
    try:
        t0 = time.monotonic()
        rows = run_deep_check()
        total_ms = int((time.monotonic() - t0) * 1000)
        summary, failed = _deep_summary(rows)
        result = {"success": True, "ran_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                  "total_ms": total_ms, "summary": summary, "results": rows,
                  "next_allowed_in": DEEP_CHECK_COOLDOWN_SECONDS}
        with _deep["lock"]:
            _deep["last_result"] = result
        detail = "Deep check: " + summary + ("; not answered: " + ", ".join(failed) if failed else "")
        log_auth_event(session["username"], "DEEP_CHECK", detail, ip, name=who, target="system")
        return jsonify(result)
    finally:
        with _deep["lock"]:
            _deep["running"] = False


@app.route("/api/auth/audit", methods=["POST"])
def get_audit():
    data = request.get_json(silent=True) or {}
    session = verify_session_token(str(data.get("token", "")))
    if not session or session.get("role") != "admin":
        return jsonify({"error": "Unauthorized, admin access required"}), 403
    entries, source, read_error = load_audit_log_ex()
    with _audit_health_lock:
        had_fallbacks = _audit_health["write_fallbacks"] > 0
    if SUPABASE_ENABLED and source == "supabase" and had_fallbacks:
        # Entries that could not be saved to Supabase live only in the local file. Show them,
        # marked, so an admin can see and copy them before the next redeploy erases them.
        have = {(e.get("timestamp"), e.get("username"), e.get("action")) for e in entries}
        for e in _read_audit_file():
            if (e.get("timestamp"), e.get("username"), e.get("action")) not in have:
                e = dict(e)
                e["detail"] = "[NOT IN SUPABASE] " + str(e.get("detail", ""))
                entries.append(e)
        entries.sort(key=lambda e: str(e.get("timestamp", "")))
    log_list = list(reversed(entries))   # most recent first
    return jsonify({"success": True, "count": len(log_list), "entries": log_list,
                    "backend": "supabase" if source == "supabase" else "local file (erased on redeploy)",
                    "warnings": audit_warnings(source, read_error)})


# Actions the browser may record about what an investigator did with a finished run.
CLIENT_AUDIT_ACTIONS = {"EXPORT_TXT", "PRINT_REPORT", "AI_ANALYSIS"}


@app.route("/api/audit/event", methods=["POST"])
def audit_event():
    data = request.get_json(silent=True) or {}
    session = verify_session_token(str(data.get("token", "")))
    if not session:
        return jsonify({"error": "Authentication required"}), 401
    action = str(data.get("action", ""))
    if action not in CLIENT_AUDIT_ACTIONS:
        return jsonify({"error": "Unknown action"}), 400
    job_id = str(data.get("job_id", ""))[:60]
    if not re.fullmatch(r"job_[A-Za-z0-9_-]{1,50}", job_id):
        job_id = ""
    job = jobs.get(job_id) if job_id else None
    if job and (job.get("owner") == session["username"] or session.get("role") == "admin"):
        target = job.get("audit_target", "")
        mods = ",".join(job.get("audit_modules", []))
        detail = f"Job={job_id} | Modules={mods} | Case={job.get('audit_case') or 'none'}"
    else:
        # The job is gone from the server (restart or older than an hour), so the target
        # below is what the browser reported, not something the server can confirm.
        target = str(data.get("target", ""))[:200]
        detail = (f"Job={job_id or 'unknown'} (no longer on server) | target as reported by the browser"
                  f" | Case={clean_case_no(data.get('case_no', '')) or 'none'} (as reported by the browser)")
    if action in ("EXPORT_TXT", "PRINT_REPORT") and data.get("mode") in ("full", "findings"):
        detail += " | Report=" + ("findings only" if data["mode"] == "findings" else "full")
    log_auth_event(session["username"], action, detail, _client_ip(),
                   name=session.get("name", ""), target=target)
    return jsonify({"success": True})


def sniff_image_kind(b):
    """What kind of image these bytes are, judged by content and never by file name. None if not an image."""
    if b[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if b[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if b[:4] in (b"II*\x00", b"MM\x00*"):
        return "TIFF"
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "WEBP"
    if b[4:8] == b"ftyp" and b[8:12] in (b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm",
                                          b"hevs", b"mif1", b"msf1"):
        return "HEIC"
    return None


@app.errorhandler(413)
def _too_large(_e):
    return jsonify({"error": "That file is larger than the 10 MB limit. Nothing was read or stored."}), 413


@app.route("/api/photo/exif", methods=["POST"])
def photo_exif():
    """Read EXIF from an uploaded image. The file is read in memory, used once and dropped: it is never
    written to disk, and neither the file nor its name is logged."""
    session = verify_session_token(str(request.form.get("token", "")))
    if not session:
        return jsonify({"error": "Authentication required"}), 401
    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "No file was received."}), 400
    data = f.stream.read(UPLOAD_MAX_BYTES + 1)
    f.close()
    if len(data) > UPLOAD_MAX_BYTES:
        return jsonify({"error": "That file is larger than the 10 MB limit. Nothing was read or stored."}), 413
    if not data:
        return jsonify({"error": "The file is empty."}), 400
    kind = sniff_image_kind(data[:16])
    if not kind:
        return jsonify({"error": "That file is not a recognized image (JPEG, PNG, HEIC, TIFF or WEBP). "
                                 "It was judged by its contents, not its name. Nothing was read or stored."}), 415
    case_no = clean_case_no(request.form.get("case_no", ""))
    log_auth_event(session["username"], "PHOTO_UPLOAD",
                   f"Image uploaded for EXIF read ({kind}, {len(data)} bytes) | Case={case_no or 'none'} "
                   "| file and file name not stored",
                   _client_ip(), name=session.get("name", ""))
    out = ["PHOTO UPLOAD - EXIF READ", "=" * 50, "",
           f"Uploaded image type (by content): {kind}", f"Size: {len(data)} bytes",
           "The file was read in memory and discarded. It is not stored on the server.", ""]
    try:
        ex_state, ex_lines = exif_report_lines(data, allow_exiftool=False)
        out.extend(ex_lines)
        # ok / none: the file was read. Anything else: the reader could not read it, which is not a finding.
        ok = ex_state in ("ok", "none")
        status = "live" if ok else "unavailable"
    except Exception as e:
        log_err("photo upload EXIF", e)
        out.append(f"[!] The EXIF read failed ({short_err(e)}). This is NOT a negative result.")
        status, ok = "unavailable", False
    return jsonify({"result": "\n".join(out), "status": status, "ok": ok,
                    "ran_at": datetime.utcnow().isoformat(timespec="seconds") + "Z"})


ALLOWED_TYPES = {"PERSON", "COMPANY", "DOMAIN", "IP", "EMAIL", "USERNAME", "PHONE", "PLATE", "LOCATION"}


def _field(data, key, limit=120):
    return str(data.get(key, "") or "").strip()[:limit]


@app.route("/api/investigate", methods=["POST"])
def investigate():
    data = request.get_json(silent=True) or {}

    # Authenticate first: investigations must be attributable to a user.
    session = verify_session_token(str(data.get("token", "")))
    if not session:
        return jsonify({"error": "Authentication required"}), 401

    target = _field(data, "target", 200)
    if not target:
        return jsonify({"error": "No target provided"}), 400
    target_type = str(data.get("type", "PERSON")).upper()
    if target_type not in ALLOWED_TYPES:
        target_type = "PERSON"

    dob = _field(data, "dob", 40)
    ssn = _field(data, "ssn", 11)
    oln = _field(data, "oln", 40)
    city = _field(data, "city", 80)
    state = _field(data, "state", 2).upper()

    # Optional enrichment fields (all optional; a name-only search still works).
    # Bundled into one `extra` dict threaded through to the modules. "_role" lets
    # a module enforce role limits (the port check is admin-only).
    extra = {
        "first":    _field(data, "first", 60),
        "middle":   _field(data, "middle", 60),
        "paternal": _field(data, "paternal", 60),
        "maternal": _field(data, "maternal", 60),
        "phone":    _field(data, "phone", 30),
        "email":    _field(data, "email", 120),
        "username": _field(data, "username", 64),
        "employer": _field(data, "employer", 120),
        "spanish":  str(data.get("spanish", "")) in ("1", "true", "True", "on", "yes"),
        "city":     city,
        "state":    state,
        "_role":    session.get("role", ""),
    }

    # If city/state are supplied separately, compose a canonical
    # "Name, City ST" string so parse_name_location's comma branch handles it.
    if "," not in target and (city or state):
        loc = " ".join(p for p in [city, state] if p).strip()
        if loc:
            target = f"{target}, {loc}"

    modules_param = data.get("modules", "")
    if isinstance(modules_param, str) and modules_param:
        requested = modules_param.split(",")
    elif isinstance(modules_param, list):
        requested = [str(m) for m in modules_param]
    else:
        requested = list(MODULE_MAP.keys())
    selected_modules = []
    for m in requested:
        m = m.strip()
        if m in MODULE_MAP and m not in selected_modules:
            selected_modules.append(m)
    selected_modules = selected_modules[:25]

    case_no = clean_case_no(data.get("case_no", ""))
    ip = _client_ip()
    purge_old_jobs()
    job_id = "job_" + secrets.token_urlsafe(16)
    log_auth_event(
        session["username"], "SEARCH",
        f"Job={job_id} | Type={target_type} | Modules={','.join(selected_modules)} "
        f"| Case={case_no or 'none'} | DOB={'yes' if dob else 'no'} | SSN={'yes' if ssn else 'no'} | OLN={'yes' if oln else 'no'}",
        ip, name=session["name"], target=target
    )
    started_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"   # same clock as every module's ran_at
    new_job(job_id, owner=session["username"])
    jobs[job_id]["started_at"] = started_at
    jobs[job_id]["audit_target"] = target
    jobs[job_id]["audit_case"] = case_no
    jobs[job_id]["audit_modules"] = list(selected_modules)
    threading.Thread(
        target=run_investigation,
        args=(job_id, target, target_type, selected_modules, dob, ssn, oln),
        kwargs={"extra": extra},
        daemon=True
    ).start()
    return jsonify({"job_id": job_id, "started_at": started_at,
                    "app_commit": APP_COMMIT, "sherlock_version": SHERLOCK_VERSION})


# ── Results-stream tickets ───────────────────────────────────────────────────
# The browser's EventSource cannot send headers, so the login token used to travel in the stream address.
# Now the page asks for a ticket (token in the request body, like every other call) and opens the stream
# with that. A ticket works once, for one job and one user, and only for STREAM_TICKET_SECONDS.
STREAM_TICKET_SECONDS = int(os.environ.get("STREAM_TICKET_SECONDS", 30))
_tickets = {}                      # ticket -> {"job", "user", "sid", "expires"}
_tickets_lock = threading.Lock()
MAX_TICKETS = 2000


def _issue_ticket(job_id, username, sid):
    now = time.time()
    with _tickets_lock:
        for k in [k for k, v in _tickets.items() if v["expires"] <= now]:
            del _tickets[k]
        if len(_tickets) >= MAX_TICKETS:
            return None
        ticket = secrets.token_urlsafe(24)
        _tickets[ticket] = {"job": job_id, "user": username, "sid": sid, "expires": now + STREAM_TICKET_SECONDS}
        return ticket


def _drop_tickets_for(sid):
    with _tickets_lock:
        for k in [k for k, v in _tickets.items() if v["sid"] == sid]:
            del _tickets[k]


def _redeem_ticket(ticket, job_id):
    """The session the ticket was issued for, or None. The ticket is used up by the first attempt, whether
    that attempt is accepted or not."""
    with _tickets_lock:
        rec = _tickets.pop(str(ticket), None)
    if not rec or rec["expires"] <= time.time() or rec["job"] != job_id:
        return None
    with _revoked_lock:
        if rec["sid"] in _revoked:
            return None
    user = get_users().get(rec["user"])
    if not user:
        return None
    return {"username": rec["user"], "role": user["role"], "name": user["name"]}


@app.route("/api/stream-ticket", methods=["POST"])
def stream_ticket():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", ""))
    session = verify_session_token(token)
    if not session:
        return jsonify({"error": "Authentication required"}), 401
    job_id = str(data.get("job_id", ""))[:80]
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    if job.get("owner") and job["owner"] != session["username"] and session.get("role") != "admin":
        return jsonify({"error": "Forbidden"}), 403
    ticket = _issue_ticket(job_id, session["username"], _session_id(token))
    if not ticket:
        return jsonify({"error": "Too many open stream requests. Try again in a moment."}), 503
    return jsonify({"ticket": ticket, "expires_in": STREAM_TICKET_SECONDS})


@app.route("/api/stream/<job_id>")
def stream(job_id):
    # Opened with a one-time ticket (?ticket=). The old ?token= form is still accepted for now so a page
    # opened before this update keeps working; each use is noted in the server console (user name only, never
    # the token) so we can see when nobody uses it any more and remove it.
    ticket = request.args.get("ticket", "")
    if ticket:
        session = _redeem_ticket(ticket, job_id)
    else:
        session = verify_session_token(request.args.get("token", ""))
        if session:
            print(f"[AUTH][NOTICE] results stream opened with the old ?token= address by user={session['username']}")
    if not session:
        return jsonify({"error": "Authentication required"}), 401
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    if job.get("owner") and job["owner"] != session["username"] and session.get("role") != "admin":
        return jsonify({"error": "Forbidden"}), 403

    # Resume support: EventSource reconnects automatically after a dropped
    # connection and sends Last-Event-ID, so no result is ever skipped or lost.
    try:
        start = int(request.headers.get("Last-Event-ID", request.args.get("last", "-1"))) + 1
    except ValueError:
        start = 0

    def generate():
        idx = max(start, 0)
        while True:
            with job["cond"]:
                if idx >= len(job["events"]) and job["status"] == "running":
                    job["cond"].wait(timeout=15)
                batch = job["events"][idx:]
                finished = job["status"] != "running"
            if batch:
                for ev in batch:
                    yield f"id: {idx}\ndata: {json.dumps(ev)}\n\n"
                    idx += 1
                    if ev["type"] in ("done", "error"):
                        return
            elif finished:
                return
            else:
                yield ": keepalive\n\n"
    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/health")
def health():
    tools = {t: tool_available(t) for t in ["whois", "dig", "exiftool", "sherlock", "holehe"]}
    tools["exifread"] = importlib.util.find_spec("exifread") is not None
    tools["sherlock"] = tools["sherlock"] or importlib.util.find_spec("sherlock_project") is not None
    tools["holehe"] = tools["holehe"] or importlib.util.find_spec("holehe") is not None
    return jsonify({
        "status": "ok",
        "version": {"commit": APP_COMMIT, "sherlock": SHERLOCK_VERSION},
        "tools": tools,
        "audit_backend": "supabase" if SUPABASE_ENABLED else "local_file (not persistent across deploys)",
        "session_revocation": _revocation_state["restored"],
        # How the USER_ passwords are stored: counts only, never a name or a value.
        "user_passwords": passwords.counts(get_users()),
        # Counts only: USER_ settings refused as accounts, and accounts whose role is an admin spelled other than exactly "admin" (these have ordinary access).
        "user_settings": {"not_loaded": len(skipped_user_settings()),
                          "admin_spelled_differently": sum(1 for u in get_users().values() if u["role"] != "admin" and u["role"].strip().lower() == "admin")},
        # True when any audit entry since the last restart could not be saved to Supabase.
        "audit_degraded": bool(_audit_health["write_fallbacks"] or _audit_health["last_read_error"])
    })


_restore_revocations()
print(startup_account_line())


@app.route("/")
def index():
    return "FIVE T OSINT Backend running. Connect your frontend."

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, debug=False)
