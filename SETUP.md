FIVE T setup

Backend: Flask app in main.py, deployed on Render. Frontend: index.html served from GitHub Pages.

Render start command (single worker is required, jobs are held in memory):
gunicorn main:app --workers 1 --worker-class gthread --threads 8 --timeout 180

Python version: the .python-version file holds it (currently 3.11.18). Render reads that file unless a PYTHON_VERSION setting overrides it, and the GitHub test run reads the same file.

Environment variables:
SECRET_KEY            long random string, required
USER_<name>           password:role:Display Name  (role is admin or user, colons allowed in the password). The password part may be plain text or a hash, see Password hashes below.
ALLOWED_ORIGINS       dashboard address(es), comma separated
SUPABASE_URL and SUPABASE_SERVICE_KEY   audit log storage (optional, falls back to a local file that does not survive deploys)
MODULE_DEADLINE_SECONDS  optional, default 140
TOKEN_TTL_SECONDS      optional, how long a login lasts, default 43200 (12 hours). Logout ends a login at once.
STREAM_TICKET_SECONDS  optional, how long a one-time results-stream ticket can be used to open the stream, default 30
RETRY_WAIT_SECONDS     optional, the pause before the one retry of a busy or slow free service, default 2
DEEP_CHECK_COOLDOWN_SECONDS  optional, least time between deep checks for the whole server, default 600 (10 minutes)
DEEP_CHECK_DAILY_MAX   optional, most deep checks in 24 hours, default 10
DEEP_CHECK_WHOISXML_BALANCE  optional, set to 1 to let the deep check call WhoisXML's account-balance endpoint (off by default, see below)

Check /api/health after deploy. It lists which server tools (whois, dig, exiftool, sherlock, holehe) are present.
It also shows session_revocation: whether logouts survive a server restart. "restored from the audit log" means they do (needs Supabase); "not available" or "FAILED" means a logged-out login stays valid after a restart until it expires.

Password hashes (USER_ settings)
A hash is a one-way scramble of a password. The server keeps the scramble, not the password, and compares what a person types against it at login. Nobody who can see the Render settings can read the password back from it.
Both forms work at once, per user, so you can switch one person at a time and nobody is locked out: a value that is plain text is checked as before, a value that is a scrypt hash is checked as a hash. A value that starts like a hash but is damaged is "unreadable": that user cannot log in, and it is never read as plain text.
Making a hash: on your own computer, in a terminal in the project folder, run   python make_hash.py   (no arguments, so nothing lands in your command history). Paste the current USER_ value at the hidden prompt, or press Enter to type a new password. The finished value (hash:role:Display Name) goes to the clipboard; the script never prints the password or the hash and writes no file. Paste it into the USER_<name> setting in Render, save, wait for the deploy, test that person's login in a private window while another tab stays logged in, then press Enter in the terminal to clear the clipboard. A login already open stays valid when its setting changes.
If a hash goes wrong: edit the same USER_ setting in Render and put the plain password:role:Display Name back. Keep one admin on plain text until every other user is confirmed. A locked account unlocks by itself.
Cost: Werkzeug's standard scrypt setting, N=32768, r=8, p=1. A check uses about 32 MiB and takes about 80 ms on a desktop; on Render's free plan (very little CPU) expect roughly 0.4 to 1 s, an estimate, not a measurement. At most 2 checks run at once (about 64 MiB at most); a third waits, and after 15 s the login answers "busy" (503) without counting as a failed attempt.
/api/health shows user_passwords: counts of hashed, plain_text and unreadable, never a name or value. The deep check has a matching "User passwords" row (counts only, no login is tried).
Port Scan does not use the nmap program (it makes plain connection checks), so nmap is no longer listed in the deep check.

Retries
Lookups of free, read-only services (DNS-over-HTTPS, RDAP, ipwho.is, ipapi.co, NHTSA, the NPI registry, DuckDuckGo instant answer, XposedOrNot, the Sherlock site list) are tried once more after a short wait when the service answers 429 or a 5xx error, or times out. They are never retried when the job is close to its time limit. Keyed services (IPQS, Numverify, Shodan, VirusTotal, WhoisXML), the DuckDuckGo phone search, the photo download and the command-line tools are never retried. When a result came from a second attempt, the card says so; the status labels do not change.

Deep check (administrators only)
The DEEP CHECK button next to AUDIT LOG sends one harmless request to each live source and shows which answered and how long each took. It is limited to one run every 10 minutes for the whole server and 10 a day, and each run (and each refused attempt) is written to the audit log with counts only. Nothing in it is a real person. The exact queries:
  Cloudflare DNS-over-HTTPS   example.com, type A
  RDAP                        domain example.com
  ipwho.is and ipapi.co       8.8.8.8
  NHTSA VIN decode            1HGCM82633A******* (wildcards, not a real vehicle)
  NPI Registry                taxonomy_description=Hospital, state NM, limit 1 (no name)
  DuckDuckGo instant answer   python programming language
  DuckDuckGo HTML search      "iana example domains" (often blocked from servers, shown as BLOCKED)
  XposedOrNot                 test@example.com (a reserved example address)
  Sherlock site list          the file the app downloads from GitHub
Key checks (the key is sent to its own provider and is never shown or stored):
  Shodan      GET /api-info, which returns the plan and credits left. Shodan's documentation does not say it is free; it is not on Shodan's list of what uses credits, and the check shows "query credits left" so you can see it does not change.
  VirusTotal  GET /users/<key>/overall_quotas, which VirusTotal's documentation says uses no quota.
  WhoisXML    off by default: its documentation does not say whether the balance check is free. Set DEEP_CHECK_WHOISXML_BALANCE=1 to use it. A 401 from WhoisXML means a wrong key or an account with no credits left.
  IPQS and Numverify have no free status check that was confirmed: they show "no key set", or "not tested" if a key is set.
Results: ANSWERED, FAILED, BLOCKED, NOT TESTED, NO KEY SET, KEY VALID, KEY REJECTED, STATUS CHECK FAILED, INSTALLED, NOT INSTALLED. ANSWERED means the service replied in the expected form, not that its data is complete. The command-line tools are only checked for being installed.

Running the tests
The tests in the tests folder check the parts that must not break: failed lookups never reading as "nothing found", the Sherlock report, SSN masking, the findings-only report, photo EXIF and blanked GPS, the SAFER links, the visitor IP address, and the login limits. They use made-up names and data, make no network calls, and never touch the audit log.

One-time setup: pip install -r requirements.txt
Run them (from the project folder): python -m unittest discover -s tests -v

The last line says OK when everything passed, or FAILED (failures=N) with the name of each test that broke. A line ending in "skipped" was not run and is not a pass; the reason is printed next to it. The findings-only report test runs the real code from index.html in a headless Chrome or Edge. If none is found it is skipped; set FIVET_BROWSER to the browser program's full path to run it.

On GitHub the same tests run on every push to main and on every pull request (file .github/workflows/tests.yml). See the result on the repository page: the Actions tab lists every run, and a green check or red X appears next to each commit. A failed run also emails the person who pushed.
