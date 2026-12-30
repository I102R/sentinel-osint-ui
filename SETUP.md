FIVE T setup

Backend: Flask app in main.py, deployed on Render. Frontend: index.html served from GitHub Pages.

Render start command (single worker is required, jobs are held in memory):
gunicorn main:app --workers 1 --worker-class gthread --threads 8 --timeout 180

Python version: 3.11.0 (the file named download holds this value; on Render it is the PYTHON_VERSION setting or a .python-version file).

Environment variables:
SECRET_KEY            long random string, required
USER_<name>           password:role:Display Name  (role is admin or user, colons allowed in the password)
ALLOWED_ORIGINS       dashboard address(es), comma separated
SUPABASE_URL and SUPABASE_SERVICE_KEY   audit log storage (optional, falls back to a local file that does not survive deploys)
MODULE_DEADLINE_SECONDS  optional, default 140
TOKEN_TTL_SECONDS      optional, how long a login lasts, default 43200 (12 hours). Logout ends a login at once.
STREAM_TICKET_SECONDS  optional, how long a one-time results-stream ticket can be used to open the stream, default 30

Check /api/health after deploy. It lists which server tools (whois, dig, exiftool, sherlock, holehe) are present.
It also shows session_revocation: whether logouts survive a server restart. "restored from the audit log" means they do (needs Supabase); "not available" or "FAILED" means a logged-out login stays valid after a restart until it expires.

Running the tests
The tests in the tests folder check the parts that must not break: failed lookups never reading as "nothing found", the Sherlock report, SSN masking, the findings-only report, photo EXIF and blanked GPS, the SAFER links, the visitor IP address, and the login limits. They use made-up names and data, make no network calls, and never touch the audit log.

One-time setup: pip install -r requirements.txt
Run them (from the project folder): python -m unittest discover -s tests -v

The last line says OK when everything passed, or FAILED (failures=N) with the name of each test that broke. A line ending in "skipped" was not run and is not a pass; the reason is printed next to it. The findings-only report test runs the real code from index.html in a headless Chrome or Edge. If none is found it is skipped; set FIVET_BROWSER to the browser program's full path to run it.

On GitHub the same tests run on every push to main and on every pull request (file .github/workflows/tests.yml). See the result on the repository page: the Actions tab lists every run, and a green check or red X appears next to each commit. A failed run also emails the person who pushed.
