FIVE T setup

Backend: Flask app in main.py, deployed on Render. Frontend: index.html served from GitHub Pages.

Render start command (single worker is required, jobs are held in memory):
gunicorn main:app --workers 1 --worker-class gthread --threads 8 --timeout 180

Python version: 3.11.0 (the file named download holds this value; on Render it is the PYTHON_VERSION setting or a .python-version file).

Environment variables:
SECRET_KEY            long random string, required
USER_<name>           password:role:Display Name  (role is admin or user, colons allowed in the password)
ALLOWED_ORIGINS       dashboard address(es), comma separated
OPENCORPORATES_API_TOKEN business search
EMAILREP_API_KEY      optional
SUPABASE_URL and SUPABASE_SERVICE_KEY   audit log storage (optional, falls back to a local file that does not survive deploys)
MODULE_DEADLINE_SECONDS  optional, default 140

Check /api/health after deploy. It lists which server tools (whois, dig, exiftool, sherlock, holehe) are present.
Run tools/linkcheck.py main.py from an office computer to find dead links.
