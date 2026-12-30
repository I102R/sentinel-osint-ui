"""The page side of the results stream, and the login/logout code in index.html.

The real functions are pulled out of index.html and run in a headless Chrome or Edge with a fake EventSource and a
fake fetch (no network). With no browser found, the browser tests are SKIPPED, not passed."""
import html
import json
import os
import re
import subprocess
import tempfile
import unittest

from helpers import ROOT
from test_findings_filter import BROWSER, INDEX

with open(INDEX, encoding="utf-8") as _f:
    SRC = _f.read()

SECRET = "SECRET-LOGIN-TOKEN-123"


def stream_code():
    a = SRC.index("// ── Results stream")
    b = SRC.index("// ── end of results stream")
    return SRC[a:b]


def code_lines(text):
    """JavaScript with whole-line // comments removed."""
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))


class PageSource(unittest.TestCase):
    """Checks that need no browser."""

    def test_the_token_never_goes_in_a_stream_address_except_the_one_old_server_fallback(self):
        code = code_lines(SRC)
        hits = [m.start() for m in re.finditer(r"[?&]token=", code)]
        self.assertEqual(1, len(hits), "a login token is put in an address in more places than the fallback")
        before = code[:hits[0]]
        self.assertIn("function legacyStreamUrl(", before[before.rindex("function "):] + "function legacyStreamUrl(")
        self.assertTrue(before[before.rindex("function "):].startswith("function legacyStreamUrl("))

    def test_only_one_place_opens_an_event_stream_and_it_uses_the_ticket_function(self):
        self.assertEqual(1, SRC.count("new EventSource("))
        body = stream_code()
        self.assertIn("/api/stream-ticket", body)
        self.assertIn("?ticket=", body)
        self.assertNotIn("authToken", body)          # the token only reaches this code through getToken()

    def test_the_old_check_that_put_the_token_in_an_address_is_gone(self):
        self.assertNotIn("probe", code_lines(SRC).split("function streamJob")[0].split("async function runInvestigation")[-1])
        for m in re.finditer(r"fetch\(`[^`]*\?[^`]*`", SRC):
            self.assertNotIn("token", m.group(0))

    def test_logout_calls_the_server_and_reports_a_failure(self):
        m = re.search(r"async function logout\(\) \{(.*?)\n\}", SRC, re.S)
        self.assertIsNotNone(m)
        body = m.group(1)
        self.assertIn("/api/auth/logout", body)
        self.assertIn("sessionStorage.setItem('fivet_logout_notice'", body)
        self.assertIn("AbortController", body)
        self.assertIn("JSON.stringify({ token: authToken })", body)               # the token is sent, so the server can revoke it
        self.assertIn("if (!r.ok) notice = 'The server did not confirm the logout.';", body)
        self.assertIn("catch(e) { notice = 'The server could not be reached.'; }", body)
        self.assertIn("removeItem('fivet_auth')", body)
        self.assertIn("clearHistory()", body)
        self.assertIn("sessionStorage.getItem('fivet_logout_notice')", SRC.split("window.addEventListener('load'")[1])
        self.assertIn('id="lockNotice"', SRC)


PAGE = """<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
const BACKEND = 'http://backend.test';
const SECRET = %(secret)s;
const requested = [];          // every address the page asks for
const esList = [];             // every stream the page opened
const bodies = [];             // every request body
let fetchScript = [];          // queued answers: {status, json}|{status, text}|{throw:true}
let esScript = [];             // queued streams: {events:[{id,type,data}], error:bool}
const realSetTimeout = window.setTimeout.bind(window);
window.setTimeout = (f, ms) => (ms >= 100000 ? 0 : realSetTimeout(f, 0));   // no real waiting; ignore the 170 s guard
window.fetch = async (url, init) => {
  requested.push(String(url)); bodies.push(init && init.body ? String(init.body) : '');
  const a = fetchScript.shift();
  if (!a || a.throw) throw new TypeError('Failed to fetch');
  return { ok: a.status >= 200 && a.status < 300, status: a.status,
           json: async () => { if (a.json === undefined) throw new Error('not json'); return a.json; } };
};
class FakeES {
  constructor(url) {
    requested.push(String(url)); this.url = String(url); this.closed = false; esList.push(this);
    const s = esScript.shift() || { events: [], error: true };
    realSetTimeout(() => {
      for (const ev of s.events) { if (this.closed) return; this.onmessage && this.onmessage({ lastEventId: String(ev.id), data: JSON.stringify({ type: ev.type, data: ev.data || {} }) }); }
      if (s.error && !this.closed) this.onerror && this.onerror(new Event('error'));
    }, 0);
  }
  close() { this.closed = true; }
}
window.EventSource = FakeES;
%(code)s
async function scenario(name, fetches, streams, expectReject) {
  fetchScript = fetches; esScript = streams; requested.length = 0; bodies.length = 0; esList.length = 0;
  const got = []; let result = 'resolved', message = '';
  try { await streamJob('job_1', { getToken: () => SECRET, onEvent: e => got.push(e.type + ':' + ((e.data || {}).module || '')) }); }
  catch (e) { result = 'rejected'; message = e.message; }
  return { name, result, message, got, requested: requested.slice(), bodies: bodies.slice(), closed: esList.map(e => e.closed) };
}
(async () => {
  const T = (t) => ({ status: 200, json: { ticket: t, expires_in: 30 } });
  const res = [];
  res.push(await scenario('normal', [T('T1')],
    [{ events: [{id:0,type:'module_start',data:{module:'a'}},{id:1,type:'module_done',data:{module:'a'}},{id:2,type:'done'}] }]));
  res.push(await scenario('drop-and-resume', [T('T1'), T('T2')],
    [{ events: [{id:0,type:'module_start',data:{module:'a'}},{id:1,type:'module_done',data:{module:'a'}}], error: true },
     { events: [{id:2,type:'module_done',data:{module:'b'}},{id:3,type:'done'}] }]));
  res.push(await scenario('old-server', [{ status: 404 }],
    [{ events: [{id:0,type:'done'}] }]));
  res.push(await scenario('login-refused', [{ status: 401, json: { error: 'Authentication required' } }], []));
  res.push(await scenario('refused-no-body', [{ status: 401 }], []));
  res.push(await scenario('forbidden', [{ status: 403, json: { error: 'Forbidden' } }], []));
  res.push(await scenario('job-lost', [{ status: 404, json: { error: 'Job not found' } }], []));
  res.push(await scenario('never-connects', [T('T1'),T('T2'),T('T3'),T('T4'),T('T5'),T('T6'),T('T7')], []));
  res.push(await scenario('server-down', [{throw:true},{throw:true},{throw:true},{throw:true},{throw:true},{throw:true},{throw:true}], []));
  res.push(await scenario('error-event', [T('T1')], [{ events: [{id:0,type:'error',data:{message:'boom'}}] }]));
  res.push(await scenario('ticket-hiccup-then-ok', [{ status: 500, json: { error: 'x' } }, T('T1')],
    [{ events: [{id:0,type:'done'}] }]));
  document.getElementById('out').textContent = JSON.stringify(res);
})();
</script>"""

SYNTAX_PAGE = """<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
const sources = %(sources)s, errors = [];
sources.forEach((s, i) => { try { new Function(s); } catch (e) { errors.push('script ' + i + ': ' + e.message); } });
document.getElementById('out').textContent = JSON.stringify({ count: sources.length, errors });
</script>"""


def run_page(page_html):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "page.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(page_html)
        cmd = [BROWSER, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--disable-extensions",
               "--user-data-dir=" + os.path.join(tmp, "profile"), "--virtual-time-budget=20000", "--dump-dom", "file:///" + path.replace("\\", "/")]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout
    m = re.search(r'<pre id="out">(.*?)</pre>', out, re.S)
    if not m or not m.group(1).strip():
        raise AssertionError("the browser did not return a result")
    return json.loads(html.unescape(m.group(1)))


@unittest.skipUnless(BROWSER, "no Chrome or Edge found, so the page tests were skipped "
                              "(set FIVET_BROWSER to a browser program to run them)")
class StreamInBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        page = PAGE % {"secret": json.dumps(SECRET), "code": stream_code().replace("</", "<\\/")}
        cls.res = {r["name"]: r for r in run_page(page)}

    def test_every_page_script_still_parses(self):
        scripts = re.findall(r"<script>(.*?)</script>", SRC, re.S)
        sources = json.dumps(scripts).replace("</", "<\\/")
        out = run_page(SYNTAX_PAGE % {"sources": sources})
        self.assertGreaterEqual(out["count"], 2)
        self.assertEqual([], out["errors"])

    def test_normal_run_uses_a_ticket_and_the_token_stays_out_of_every_address(self):
        r = self.res["normal"]
        self.assertEqual("resolved", r["result"])
        self.assertEqual(["module_start:a", "module_done:a", "done:"], r["got"])
        self.assertEqual("http://backend.test/api/stream-ticket", r["requested"][0])
        self.assertIn(SECRET, r["bodies"][0])                       # the token goes in the request body
        self.assertEqual("http://backend.test/api/stream/job_1?ticket=T1&last=-1", r["requested"][1])

    def test_the_token_is_in_no_address_in_any_scenario_with_a_ticket_server(self):
        for name, r in self.res.items():
            if name == "old-server":
                continue
            for url in r["requested"]:
                self.assertNotIn(SECRET, url, name)
                self.assertNotIn("token=", url, name)

    def test_a_dropped_stream_gets_a_fresh_ticket_and_resumes_after_the_last_event(self):
        r = self.res["drop-and-resume"]
        self.assertEqual("resolved", r["result"])
        self.assertEqual(["module_start:a", "module_done:a", "module_done:b", "done:"], r["got"])   # none lost or repeated
        streams = [u for u in r["requested"] if "/api/stream/" in u]
        self.assertEqual(["http://backend.test/api/stream/job_1?ticket=T1&last=-1",
                          "http://backend.test/api/stream/job_1?ticket=T2&last=1"], streams)
        self.assertEqual(2, len([u for u in r["requested"] if u.endswith("/api/stream-ticket")]))

    def test_an_older_server_without_tickets_still_works_through_the_old_address(self):
        r = self.res["old-server"]
        self.assertEqual("resolved", r["result"])
        self.assertEqual(f"http://backend.test/api/stream/job_1?token={SECRET}&last=-1", r["requested"][1])

    def test_refusals_say_why_and_open_no_stream(self):
        for name, text in (("login-refused", "HTTP 401"), ("forbidden", "HTTP 403"), ("job-lost", "lost the job")):
            r = self.res[name]
            self.assertEqual("rejected", r["result"], name)
            self.assertIn(text, r["message"], name)
            self.assertEqual(1, len(r["requested"]), name)

    def test_a_refusal_with_no_message_still_never_puts_the_token_in_an_address(self):
        r = self.res["refused-no-body"]
        self.assertEqual("rejected", r["result"])
        self.assertIn("HTTP 401", r["message"])
        self.assertEqual(["http://backend.test/api/stream-ticket"], r["requested"])

    def test_every_stream_is_closed_when_it_drops_and_when_the_run_is_done(self):
        self.assertEqual([True, True], self.res["drop-and-resume"]["closed"])
        self.assertEqual([True], self.res["normal"]["closed"])

    def test_repeated_failures_give_up_and_say_the_results_are_partial(self):
        r = self.res["never-connects"]
        self.assertEqual("rejected", r["result"])
        self.assertIn("Lost the connection", r["message"])
        self.assertIn("partial", r["message"])
        r = self.res["server-down"]
        self.assertEqual("rejected", r["result"])
        self.assertIn("could not be reached", r["message"])

    def test_a_server_error_event_is_reported(self):
        r = self.res["error-event"]
        self.assertEqual("rejected", r["result"])
        self.assertEqual("boom", r["message"])

    def test_a_ticket_hiccup_is_retried(self):
        self.assertEqual("resolved", self.res["ticket-hiccup-then-ok"]["result"])


if __name__ == "__main__":
    unittest.main()
