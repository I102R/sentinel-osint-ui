"""The page side of the deep check and of the "second attempt" wording.

The real functions are pulled out of index.html and run in a headless Chrome or Edge with a fake fetch (no network).
With no browser found these tests are SKIPPED, not passed."""
import json
import re
import unittest

from test_findings_filter import BROWSER, INDEX
from test_stream_page import run_page

with open(INDEX, encoding="utf-8") as _f:
    SRC = _f.read()


def between(start, end):
    a = SRC.index(start)
    return SRC[a:SRC.index(end, a)]


DEEP = between("// ── Deep check (admin) ──", "// ── end of deep check ──")
SOURCE_LINES = between("// One short phrase per source", "function sourcesSummary(")

EVIL = "<img src=x onerror=\"document.title='hacked'\">"

PAGE = """<!doctype html><meta charset="utf-8"><body><button id="deepBtn"></button><pre id="out"></pre><script>
const BACKEND = 'http://backend.test';
let isAdmin = true, authToken = 'TOKEN-ABC';
let confirmAnswer = true;
window.confirm = () => confirmAnswer;
const requested = [], bodies = [];
let fetchScript = [];
window.fetch = async (url, init) => {
  requested.push(String(url)); bodies.push(init && init.body ? String(init.body) : '');
  const a = fetchScript.shift();
  if (!a || a.throw) throw new TypeError('Failed to fetch');
  return { ok: a.status >= 200 && a.status < 300, status: a.status, json: async () => { if (a.json === undefined) throw new Error('not json'); return a.json; } };
};
%(code)s
const ROWS = [
  { group:'live', name:'Cloudflare DNS-over-HTTPS', query:'example.com, type A', result:'ANSWERED', ms:350, note:'2 record(s)' },
  { group:'live', name:'ipapi.co', query:'8.8.8.8', result:'FAILED', ms:10000, note:'timed out' },
  { group:'live', name:'DuckDuckGo HTML search', query:'"iana example domains"', result:'BLOCKED', ms:900, note:%(evil)s },
  { group:'key', name:'Shodan key check', query:'', result:'KEY VALID', ms:200, note:'plan: dev' },
  { group:'key', name:'IPQS key check', query:'', result:'NO KEY SET', ms:null, note:'' },
  { group:'tool', name:'Holehe', query:'', result:'NOT INSTALLED', ms:null, note:'installed check only, no lookup made' }
];
const OKDATA = { success:true, ran_at:'2026-12-30T20:00:00Z', total_ms:11000, summary:'1 of 3 live sources answered', results:ROWS, next_allowed_in:600 };

function reset() {
  const o = document.getElementById('deepOverlay'); if (o) o.remove();
  if (deepTimer) { clearInterval(deepTimer); deepTimer = null; }
  deepBusy = false; deepUntil = 0; isAdmin = true; confirmAnswer = true;
  requested.length = 0; bodies.length = 0; fetchScript = [];
  const b = document.getElementById('deepBtn'); b.disabled = false; b.textContent = 'DEEP CHECK';
}
function snapshot(name) {
  const box = document.getElementById('deepBox'), b = document.getElementById('deepBtn');
  const rows = box ? [...box.querySelectorAll('tr')].slice(1).map(tr => [...tr.children].map(td => td.textContent)) : [];
  const colors = box ? [...box.querySelectorAll('tr')].slice(1).map(tr => tr.children[2].style.color) : [];
  return { name, requested: requested.slice(), bodies: bodies.slice(), text: box ? box.textContent : '',
           rows, colors, btnDisabled: b.disabled, btnText: b.textContent, imgs: document.querySelectorAll('img').length,
           title: document.title, overlay: !!document.getElementById('deepOverlay') };
}
(async () => {
  const res = [];
  reset(); fetchScript = [{ status: 200, json: OKDATA }];
  await runDeepCheck(); res.push(snapshot('success'));

  reset(); fetchScript = [{ status: 429, json: { error: 'Deep check refused: the cooldown has not finished.', retry_in: 300, last: OKDATA } }];
  await runDeepCheck(); res.push(snapshot('refused-with-last'));

  reset(); fetchScript = [{ status: 429, json: { error: 'Deep check refused: a deep check is already running.', retry_in: 30 } }];
  await runDeepCheck(); res.push(snapshot('refused-no-last'));

  reset(); fetchScript = [{ status: 500, json: { error: 'boom' } }];
  await runDeepCheck(); res.push(snapshot('server-error'));

  reset(); fetchScript = [{ status: 403, json: { error: 'Unauthorized, admin access required' } }];
  await runDeepCheck(); res.push(snapshot('forbidden'));

  reset(); fetchScript = [{ throw: true }];
  await runDeepCheck(); res.push(snapshot('unreachable'));

  reset(); isAdmin = false; fetchScript = [{ status: 200, json: OKDATA }];
  await runDeepCheck(); res.push(snapshot('not-admin'));

  reset(); confirmAnswer = false; fetchScript = [{ status: 200, json: OKDATA }];
  await runDeepCheck(); res.push(snapshot('declined'));

  reset(); fetchScript = [{ status: 200, json: OKDATA }, { status: 200, json: OKDATA }];
  await Promise.all([runDeepCheck(), runDeepCheck()]); res.push(snapshot('double-click'));

  reset(); fetchScript = [{ status: 200, json: OKDATA }, { status: 200, json: OKDATA }];
  await runDeepCheck(); const before = requested.length; await runDeepCheck(); const s = snapshot('click-during-cooldown'); s.extra = requested.length - before; res.push(s);

  document.getElementById('out').textContent = JSON.stringify(res);
})();
</script>"""

LINES_PAGE = """<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
%(code)s
const cases = [
  { state:'live', ok:1, failed:0, partial:0, empty:0, why:'', retried:0, retry_why:'' },
  { state:'live', ok:1, failed:0, partial:0, empty:0, why:'', retried:1, retry_why:'HTTP 503' },
  { state:'live', ok:2, failed:0, partial:0, empty:0, why:'', retried:2, retry_why:'timed out' },
  { state:'unavailable', ok:0, failed:1, partial:0, empty:0, why:'HTTP 503', retried:1, retry_why:'HTTP 503' },
  { state:'unavailable', ok:0, failed:1, partial:0, empty:0, why:'timed out', retried:0, retry_why:'' },
  { state:'partial', ok:1, failed:1, partial:0, empty:0, why:'timed out', retried:1, retry_why:'HTTP 429' },
  { state:'live', ok:1, failed:0, partial:0, empty:0, why:'' }
].map((c, i) => Object.assign({ name: 'api.example.test' }, c));
document.getElementById('out').textContent = JSON.stringify(cases.map(sourceLine));
</script>"""


@unittest.skipUnless(BROWSER, "no Chrome or Edge found, so the page tests were skipped "
                              "(set FIVET_BROWSER to a browser program to run them)")
class DeepCheckPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        page = PAGE % {"code": DEEP.replace("</", "<\\/"), "evil": json.dumps(EVIL)}
        cls.res = {r["name"]: r for r in run_page(page)}

    def test_a_run_posts_the_token_in_the_body_to_the_deep_check_endpoint_only(self):
        r = self.res["success"]
        self.assertEqual(["http://backend.test/api/admin/deep-check"], r["requested"])
        self.assertIn("TOKEN-ABC", r["bodies"][0])
        self.assertNotIn("TOKEN-ABC", r["requested"][0])

    def test_the_table_shows_source_exact_query_result_time_and_note_for_every_row(self):
        r = self.res["success"]
        self.assertEqual(6, len(r["rows"]))
        self.assertEqual(["Cloudflare DNS-over-HTTPS", "example.com, type A", "ANSWERED", "0.35 s", "2 record(s)"], r["rows"][0])
        self.assertEqual(["ipapi.co", "8.8.8.8", "FAILED", "10.00 s", "timed out"], r["rows"][1])
        self.assertEqual("", r["rows"][4][3])                       # no time for a key that is not set
        self.assertIn("1 of 3 live sources answered", r["text"])

    def test_every_result_word_has_its_own_colour_and_failures_are_red(self):
        r = self.res["success"]
        c = {row[2]: col for row, col in zip(r["rows"], r["colors"])}
        self.assertNotEqual(c["ANSWERED"], c["FAILED"])
        self.assertNotEqual(c["BLOCKED"], c["FAILED"])
        self.assertNotEqual(c["NO KEY SET"], c["KEY VALID"])

    def test_the_page_says_answered_does_not_mean_complete(self):
        self.assertIn("does not mean its data is complete", self.res["success"]["text"])

    def test_text_from_the_server_is_never_treated_as_html(self):
        for name, r in self.res.items():
            self.assertEqual(0, r["imgs"], name)
            self.assertNotEqual("hacked", r["title"], name)
        self.assertIn(EVIL, self.res["success"]["rows"][2][4])      # shown as plain text

    def test_after_a_run_the_button_is_greyed_out_with_a_countdown(self):
        r = self.res["success"]
        self.assertTrue(r["btnDisabled"])
        self.assertRegex(r["btnText"], r"DEEP CHECK \(\d+ min \d+ s\)")

    def test_a_refusal_shows_the_reason_the_wait_and_the_last_result(self):
        r = self.res["refused-with-last"]
        self.assertIn("cooldown has not finished", r["text"])
        self.assertIn("Available again in 5 min 0 s", r["text"])
        self.assertIn("Showing the last result", r["text"])
        self.assertEqual(6, len(r["rows"]))
        self.assertTrue(r["btnDisabled"])

    def test_a_refusal_with_no_earlier_result_shows_no_table(self):
        r = self.res["refused-no-last"]
        self.assertEqual([], r["rows"])
        self.assertIn("already running", r["text"])
        self.assertNotIn("Showing the last result", r["text"])
        self.assertIn("Available again in 30 s", r["text"])

    def test_a_failed_run_says_nothing_about_the_sources_and_frees_the_button(self):
        for name in ("server-error", "forbidden", "unreachable"):
            r = self.res[name]
            self.assertIn("could not", r["text"].lower(), name)
            self.assertIn("says nothing about whether the sources are working", r["text"], name)
            self.assertEqual([], r["rows"], name)
            self.assertFalse(r["btnDisabled"], name)
            self.assertEqual("DEEP CHECK", r["btnText"], name)

    def test_a_non_admin_or_a_declined_prompt_sends_nothing(self):
        self.assertEqual([], self.res["not-admin"]["requested"])
        self.assertFalse(self.res["not-admin"]["overlay"])
        self.assertEqual([], self.res["declined"]["requested"])
        self.assertFalse(self.res["declined"]["overlay"])

    def test_a_double_click_sends_one_request(self):
        self.assertEqual(1, len(self.res["double-click"]["requested"]))

    def test_a_click_during_the_cooldown_sends_nothing(self):
        self.assertEqual(0, self.res["click-during-cooldown"]["extra"])

    def test_the_button_exists_hidden_and_is_only_shown_to_admins(self):
        self.assertRegex(SRC, r'id="deepBtn" style="display:none;')
        self.assertIn("deepBtn.style.display = isAdmin ? 'inline-block' : 'none'", SRC)


@unittest.skipUnless(BROWSER, "no Chrome or Edge found, so the page tests were skipped "
                              "(set FIVET_BROWSER to a browser program to run them)")
class SecondAttemptWording(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = run_page(LINES_PAGE % {"code": SOURCE_LINES.replace("</", "<\\/")})

    def test_a_plain_answer_is_unchanged(self):
        self.assertEqual("api.example.test: answered", self.lines[0])
        self.assertEqual("api.example.test: answered", self.lines[6])           # an older server sends no retry fields

    def test_a_result_from_a_second_attempt_says_so_and_gives_the_first_failure(self):
        self.assertIn("answered only on a second attempt", self.lines[1])
        self.assertIn("first attempt: HTTP 503", self.lines[1])
        self.assertIn("2 requests answered only on a second attempt", self.lines[2])
        self.assertIn("first attempt: timed out", self.lines[2])

    def test_a_failure_after_a_retry_still_says_failed_and_says_it_was_retried(self):
        self.assertTrue(self.lines[3].startswith("api.example.test: FAILED (HTTP 503)"))
        self.assertIn("[retried once; first attempt: HTTP 503]", self.lines[3])
        self.assertEqual("api.example.test: FAILED (timed out)", self.lines[4])

    def test_a_partial_result_after_a_retry_keeps_its_wording_and_adds_the_note(self):
        self.assertIn("request(s) answered, 1 failed", self.lines[5])
        self.assertIn("[retried once; first attempt: HTTP 429]", self.lines[5])


class StatusLabelsUnchanged(unittest.TestCase):
    def test_the_four_status_labels_are_still_the_only_ones(self):
        for word in ("LIVE DATA", "LINKS ONLY", "PARTIAL", "UNAVAILABLE"):
            self.assertIn(word, SRC)
        self.assertNotRegex(SRC, r"STATUS_WORD\s*=\s*\{[^}]*(RETRIED|SECOND)")


if __name__ == "__main__":
    unittest.main()
