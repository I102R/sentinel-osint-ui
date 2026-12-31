"""The findings-only report filter. It is JavaScript inside index.html, so the real code is pulled out of the
page and run in a headless Chrome or Edge. With no browser on the computer these tests are SKIPPED (not passed)."""
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import ROOT

INDEX = os.path.join(ROOT, "index.html")


def find_browser():
    env = os.environ.get("FIVET_BROWSER")
    if env and os.path.exists(env):
        return env
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"):
        if os.path.exists(p):
            return p
    return None


BROWSER = find_browser()

PAGE = """<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
var runMods=[],allMeta={},allResults={},runTarget='Test Target',runType='PERSON',runCase='',currentUser=null,
    runIdentifiers=[],lastJobId=null,runStartedAt=null,runStartedFrom='';
function runTimeInfo(){return {started:'s',startedLabel:'Search started',generated:'g'};}
function modName(id){return id;}
var STATUS_WORD={live:'LIVE DATA',partial:'PARTIAL',unavailable:'UNAVAILABLE',links:'LINKS ONLY'};
function sourcesSummary(){return '';}
function versionLine(){return 'v';}
%(code)s
var CASES=%(cases)s, res=[];
try{
  CASES.forEach(function(c){
    if(c.kind==='strip'){res.push(stripManualLinks(c.text));}
    else{runMods=c.mods;allMeta=c.meta;allResults=c.results;res.push(buildReport(c.mode));}
  });
}catch(e){res=[{error:String(e)}];}
document.getElementById('out').textContent=JSON.stringify(res);
</script>"""


def extract_code():
    with open(INDEX, encoding="utf-8") as f:
        src = f.read()
    a = src.index("function splitSubsections(")
    b = src.index("// Everything the report shows")
    c = src.index("function buildReport(")
    d = src.index('// "Findings only": header')
    if not (a < b < c < d):
        raise AssertionError("index.html changed shape: the findings-filter markers moved")
    return src[a:b] + "\n" + src[c:d]


def run_in_browser(cases):
    code = extract_code()
    page = PAGE % {"code": code, "cases": json.dumps(cases).replace("</", "<\\/")}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "page.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(page)
        cmd = [BROWSER, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
               "--disable-extensions", "--user-data-dir=" + os.path.join(tmp, "profile"),
               "--dump-dom", "file:///" + path.replace("\\", "/")]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout
    m = re.search(r'<pre id="out">(.*?)</pre>', out, re.S)
    if not m:
        raise AssertionError("the browser did not return a result")
    res = json.loads(html.unescape(m.group(1)))
    if res and isinstance(res[0], dict) and "error" in res[0] and len(res) == 1 and "kind" not in res[0]:
        raise AssertionError("the page script failed: " + res[0]["error"])
    return res


BAR = "=" * 50


def sub(title, *entries, note=None, failure=None):
    lines = [BAR, title, BAR, ""]
    if note:
        lines += [note, ""]
    for label, url in entries:
        lines += [f"[{label}]", f"  {url}", ""]
    if failure:
        lines += [f"[!] {failure}: UNAVAILABLE (timed out). This is NOT a negative result.",
                  "    Check this source by hand before relying on the absence of a hit.", ""]
    return "\n".join(lines)


SCANNER = "[SHERLOCK PASS 1: priority sites (3)] COMPLETE. Found 1 possible account(s).\n[+] Instagram: https://example.test/jdoe-test\n"
LIVE_SECTION = "\n".join([
    "TARGET: jdoe-test", "", SCANNER,
    sub("MANUAL USERNAME SEARCH", ("Namecheck", "https://namecheck.example.test/jdoe-test"),
        note="Open these by hand."),
    sub("PLATFORM DIRECT CHECKS", ("Platform A", "https://platform-a.example.test/jdoe-test")),
    sub("NOT CHECKED BY THE SCANNER", ("Platform B", "https://platform-b.example.test/jdoe-test")),
])
FAILED_SECTION = "\n".join([
    "TARGET: Testa Fakename", "",
    sub("FACEBOOK", ("People Search", "https://fb.example.test/a")),
    sub("OTHER PLATFORMS", ("Other One", "https://other.example.test/b"), failure="DuckDuckGo"),
])


@unittest.skipUnless(BROWSER, "no Chrome or Edge found, so the findings-filter test was skipped "
                              "(set FIVET_BROWSER to a browser program to run it)")
class FindingsFilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def meta(status):
            return {"status": status, "sources": [], "ran_at": None}
        report_cases = []
        for status in ("live", "partial", "unavailable", "links"):
            report_cases.append({"kind": "report", "mode": "findings", "mods": ["m"], "meta": {"m": meta(status)},
                                 "results": {"m": LIVE_SECTION}})
        report_cases.append({"kind": "report", "mode": "full", "mods": ["m"], "meta": {"m": meta("live")},
                             "results": {"m": LIVE_SECTION}})
        report_cases.append({"kind": "report", "mode": "findings", "mods": ["m"], "meta": {"m": meta("unavailable")},
                             "results": {"m": FAILED_SECTION}})
        report_cases.append({"kind": "report", "mode": "findings", "mods": ["m"], "meta": {},
                             "results": {}})
        strip_cases = [
            {"kind": "strip", "text": LIVE_SECTION},
            {"kind": "strip", "text": FAILED_SECTION},
            {"kind": "strip", "text": "Plain finding text only.\nNo subsections here."},
            {"kind": "strip", "text": sub("MIXED BLOCK", ("A", "https://a.example.test")) + "\nAn ordinary sentence after the links.\n"},
            {"kind": "strip", "text": "\n".join([BAR, "PLAIN BLOCK", BAR, "", "Only an ordinary sentence here, no links.", ""])},
        ]
        res = run_in_browser(strip_cases + report_cases)
        cls.strip = res[:5]
        cls.report = res[5:]

    def test_live_section_drops_manual_links_and_names_them(self):
        r = self.strip[0]
        self.assertEqual(["MANUAL USERNAME SEARCH", "PLATFORM DIRECT CHECKS", "NOT CHECKED BY THE SCANNER"], r["omitted"])
        self.assertIn("[+] Instagram: https://example.test/jdoe-test", r["content"])
        self.assertIn("SHERLOCK PASS 1", r["content"])
        for gone in ("namecheck.example.test", "platform-a.example.test", "platform-b.example.test", "Open these by hand"):
            self.assertNotIn(gone, r["content"])

    def test_failure_notices_stay_when_the_links_around_them_go(self):
        r = self.strip[1]
        self.assertEqual(["FACEBOOK", "OTHER PLATFORMS"], r["omitted"])
        self.assertIn("[!] DuckDuckGo: UNAVAILABLE (timed out). This is NOT a negative result.", r["content"])
        self.assertIn("Check this source by hand", r["content"])
        self.assertNotIn("fb.example.test", r["content"])
        self.assertNotIn("other.example.test", r["content"])

    def test_text_without_subsections_is_unchanged(self):
        r = self.strip[2]
        self.assertEqual([], r["omitted"])
        self.assertEqual("Plain finding text only.\nNo subsections here.", r["content"])

    def test_a_block_with_ordinary_text_after_its_links_is_printed_whole(self):
        r = self.strip[3]
        self.assertEqual([], r["omitted"])
        self.assertIn("a.example.test", r["content"])
        self.assertIn("An ordinary sentence after the links.", r["content"])

    def test_a_block_with_no_links_at_all_is_printed_whole_and_not_called_a_link_list(self):
        r = self.strip[4]
        self.assertEqual([], r["omitted"])
        self.assertIn("Only an ordinary sentence here, no links.", r["content"])

    def test_report_strips_live_partial_and_unavailable_sections(self):
        for i, status in enumerate(("live", "partial", "unavailable")):
            s = self.report[i]["sections"][0]
            self.assertEqual(3, len(s["omitted"]), status)
            self.assertNotIn("namecheck.example.test", s["content"], status)
            self.assertIn("Instagram", s["content"], status)
            self.assertEqual("findings", self.report[i]["mode"])

    def test_links_only_section_is_left_for_the_page_to_list_by_name(self):
        s = self.report[3]["sections"][0]
        self.assertEqual("LINKS ONLY", s["status"])
        self.assertEqual([], s["omitted"])
        self.assertIn("namecheck.example.test", s["content"])

    def test_full_report_keeps_every_link(self):
        r = self.report[4]
        self.assertEqual("full", r["mode"])
        s = r["sections"][0]
        self.assertEqual([], s["omitted"])
        for keep in ("namecheck.example.test", "platform-a.example.test", "platform-b.example.test"):
            self.assertIn(keep, s["content"])

    def test_unavailable_section_keeps_status_and_failure_reason(self):
        s = self.report[5]["sections"][0]
        self.assertEqual("UNAVAILABLE", s["status"])
        self.assertIn("NOT a negative result", s["content"])
        self.assertNotIn("other.example.test", s["content"])
        self.assertEqual(["FACEBOOK", "OTHER PLATFORMS"], s["omitted"])

    def test_a_module_with_no_result_is_never_a_clean_result(self):
        s = self.report[6]["sections"][0]
        self.assertEqual("UNAVAILABLE", s["status"])
        self.assertIn("NOT a negative result", s["content"])


TEXT_PAGE = r"""<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
var STATUS_LEGEND=[['LIVE DATA','x']]; var LEADS_NOTE='LEADS NOTE'; function finishedLine(i){return i;}
%(code)s
var reports=%(reports)s, res=[];
function pdfPlain(r){
  return pdfLayout(r).map(function(p){
    return p.ops.map(function(o){ var m=/\((.*)\) Tj ET$/.exec(o); return m ? m[1].replace(/\\([\\()])/g,'$1') : null; })
      .filter(function(x){return x!==null;}).join('\n');
  }).join('\n');
}
try{ reports.forEach(function(r){res.push({text: reportAsText(r), pdf: pdfPlain(r)});}); }catch(e){res=[{error:String(e)}];}
document.getElementById('out').textContent=JSON.stringify(res);
</script>"""


def text_report(mode):
    def sec(name, status, content, omitted):
        return {"id": name, "name": name, "status": status, "ranAt": None, "sources": "", "content": content,
                "omitted": omitted}
    return {"mode": mode, "caseNo": "", "target": "T", "type": "PERSON", "operator": "op", "startedLabel": "Started",
            "started": "s", "generated": "g", "jobId": "j", "version": "v", "identifiers": [],
            "sections": [sec("Live Sec", "LIVE DATA", "LIVE-FINDING-BODY", ["MANUAL LINKS A", "MANUAL LINKS B"]),
                         sec("Links Sec", "LINKS ONLY", "SEARCH-LINK-BODY", [])]}


@unittest.skipUnless(BROWSER, "no Chrome or Edge found, so the report-text test was skipped "
                              "(set FIVET_BROWSER to a browser program to run it)")
class ReportText(unittest.TestCase):
    """The .txt report and the PDF report, both built from the findings-filter result. They are separate pieces of
    code in index.html, so each is checked against the same facts, and a parity test fails if they ever disagree."""

    @classmethod
    def setUpClass(cls):
        with open(INDEX, encoding="utf-8") as f:
            src = f.read()
        code = (src[src.index("const FINDINGS_NOTE"):src.index("// Tell the server what was done with a finished run")]
                + "\n" + src[src.index("const PDFG"):src.index("// Turns laid-out pages into the bytes of a PDF file.")])
        page = TEXT_PAGE % {"code": code, "reports": json.dumps([text_report("findings"), text_report("full")]).replace("</", "<\\/")}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page.html")
            with open(path, "w", encoding="utf-8") as f:
                f.write(page)
            cmd = [BROWSER, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--disable-extensions",
                   "--user-data-dir=" + os.path.join(tmp, "profile"), "--dump-dom", "file:///" + path.replace("\\", "/")]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout
        m = re.search(r'<pre id="out">(.*?)</pre>', out, re.S)
        if not m:
            raise AssertionError("the browser did not return a result")
        res = json.loads(html.unescape(m.group(1)))
        if res and "error" in res[0]:
            raise AssertionError("the page script failed: " + res[0]["error"])
        cls.findings, cls.full = res[0]["text"], res[1]["text"]
        cls.findings_pdf, cls.full_pdf = res[0]["pdf"], res[1]["pdf"]

    def test_findings_text_prints_findings_and_names_what_it_left_out(self):
        t = self.findings
        self.assertIn("LIVE-FINDING-BODY", t)
        self.assertNotIn("SEARCH-LINK-BODY", t)                                   # a links-only section is not printed
        self.assertIn("LINKS-ONLY SECTIONS (listed by name, not printed here)", t)
        self.assertIn("Links Sec - LINKS ONLY", t)                                # ...but it is named
        self.assertIn("Manual-link subsections not printed (use the full report): MANUAL LINKS A; MANUAL LINKS B", t)
        self.assertIn("FINDINGS ONLY", t)

    @staticmethod
    def facts(t):
        return {
            "findings printed": "LIVE-FINDING-BODY" in t,
            "links-only body printed": "SEARCH-LINK-BODY" in t,
            "links-only section named": "links sec - links only" in t.lower(),   # headings differ in case, not in rule
            "links-only listing heading": "links-only sections (listed by name, not printed here)" in t.lower(),
            "omitted subsections named": "MANUAL LINKS A; MANUAL LINKS B" in t,
            "omitted note present": "Manual-link subsections not printed (use the full report)" in t,
            "findings-only title": "FINDINGS ONLY" in t,
            "findings note": "Findings only. Sections that returned only search links" in t,
        }

    def test_the_pdf_follows_the_same_findings_only_rules_as_the_text(self):
        t = self.facts(self.findings_pdf)
        self.assertTrue(t["findings printed"])
        self.assertFalse(t["links-only body printed"])                 # a links-only section is not printed
        self.assertTrue(t["links-only listing heading"])
        self.assertTrue(t["links-only section named"])                 # ...but it is named
        self.assertTrue(t["omitted note present"])
        self.assertTrue(t["omitted subsections named"])
        self.assertTrue(t["findings-only title"])
        self.assertTrue(t["findings note"])

    def test_the_full_pdf_prints_every_section_and_leaves_nothing_out(self):
        t = self.facts(self.full_pdf)
        self.assertTrue(t["findings printed"])
        self.assertTrue(t["links-only body printed"])
        self.assertFalse(t["links-only listing heading"])
        self.assertFalse(t["findings-only title"])
        self.assertFalse(t["findings note"])

    def test_every_pdf_page_footer_says_which_kind_of_report_it_is(self):
        self.assertIn("Job j | Findings only", self.findings_pdf)
        self.assertIn("Job j | Full report", self.full_pdf)
        self.assertNotIn("| Findings only", self.full_pdf)

    def test_the_pdf_source_status_lists_each_section_with_its_status(self):
        for pdf in (self.findings_pdf, self.full_pdf):
            lines = pdf.split("\n")
            self.assertIn("Live Sec", lines)
            self.assertIn("LIVE DATA", lines)          # the status sits beside its section name
            self.assertIn("Links Sec", lines)
            self.assertIn("LINKS ONLY", lines)

    def test_the_left_out_note_appears_only_for_sections_that_left_something_out(self):
        # In the full report the links-only section is printed and has no omitted subsections: no note for it.
        for t in (self.full, self.full_pdf, self.findings, self.findings_pdf):
            self.assertEqual(1, t.count("Manual-link subsections not printed"))

    def test_the_text_and_the_pdf_never_disagree_about_what_is_printed_or_named(self):
        self.assertEqual(self.facts(self.findings), self.facts(self.findings_pdf))
        self.assertEqual(self.facts(self.full), self.facts(self.full_pdf))

    def test_full_text_prints_every_section_and_leaves_nothing_out(self):
        t = self.full
        self.assertIn("LIVE-FINDING-BODY", t)
        self.assertIn("SEARCH-LINK-BODY", t)
        self.assertNotIn("LINKS-ONLY SECTIONS", t)
        self.assertNotIn("FINDINGS ONLY", t)


if __name__ == "__main__":
    unittest.main()
