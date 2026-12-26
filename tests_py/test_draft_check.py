"""Post-draft check (src/draft_check.py). Standard library only; run from `npm test`."""
import unittest

import re

from src.draft_check import check, external_links, render, review, strip_invented_steps

SOURCE = """Affected asset: acme/shop — src/api/invoices.js:40 (getInvoice)
Vulnerability type: IDOR
Hunter's summary: In src/api/invoices.js:40 (getInvoice), the id path parameter reaches db.findInvoice.
Rough steps: [none given]
Observed impact: [none given]
Notes: Hunter's evidence notes:
- confirmed: user A read invoice 1041 owned by user B on staging, version 2.4.1

Tool analysis (UNVERIFIED — the model's explanation): ids are sequential and admin.acme.test also exposes them, see GHSA-2345-6789-cfgh"""

REPORT = """# IDOR in getInvoice
## Severity
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N — exploitable without authentication.
## Affected Asset
src/api/invoices.js:40 on version 2.4.1
## Steps to Reproduce
1. Log in on https://shop.acme.test as user A.
2. Run `curl -H 'Cookie: s=1' https://shop.acme.test/v1/invoices/1041`.
3. [TODO: add the exact request and response]
## Impact
Invoices of other users, e.g. 1041, are readable on version 2.5.0 and on admin.acme.test.
## References
CWE-639. Related: GHSA-2345-6789-cfgh and CVE-2026-11111."""


class DraftCheckTest(unittest.TestCase):
    def setUp(self):
        self.issues = check(REPORT, SOURCE)
        self.kinds = {(i.kind, i.text) for i in self.issues}

    def test_invented_steps_are_flagged_when_the_hunter_gave_none(self):
        steps = [i for i in self.issues if i.kind == "step not from the hunter"]
        self.assertEqual([i.line for i in steps], [7, 8])  # the [TODO] step is fine

    def test_invented_hosts_commands_versions_and_ids(self):
        self.assertIn(("hostname", "shop.acme.test"), self.kinds)
        self.assertIn(("version", "2.5.0"), self.kinds)
        self.assertIn(("advisory id", "CVE-2026-11111"), self.kinds)
        self.assertTrue(any(k == "command" and t.startswith("curl ") for k, t in self.kinds))

    def test_backed_details_are_not_flagged(self):
        texts = {t for _, t in self.kinds}
        for backed in ("2.4.1", "1041", "invoices.js"):
            self.assertNotIn(backed, texts)

    def test_details_backed_only_by_the_unverified_analysis_are_flagged(self):
        self.assertIn(("hostname", "admin.acme.test"), self.kinds)
        self.assertIn(("advisory id", "GHSA-2345-6789-cfgh"), self.kinds)

    def test_severity_text_contradicting_the_vector(self):
        self.assertTrue(any(i.kind == "contradiction" and "PR:L" in i.text for i in self.issues))

    def test_reference_sites_and_file_names_are_not_hostnames(self):
        issues = check("See https://owasp.org/Top10 and cwe.mitre.org; code in utils/net.ts and README.md.", "x")
        self.assertEqual(issues, [])

    def test_ipv6_with_a_dotted_tail_is_one_token(self):
        issues = check("Blocked: `::ffff:10.0.0.1` and `fe80::1`.", "nothing")
        self.assertEqual(sorted(i.text for i in issues), ["::ffff:10.0.0.1", "fe80::1"])

    def test_render_lists_every_issue_and_is_empty_when_clean(self):
        block = render(self.issues)
        self.assertIn(f"{len(self.issues)} item(s) in this draft were not backed by the finding", block)
        self.assertIn("Delete this block before sending", block)
        self.assertEqual(render([]), "")

    def test_invented_steps_are_replaced_by_one_todo(self):
        cleaned, removed = strip_invented_steps(REPORT, SOURCE)
        self.assertEqual(removed, 2)
        self.assertNotIn("Log in on https://shop.acme.test", cleaned)
        self.assertIn("[TODO: add your own PoC steps. The drafter wrote 2 step(s)", cleaned)
        self.assertIn("## Impact", cleaned)  # the next section is untouched
        self.assertIn("## Steps to Reproduce", cleaned)

    def test_steps_the_hunter_gave_are_never_touched(self):
        given = SOURCE.replace("Rough steps: [none given]", "Rough steps:\n  1. Log in as user A")
        cleaned, removed = strip_invented_steps(REPORT, given)
        self.assertEqual((cleaned, removed), (REPORT, 0))

    def test_addresses_in_remediation_are_advice_not_claims(self):
        report = "## Impact\nReached 10.1.2.3 inside.\n## Remediation\nBlock 10.0.0.0, fe80::1 and port 6379 in the guard.\n"
        flagged = {i.text for i in check(report, "nothing")}
        self.assertEqual(flagged, {"10.1.2.3"})

    def test_line_numbers_point_at_the_saved_file(self):
        final, issues, removed = review(REPORT, SOURCE)
        self.assertEqual(removed, 2)
        lines = final.splitlines()
        listed = re.findall(r"^> - line (\d+): [^`\n]*`([^`\n]+)`", final, re.M)
        self.assertTrue(listed)
        for num, text in listed:
            self.assertIn(text, lines[int(num) - 1], f"line {num} should contain {text!r}")
        self.assertIn("removed 2 repro step(s) the drafter made up", final)


class ExternalHostingLinkTest(unittest.TestCase):
    def test_external_hosting_links_are_flagged(self):
        report = ("## Impact\nSee https://youtu.be/abc and https://drive.google.com/file/d/xyz "
                  "and https://www.dropbox.com/s/q/poc.zip.\n")
        hosts = {i.text for i in external_links(report)}
        self.assertTrue(any("youtu.be" in h for h in hosts))
        self.assertTrue(any("drive.google.com" in h for h in hosts))
        self.assertTrue(any("dropbox.com" in h for h in hosts))

    def test_platform_and_reference_links_are_not_flagged(self):
        report = ("See https://owasp.org/Top10, https://github.com/x/y and "
                  "https://hackerone.com/reports/1.\n")
        self.assertEqual(external_links(report), [])

    def test_one_issue_per_host(self):
        report = "Video https://youtu.be/a and more at https://youtu.be/b\n"
        self.assertEqual(len(external_links(report)), 1)

    def test_review_prepends_coc_block_and_keeps_backing_line_numbers(self):
        # steps are given (no stripping); the report has an unbacked host AND an external PoC link
        source = ("Affected asset: acme/shop -- src/api/x.js:1\nVulnerability type: IDOR\n"
                  "Rough steps:\n  1. given step\nObserved impact: [none given]\nNotes: n/a\n")
        report = ("# IDOR\n## Impact\nData on evil.example.test is exposed.\n"
                  "## References\nPoC video: https://youtu.be/abc123\n")
        final, issues, removed = review(report, source)
        self.assertIn("HunterKit CoC check:", final)
        self.assertIn("youtu.be/abc123", final)
        self.assertTrue(any(i.kind == "hostname" and i.text == "evil.example.test" for i in issues))
        # the backing block's "line N" references still match the saved file after the CoC block pushed it down
        lines = final.splitlines()
        listed = re.findall(r"^> - line (\d+): [^`\n]*`([^`\n]+)`", final, re.M)
        self.assertTrue(listed)
        for num, text in listed:
            self.assertIn(text, lines[int(num) - 1], f"line {num} should contain {text!r}")


if __name__ == "__main__":
    unittest.main()
