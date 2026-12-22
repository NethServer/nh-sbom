#
# SPDX-License-Identifier: GPL-3.0-or-later
#

"""Tests of cve-report.py. Every GitHub answer is made up."""

import contextlib
import copy
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timezone

import requests

HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"

spec = importlib.util.spec_from_file_location("cve_report", HERE.parent / "cve-report.py")
cve_report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cve_report)

API = "https://api.github.com"
NOW = datetime(2026, 4, 1, 2, 2, tzinfo=timezone.utc)
PRODUCTS = json.loads((FIXTURES / "products.json").read_text())


def advisory(**changes):
    return {**json.loads((FIXTURES / "advisory.json").read_text()), **changes}


def package(name="alpha-core", affected="<= 1.0", patched="1.1"):
    return {
        "package": {"ecosystem": "", "name": name},
        "vulnerable_version_range": affected,
        "patched_versions": patched,
    }


def issue(**changes):
    return {**json.loads((FIXTURES / "issue.json").read_text()), **changes}


def table(*rows):
    return "\n".join(["| Product and version | Status | Reason |", "|---|---|---|", *rows])


class Answer:
    def __init__(self, data=None, status=200, headers=None, next_url=None):
        self.data = data
        self.status_code = status
        self.headers = headers or {}
        self.links = {"next": {"url": next_url}} if next_url else {}

    def json(self):
        if isinstance(self.data, Exception):
            raise self.data
        return copy.deepcopy(self.data)


class FakeGitHub:
    """Stands in for requests.Session: answers by URL and records the calls."""

    def __init__(self):
        self.headers = {}
        self.calls = []
        self.answers = {}
        for name in ("alpha-core", "alpha-mail", "beta-wall", "tracker"):
            self.repo(name)

    def repo(self, name, **changes):
        full = f"example-org/{name}"
        self.set(f"/repos/{full}", {"full_name": full, "private": False, "visibility": "public", **changes})
        self.set(f"/repos/{full}/security-advisories", [])
        self.set(f"/repos/{full}/issues", [])

    def set(self, path, *answers):
        self.answers[path] = [a if isinstance(a, (Answer, Exception)) else Answer(a) for a in answers]

    def get(self, url, params=None, timeout=None):
        path = url.removeprefix(API)
        self.calls.append((path, params))
        queue = self.answers.get(path) or self.answers.get(path.lower()) or [Answer(status=404)]
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


class ReportCase(unittest.TestCase):
    def setUp(self):
        self.github = FakeGitHub()
        self.sleeps = []
        self.log = ""

    def report(self):
        client = cve_report.GitHub(self.github, sleep=self.sleeps.append)
        repositories = cve_report.read_repositories(FIXTURES / "repositories.json")
        out = io.StringIO()
        try:
            with contextlib.redirect_stderr(out):
                return cve_report.build_report(client, repositories, PRODUCTS, NOW)
        finally:
            self.log = out.getvalue()

    def entries(self):
        return self.report()["entries"]

    def advisories(self, repo, *items):
        self.github.set(f"/repos/example-org/{repo}/security-advisories", list(items))

    def issues(self, repo, *items):
        self.github.set(f"/repos/example-org/{repo}/issues", list(items))


class PrivacyTest(ReportCase):
    def test_only_published_advisories_are_kept(self):
        others = [
            advisory(ghsa_id=f"GHSA-xxxx-xxxx-{n}", state=state)
            for n, state in enumerate(["draft", "triage", "closed", "withdrawn", None, "Published"])
        ]
        self.advisories("alpha-core", *others, advisory())
        report = self.report()
        self.assertEqual([e["id"] for e in report["entries"]], ["GHSA-aaaa-bbbb-cccc"])
        self.assertNotIn("xxxx", json.dumps(report))

    def test_unpublished_advisories_are_not_mentioned_in_the_log(self):
        self.advisories("tracker", advisory(ghsa_id="GHSA-xxxx-xxxx-0001", state="draft"))
        self.report()
        self.assertEqual(self.log, "")

    def test_an_advisory_without_state_is_dropped(self):
        item = advisory()
        del item["state"]
        self.advisories("alpha-core", item)
        self.assertEqual(self.entries(), [])

    def test_private_repository_is_never_read(self):
        for changes in (
            {"private": True, "visibility": "private"},
            {"private": True, "visibility": "public"},
            {"private": False, "visibility": "internal"},
            {"private": None},
        ):
            with self.subTest(changes):
                self.github = FakeGitHub()
                self.github.repo("alpha-core", **changes)
                self.advisories("alpha-core", advisory())
                self.assertEqual(self.entries(), [])
                self.assertNotIn(
                    "/repos/example-org/alpha-core/security-advisories", [c[0] for c in self.github.calls]
                )

    def test_issues_of_a_private_repository_are_never_read(self):
        self.github.repo("tracker", private=True, visibility="private")
        self.issues("tracker", issue())
        self.assertEqual(self.entries(), [])

    def test_repository_not_found_is_skipped(self):
        self.github.set("/repos/example-org/alpha-core", Answer(status=404))
        self.advisories("beta-wall", advisory())
        self.assertEqual(len(self.entries()), 1)

    def test_skipped_repositories_are_counted_but_not_named(self):
        self.github.repo("alpha-core", private=True, visibility="private")
        self.github.set("/repos/example-org/alpha-mail", Answer(status=404))
        self.report()
        self.assertIn("2 repositories skipped", self.log)
        self.assertNotIn("alpha-", self.log)

    def test_only_expected_fields_reach_the_report(self):
        self.advisories("alpha-core", advisory())
        text = json.dumps(self.report())
        self.assertNotIn("Made-up text", text)
        self.assertNotIn("example-user", text)

    def test_links_outside_github_are_not_taken_from_an_advisory(self):
        self.advisories("alpha-core", advisory(html_url="https://github.com.example.org/x"))
        self.assertEqual(self.entries()[0]["links"], [])


class ErrorTest(ReportCase):
    def assertStops(self):
        with self.assertRaises(cve_report.GitHubError):
            self.report()

    def test_any_other_status_stops_the_report(self):
        for path in (
            "/repos/example-org/alpha-core",
            "/repos/example-org/alpha-core/security-advisories",
            "/repos/example-org/tracker/issues",
        ):
            for status in (401, 403, 410, 422, 451, 500, 503):
                with self.subTest(path=path, status=status):
                    self.github = FakeGitHub()
                    self.github.set(path, Answer(status=status))
                    self.assertStops()

    def test_network_error_stops_the_report(self):
        self.github.set("/repos/example-org/alpha-core", requests.ConnectionError("down"))
        self.assertStops()

    def test_an_answer_that_is_not_json_stops_the_report(self):
        self.github.set("/repos/example-org/alpha-core", Answer(ValueError("no JSON")))
        self.assertStops()

    def test_an_answer_that_is_not_a_list_stops_the_report(self):
        self.github.set("/repos/example-org/alpha-core/security-advisories", {"message": "odd"})
        self.assertStops()

    def test_a_missing_later_page_stops_the_report(self):
        path = "/repos/example-org/alpha-core/security-advisories"
        self.github.set(path, Answer([advisory()], next_url=f"{API}{path}?after=x"))
        self.assertStops()

    def test_no_readable_repository_stops_the_report(self):
        for name in ("alpha-core", "alpha-mail", "beta-wall", "tracker"):
            self.github.set(f"/repos/example-org/{name}", Answer(status=404))
        self.assertStops()

    def test_temporary_error_is_tried_again(self):
        path = "/repos/example-org/alpha-core"
        good = self.github.answers[path][0]
        self.github.set(path, Answer(status=502), requests.ConnectionError("down"), good)
        self.report()
        self.assertEqual(len(self.sleeps), 2)


class PaginationTest(ReportCase):
    def test_every_page_is_read(self):
        path = "/repos/example-org/alpha-core/security-advisories"
        self.github.set(path, Answer([advisory()], next_url=f"{API}{path}?after=x"))
        self.github.set(f"{path}?after=x", [advisory(ghsa_id="GHSA-aaaa-bbbb-dddd")])
        self.assertEqual(len(self.entries()), 2)

    def test_next_page_outside_the_api_is_refused(self):
        path = "/repos/example-org/alpha-core/security-advisories"
        self.github.set(path, Answer([advisory()], next_url="https://example.org/x"))
        with self.assertRaises(cve_report.GitHubError):
            self.report()


class RateLimitTest(ReportCase):
    PATH = "/repos/example-org/alpha-core"

    def limited(self, status, headers):
        good = self.github.answers[self.PATH][0]
        self.github.set(self.PATH, Answer(status=status, headers=headers), good)

    def test_waits_as_long_as_github_asks(self):
        self.limited(429, {"Retry-After": "12"})
        self.report()
        self.assertEqual(self.sleeps, [12])

    def test_waits_for_the_reset_of_the_limit(self):
        reset = int(datetime.now(timezone.utc).timestamp()) + 60
        self.limited(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset)})
        self.report()
        self.assertAlmostEqual(self.sleeps[0], 60, delta=5)

    def test_stops_when_the_wait_is_too_long(self):
        self.limited(429, {"Retry-After": "86400"})
        with self.assertRaises(cve_report.GitHubError):
            self.report()
        self.assertEqual(self.sleeps, [])


class AdvisoryTest(ReportCase):
    def test_fields_of_an_entry(self):
        self.advisories("alpha-core", advisory())
        self.assertEqual(
            self.entries(),
            [
                {
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "cve_ids": [],
                    "title": "Example flaw in the login page",
                    "severity": "medium",
                    "cvss_score": 5.3,
                    "date": "2026-03-04",
                    "products": [
                        {
                            "name": "Alpha Server",
                            "applies_to": "",
                            "component": "alpha-core",
                            "status": "fixed",
                            "affected_versions": "<= 1.2.3",
                            "fixed_versions": "1.2.4",
                            "reason": "",
                        }
                    ],
                    "action": "",
                    "links": [
                        {
                            "type": "advisory",
                            "url": "https://github.com/example-org/alpha-core/security/advisories/GHSA-aaaa-bbbb-cccc",
                        }
                    ],
                }
            ],
        )

    def test_the_cve_number_is_the_id_when_there_is_one(self):
        self.advisories("alpha-core", advisory(cve_id="CVE-2026-00002"))
        entry = self.entries()[0]
        self.assertEqual((entry["id"], entry["cve_ids"]), ("CVE-2026-00002", ["CVE-2026-00002"]))

    def test_affected_when_a_package_has_no_fixed_version(self):
        for missing in (None, "", " ", "None", "n/a", "-"):
            with self.subTest(missing):
                self.advisories(
                    "alpha-core", advisory(vulnerabilities=[package(), package("alpha-ui", patched=missing)])
                )
                products = self.entries()[0]["products"]
                self.assertEqual([p["status"] for p in products], ["fixed", "affected"])
                self.assertEqual(products[1]["fixed_versions"], "")

    def test_affected_with_a_warning_when_no_package_is_listed(self):
        self.advisories("alpha-core", advisory(vulnerabilities=[]))
        product = self.entries()[0]["products"][0]
        self.assertEqual((product["status"], product["component"]), ("affected", "alpha-core"))
        self.assertIn("GHSA-aaaa-bbbb-cccc", self.log)

    def test_missing_severity(self):
        self.advisories("alpha-core", advisory(severity=None, cvss=None, cvss_severities=None))
        entry = self.entries()[0]
        self.assertEqual((entry["severity"], entry["cvss_score"]), ("not_set", None))

    def test_cvss_4_score_is_used_when_it_is_the_only_one(self):
        scores = {"cvss_v3": {"score": None}, "cvss_v4": {"score": 8.7}}
        self.advisories("alpha-core", advisory(cvss={"score": None}, cvss_severities=scores))
        self.assertEqual(self.entries()[0]["cvss_score"], 8.7)

    def test_a_repository_listed_twice_is_read_once(self):
        self.advisories("alpha-core", advisory())
        self.assertEqual(len(self.entries()), 1)
        paths = [c[0].lower() for c in self.github.calls]
        self.assertEqual(paths.count("/repos/example-org/alpha-core/security-advisories"), 1)


class ProductTest(ReportCase):
    def names(self):
        return [p["name"] for p in self.entries()[0]["products"]]

    def test_product_from_the_group_of_the_repository(self):
        self.advisories("beta-wall", advisory())
        self.assertEqual(self.names(), ["Beta Wall"])

    def test_a_repository_can_have_its_own_product(self):
        self.advisories("alpha-mail", advisory())
        self.assertEqual(self.names(), ["Gamma Mail"])

    def test_shared_repository_uses_the_map(self):
        self.advisories("tracker", advisory(ghsa_id="GHSA-aaaa-aaaa-0001"))
        self.assertEqual(self.names(), ["Beta Wall"])
        self.assertEqual(self.log, "")

    def test_the_map_can_give_a_product_for_each_package(self):
        packages = [package("alpha-core"), package("beta-controller")]
        self.advisories("tracker", advisory(ghsa_id="GHSA-aaaa-aaaa-0002", vulnerabilities=packages))
        self.assertEqual(self.names(), ["Alpha Server", "Beta Wall"])

    def test_shared_repository_without_a_map_uses_the_default_with_a_warning(self):
        self.advisories("tracker", advisory())
        self.assertEqual(self.names(), ["Alpha Server"])
        self.assertIn("GHSA-aaaa-bbbb-cccc", self.log)

    def test_a_group_without_a_product_stops_the_report(self):
        client = cve_report.GitHub(self.github, sleep=self.sleeps.append)
        with self.assertRaises(cve_report.ConfigError):
            cve_report.build_report(client, {"example-org/x": "unknown"}, PRODUCTS, NOW)


class IssueTest(ReportCase):
    def one(self, **changes):
        self.issues("tracker", issue(**changes))
        return self.entries()[0]

    def test_fields_of_an_entry(self):
        self.assertEqual(
            self.one(),
            {
                "id": "CVE-2026-00001",
                "cve_ids": ["CVE-2026-00001"],
                "title": "example-kernel",
                "severity": "high",
                "cvss_score": 7.8,
                "date": "2026-02-03",
                "products": [
                    {
                        "name": "Alpha Server",
                        "applies_to": "on Example Linux 9",
                        "component": "example-kernel",
                        "status": "not_affected",
                        "affected_versions": "",
                        "fixed_versions": "",
                        "reason": "The usb module is not loaded",
                    },
                    {
                        "name": "Beta Wall",
                        "applies_to": "1.2",
                        "component": "example-kernel",
                        "status": "affected",
                        "affected_versions": "",
                        "fixed_versions": "",
                        "reason": "Reachable from the LAN",
                    },
                ],
                "action": "Disconnect USB disks. Wait for the next image.",
                "links": [
                    {"type": "issue", "url": "https://github.com/example-org/tracker/issues/7"},
                    {"type": "upstream", "url": "https://example.org/advisories/1"},
                ],
            },
        )
        self.assertEqual(self.log, "")

    def test_open_and_closed_issues_with_the_label_are_asked_for(self):
        self.report()
        params = dict(self.github.calls)["/repos/example-org/tracker/issues"]
        self.assertEqual((params["labels"], params["state"]), ("upstream-cve", "all"))

    def test_issue_without_the_label_is_ignored(self):
        self.issues("tracker", issue(labels=[{"name": "bug"}]))
        self.assertEqual(self.entries(), [])

    def test_pull_request_is_ignored(self):
        self.issues("tracker", issue(pull_request={"url": "x"}))
        self.assertEqual(self.entries(), [])

    def test_every_status(self):
        rows = [f"| Alpha Server {n} | {s} | why |" for n, s in enumerate(
            ["Under analysis", "Not affected", "Affected", "Fixed", " **FIXED** "])]
        entry = self.one(body=table(*rows))
        self.assertEqual(
            [p["status"] for p in entry["products"]],
            ["under_analysis", "not_affected", "affected", "fixed", "fixed"],
        )

    def test_every_cve_number_of_the_title_is_taken(self):
        body = table("| Alpha Server | Fixed | ok |")
        for title, ids, text, component in (
            ("CVE-2026-00002, CVE-2026-00001: example-lib", ["CVE-2026-00002", "CVE-2026-00001"], "example-lib", "example-lib"),
            ("cve-2026-00001 / CVE-2026-00001: example-lib", ["CVE-2026-00001"], "example-lib", "example-lib"),
            ("Flaws in example-lib (CVE-2026-00001 and CVE-2026-123456)", ["CVE-2026-00001", "CVE-2026-123456"],
             "Flaws in example-lib (CVE-2026-00001 and CVE-2026-123456)", ""),
            ("CVE-2026-00001", ["CVE-2026-00001"], "CVE-2026-00001", ""),
        ):
            with self.subTest(title):
                self.issues("tracker", issue(title=title, body=body))
                entries = self.entries()
                self.assertEqual(len(entries), 1)
                entry = entries[0]
                self.assertEqual((entry["id"], entry["cve_ids"]), (ids[0], ids))
                self.assertEqual((entry["title"], entry["products"][0]["component"]), (text, component))

    def test_closed_issue_without_a_valid_table_is_skipped_with_a_warning(self):
        for body in (None, "No table here", table(), table("| Alpha Server | Maybe | why |")):
            with self.subTest(body):
                self.issues("tracker", issue(state="closed", body=body))
                self.assertEqual(self.entries(), [])
                self.assertIn("example-org/tracker#7", self.log)
                self.assertIn("skipped", self.log)

    def test_closed_issue_with_a_table_is_kept(self):
        self.assertEqual(self.one(state="closed")["id"], "CVE-2026-00001")

    def test_missing_table_is_under_analysis_with_a_warning(self):
        for body in (None, "", "No table here", table()):
            with self.subTest(body):
                products = self.one(body=body)["products"]
                self.assertEqual([(p["name"], p["status"]) for p in products], [("Alpha Server", "under_analysis")])
                self.assertIn("example-org/tracker#7", self.log)

    def test_unknown_status_is_under_analysis_with_a_warning(self):
        products = self.one(body=table("| Alpha Server | Maybe | why |"))["products"]
        self.assertEqual(products[0]["status"], "under_analysis")
        self.assertEqual(products[0]["reason"], "why")
        self.assertIn("example-org/tracker#7", self.log)

    def test_row_with_missing_cells_is_under_analysis_with_a_warning(self):
        products = self.one(body=table("| Alpha Server |", "| Beta Wall | Fixed | ok |"))["products"]
        self.assertEqual([p["status"] for p in products], ["under_analysis", "fixed"])
        self.assertIn("example-org/tracker#7", self.log)

    def test_unknown_product_keeps_its_text_with_a_warning(self):
        products = self.one(body=table("| Delta 3 | Fixed | ok |"))["products"]
        self.assertEqual((products[0]["name"], products[0]["applies_to"]), ("Delta 3", ""))
        self.assertIn("example-org/tracker#7", self.log)

    def test_product_name_must_be_a_whole_word(self):
        products = self.one(body=table("| Alpha Server8 | Fixed | ok |"))["products"]
        self.assertEqual(products[0]["name"], "Alpha Server8")

    def test_escaped_pipe_stays_in_the_cell(self):
        products = self.one(body=table(r"| Alpha Server | Fixed | a \| b |"))["products"]
        self.assertEqual(products[0]["reason"], "a | b")

    def test_not_affected_without_a_reason_gets_a_warning(self):
        self.one(body=table("| Alpha Server | Not affected | |"))
        self.assertIn("reason", self.log)

    def test_template_comments_are_ignored(self):
        body = "// - Checked on: 2020-01-01\n" + table("// | Beta Wall | Fixed | x |", "| Alpha Server | Fixed | ok |")
        entry = self.one(body=body + "\n\n**What users should do**\n// Nothing")
        self.assertEqual(entry["date"], "2026-02-01")
        self.assertEqual(entry["action"], "")
        self.assertEqual(len(entry["products"]), 1)

    def test_bad_date_uses_the_creation_date_with_a_warning(self):
        for date in ("YYYY-MM-DD", "2026-13-01", "03/02/2026"):
            with self.subTest(date):
                body = f"- Checked on: {date}\n" + table("| Alpha Server | Fixed | ok |")
                self.assertEqual(self.one(body=body)["date"], "2026-02-01")
                self.assertIn("example-org/tracker#7", self.log)

    def test_severity(self):
        for text, expected in (
            ("Critical", ("critical", None)),
            ("Moderate", ("medium", None)),
            ("low, 3.1", ("low", 3.1)),
            ("CVSS:3.1 score 9.8, critical", ("critical", 9.8)),
            ("not published yet", ("not_set", None)),
            ("", ("not_set", None)),
        ):
            with self.subTest(text):
                entry = self.one(body=f"- Upstream severity: {text}\n" + table("| Alpha Server | Fixed | ok |"))
                self.assertEqual((entry["severity"], entry["cvss_score"]), expected)

    def test_only_https_upstream_links_are_kept(self):
        for url in ("javascript:alert(1)", "http://example.org/", "-"):
            with self.subTest(url):
                entry = self.one(body=f"- Upstream link: {url}\n" + table("| Alpha Server | Fixed | ok |"))
                self.assertEqual([link["type"] for link in entry["links"]], ["issue"])

    def test_title_without_a_cve_number_is_skipped_with_a_warning(self):
        self.issues("tracker", issue(title="Kernel flaw"))
        self.assertEqual(self.entries(), [])
        self.assertIn("example-org/tracker#7", self.log)


class MergeTest(ReportCase):
    def test_issue_and_advisory_with_the_same_cve(self):
        self.advisories("beta-wall", advisory(cve_id="CVE-2026-00001"))
        self.issues("tracker", issue())
        entries = self.entries()
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual([link["type"] for link in entry["links"]], ["advisory", "issue", "upstream"])
        self.assertEqual((entry["severity"], entry["cvss_score"]), ("medium", 5.3))
        self.assertEqual(entry["title"], "Example flaw in the login page")
        self.assertEqual(entry["action"], "Disconnect USB disks. Wait for the next image.")
        self.assertEqual(
            [(p["name"], p["status"], p["fixed_versions"]) for p in entry["products"]],
            [("Beta Wall", "fixed", "1.2.4"), ("Alpha Server", "not_affected", "")],
        )

    def test_severity_of_the_issue_fills_a_missing_one(self):
        self.advisories("beta-wall", advisory(cve_id="CVE-2026-00001", severity=None, cvss=None, cvss_severities=None))
        self.issues("tracker", issue())
        entry = self.entries()[0]
        self.assertEqual((entry["severity"], entry["cvss_score"]), ("high", 7.8))

    def test_the_same_cve_in_two_issues(self):
        self.issues("tracker", issue(body=table("| Alpha Server | Fixed | ok |")))
        self.issues("beta-wall", issue(
            html_url="https://github.com/example-org/beta-wall/issues/7", body=table("| Beta Wall | Affected | no |")))
        entries = self.entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual({p["name"] for p in entries[0]["products"]}, {"Alpha Server", "Beta Wall"})
        self.assertEqual(len(entries[0]["links"]), 2)

    def test_the_same_cve_in_two_advisories_keeps_the_worst_severity(self):
        self.advisories("alpha-core", advisory(cve_id="CVE-2026-00001"))
        self.advisories("beta-wall", advisory(
            cve_id="CVE-2026-00001", ghsa_id="GHSA-aaaa-bbbb-dddd", severity="critical", cvss={"score": 9.8},
            html_url="https://github.com/example-org/beta-wall/security/advisories/GHSA-aaaa-bbbb-dddd"))
        entries = self.entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]["severity"], entries[0]["cvss_score"]), ("critical", 9.8))
        self.assertEqual([p["name"] for p in entries[0]["products"]], ["Alpha Server", "Beta Wall"])


    def test_any_cve_number_of_an_issue_can_match_an_advisory(self):
        self.advisories("beta-wall", advisory(cve_id="CVE-2026-00001"))
        self.issues("tracker", issue(title="CVE-2026-00009, CVE-2026-00001: example-kernel"))
        entries = self.entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["id"], "CVE-2026-00001")
        self.assertEqual(entries[0]["cve_ids"], ["CVE-2026-00001", "CVE-2026-00009"])
        self.assertEqual([link["type"] for link in entries[0]["links"]], ["advisory", "issue", "upstream"])

    def test_an_issue_can_match_two_advisories(self):
        self.advisories(
            "beta-wall",
            advisory(cve_id="CVE-2026-00001"),
            advisory(cve_id="CVE-2026-00002", ghsa_id="GHSA-aaaa-bbbb-dddd"),
        )
        self.issues("tracker", issue(title="CVE-2026-00001, CVE-2026-00002, CVE-2026-00003: example-kernel"))
        entries = {e["id"]: e for e in self.entries()}
        self.assertEqual(entries["CVE-2026-00001"]["cve_ids"], ["CVE-2026-00001", "CVE-2026-00003"])
        self.assertEqual(entries["CVE-2026-00002"]["cve_ids"], ["CVE-2026-00002"])
        self.assertEqual(len(entries), 2)
        for entry in entries.values():
            self.assertEqual(len(entry["products"]), 2)
            self.assertIn("issue", [link["type"] for link in entry["links"]])

    def test_an_issue_without_a_table_adds_no_product_to_an_advisory(self):
        self.advisories("beta-wall", advisory(cve_id="CVE-2026-00001"))
        self.issues("tracker", issue(body="No table here"))
        self.assertEqual([p["name"] for p in self.entries()[0]["products"]], ["Beta Wall"])


class OutputTest(ReportCase):
    def test_newest_first_then_by_id(self):
        self.advisories(
            "alpha-core",
            advisory(ghsa_id="GHSA-b", published_at="2026-01-01T00:00:00Z"),
            advisory(ghsa_id="GHSA-a", published_at="2026-01-01T23:00:00Z"),
            advisory(ghsa_id="GHSA-c", published_at="2026-01-02T00:00:00Z"),
        )
        self.assertEqual([e["id"] for e in self.entries()], ["GHSA-c", "GHSA-a", "GHSA-b"])

    def test_header(self):
        report = self.report()
        self.assertEqual((report["schema_version"], report["generated_at"]), (1, "2026-04-01T02:02:00Z"))

    def run_main(self, output):
        args = ["--repos-file", str(FIXTURES / "repositories.json"),
                "--products-file", str(FIXTURES / "products.json"), "--output", str(output)]
        client = cve_report.GitHub(self.github, sleep=self.sleeps.append)
        with contextlib.redirect_stderr(io.StringIO()):
            return cve_report.main(args, client=client)

    def test_the_file_is_written(self):
        self.advisories("alpha-core", advisory())
        with tempfile.TemporaryDirectory() as folder:
            output = pathlib.Path(folder) / "data" / "cves.json"
            self.assertEqual(self.run_main(output), 0)
            self.assertEqual(len(json.loads(output.read_text())["entries"]), 1)
            self.assertEqual([p.name for p in output.parent.iterdir()], ["cves.json"])

    def test_an_error_leaves_the_old_file_as_it_is(self):
        self.advisories("alpha-core", advisory())
        self.github.set("/repos/example-org/tracker/issues", Answer(status=500))
        with tempfile.TemporaryDirectory() as folder:
            output = pathlib.Path(folder) / "cves.json"
            output.write_text("old")
            self.assertEqual(self.run_main(output), 1)
            self.assertEqual(output.read_text(), "old")
            self.assertEqual([p.name for p in output.parent.iterdir()], ["cves.json"])


class RealConfigurationTest(unittest.TestCase):
    """The files used every night are consistent."""

    def test_every_repository_and_advisory_has_a_product(self):
        folder = HERE.parent
        repositories = cve_report.read_repositories(folder / "sbom-repositories.json")
        config = cve_report.read_products(folder / "cve-products.json")
        products = cve_report.Products(repositories, config)
        for name in products.sources:
            self.assertTrue(products.of_repository(name), name)


if __name__ == "__main__":
    unittest.main()
