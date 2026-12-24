import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import collect
import knowledge_normalize as kn
import knowledge_versions as kv

CHECK = kn.claim_check()
ORG = "0" * 8 + "-0000-4000-8000-" + "0" * 12
CPE = "cpe:2.3:a:{}:*:*:*:*:*:*:*:*"


def convert(source, ident, raw, function, *args):
    """레코드 하나를 바꾸고 모든 주장이 스키마에 맞는지 확인한다."""
    record = kn.Record(source, ident)
    record.result = function(record, raw, *args)
    for claim in record.claims:
        assert CHECK(claim) is None, (CHECK(claim), claim)
    return record


def cve(ident="CVE-2026-1000", state="PUBLISHED", adp=(), meta=None, **cna):
    box = lambda name, more: {"providerMetadata": {"orgId": ORG, "shortName": name, "dateUpdated": "2026-01-01T00:00:00"}, **more}
    data = {"cveMetadata": {"cveId": ident, "state": state, "datePublished": "2026-01-02T03:04:05.678Z", **(meta or {})},
            "containers": {"cna": box("vendor", cna), "adp": [box(*item) for item in adp]}}
    return convert("cvelist", ident, json.dumps(data).encode(), kn.cve)


def pick(record, predicate, field="value"):
    return [claim[field] for claim in record.claims if claim["predicate"] == predicate]


def verdict(claim, purl, version):
    target = kv.component(f"{purl}@{version}")
    return kv.verdict(claim | {"object": f"purl:{purl}"}, target)


class JsonTest(unittest.TestCase):
    def test_numbers(self):
        data = kn.loads('{"b": 5.0, "a": [7.80, 10, 1.5], "한": "\\u0041\\n"}')
        self.assertEqual(kn.dumps(data), '{"a":[7.8,10,1.5],"b":5,"한":"A\\n"}')
        self.assertEqual([kn.number_text(x) for x in [data["b"], *data["a"]]], ["5.0", "7.80", "10", "1.5"])

    def test_moment(self):
        for given, want in {"2026-01-02": "2026-01-02", "2026-01-02T03:04:05.678Z": "2026-01-02T03:04:05Z", None: None,
                            "2026-01-02T03:04:05": "2026-01-02T03:04:05Z", "2026-01-02T03:04:05+09:00": "2026-01-01T18:04:05Z"}.items():
            self.assertEqual(kn.moment(given), want)
        self.assertRaises(ValueError, kn.moment, "2026-13-02")

    def test_schema_compiler(self):
        self.assertRaises(ValueError, kn.compile_schema, {"maxLength": 3}, {})
        check = kn.compile_schema({"$defs": {"n": {"type": "integer", "minimum": 1}}, "type": "object", "required": ["a"],
                                   "additionalProperties": False, "properties": {"a": {"$ref": "#/$defs/n"}, "b": {
                                       "type": "array", "uniqueItems": True, "minItems": 1, "items": {"enum": ["x", "y"]}}},
                                   "if": {"properties": {"a": {"const": 2}}}, "then": {"required": ["b"]}},
                                  {"$defs": {"n": {"type": "integer", "minimum": 1}}})
        for value in ({"a": 1}, {"a": 2, "b": ["x"]}, {"a": 1, "b": ["x", "y"]}):
            self.assertIsNone(check(value), value)
        for value in (1, {}, {"a": 0}, {"a": True}, {"a": 1.5}, {"a": 2}, {"a": 1, "c": 1}, {"a": 1, "b": []}, {"a": 1, "b": ["x", "x"]},
                      {"a": 1, "b": ["z"]}):
            self.assertIsNotNone(check(value), value)
        check = kn.compile_schema({"oneOf": [{"const": 1}, {"type": "integer"}, {"type": "string", "minLength": 1}]}, {})
        self.assertEqual([check(value) is None for value in (2, 1, "a", "", True)], [True, False, True, False, False])
        check = kn.compile_schema({"if": {"const": 1}, "then": {"type": "integer"}, "else": {"type": "string"}}, {})
        self.assertEqual([check(value) is None for value in (1, "a", 2, True)], [True, True, False, False])


class CveTest(unittest.TestCase):
    def interval(self, **item):
        return kn.cve_interval({"status": "affected"} | item, "/x")

    def test_intervals(self):
        shape = lambda x: (x.get("start"), x.get("upper"), x.get("upperKind"), x["parseStatus"])
        for item, want, rules in [
            ({"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver"}, ("1.0.0", "2.0.0", "lessThan", "ok"), []),
            ({"version": "0", "lessThan": "2.0.0", "versionType": "semver"}, (None, "2.0.0", "lessThan", "ok"), ["CVE-0"]),
            ({"version": "0", "lessThanOrEqual": "*", "versionType": "semver"}, (None, None, "none", "ok"), ["CVE-0", "CVE-STAR"]),
            ({"version": "1.0.0", "lessThanOrEqual": "1.4.*", "versionType": "semver"}, ("1.0.0", "1.5.0-0", "lessThan", "ok"), ["CVE-WILD"]),
            ({"version": "1.0", "lessThanOrEqual": "1.4.*", "versionType": "python"}, ("1.0", "1.4.*", "lessThanOrEqual", "wildcard"), []),
            ({"version": "1.0.0", "lessThan": "1.4.*", "versionType": "semver"}, ("1.0.0", "1.4.*", "lessThan", "wildcard"), []),
            ({"version": "6.5", "lessThan": "6.6.0", "versionType": "semver"}, ("6.5", "6.6.0", "lessThan", "version_syntax"), []),
            ({"version": "2.0.0", "lessThan": "1.0.0", "versionType": "semver"}, ("2.0.0", "1.0.0", "lessThan", "sort_failed"), []),
            ({"version": "2.0.0", "lessThan": "2.0.0", "versionType": "semver"}, ("2.0.0", "2.0.0", "lessThan", "sort_failed"), []),
            ({"version": "2.0.0", "lessThanOrEqual": "2.0.0", "versionType": "semver"}, ("2.0.0", "2.0.0", "lessThanOrEqual", "ok"), []),
            ({"version": "1.0", "lessThan": "2.0", "versionType": "custom"}, ("1.0", "2.0", "lessThan", "scheme_unknown"), []),
            ({"version": "1.0", "lessThan": "2.0"}, ("1.0", "2.0", "lessThan", "missing_version_type"), []),
            ({"version": "abc", "lessThan": "def", "versionType": "git"}, ("abc", "def", "lessThan", "skipped_git"), []),
            ({"version": "1.0.0", "versionType": "semver"}, (None, None, None, "ok"), []),
        ]:
            x, used = self.interval(**item)
            self.assertEqual((shape(x), used), (want, rules), item)
        self.assertRaises(collect.Fail, self.interval, version="1", lessThan="2", lessThanOrEqual="3")

    def test_changes_are_sorted_by_version(self):
        item = {"version": "1.0.0", "lessThan": "3.0.0", "versionType": "semver"}
        a, b = {"at": "1.10.0", "status": "affected"}, {"at": "1.9.0", "status": "unaffected"}
        self.assertEqual(self.interval(**item, changes=[a, b])[0]["changes"], [b, a])
        self.assertEqual(self.interval(**item, changes=[a, b])[0]["changes"], self.interval(**item, changes=[b, a])[0]["changes"])

    def test_closure(self):
        semver = {"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}
        git = lambda status: {"version": "a", "lessThan": "b", "versionType": "git", "status": status}
        for item, want in [
            ({"versions": [semver], "defaultStatus": "unaffected"}, ("unaffected", True)),
            ({"versions": [semver]}, ("unknown", True)),
            ({"versions": [semver, git("affected")], "defaultStatus": "unaffected"}, ("unaffected", False)),
            ({"versions": [semver, git("unaffected")], "defaultStatus": "unaffected"}, ("unaffected", True)),
            ({"versions": [git("unaffected")], "defaultStatus": "unaffected"}, ("unaffected", False)),
            ({"versions": [semver, semver | {"version": "x"}], "defaultStatus": "unaffected"}, ("unaffected", False)),
            ({"versions": [semver], "defaultStatus": "unaffected", "platforms": ["Windows"]}, ("unaffected", False)),
            ({"defaultStatus": "unaffected"}, ("unaffected", False)),
        ]:
            value, = pick(cve(affected=[{"vendor": "v", "product": "p"} | item]), "product_status")
            self.assertEqual((value["closure"], value["closureAllowed"]), want, item)
        value, = pick(cve(affected=[{"product": "p", "defaultStatus": "affected"}]), "product_status")
        self.assertEqual((value["unbounded"], value["intervals"][0]["kind"]), (True, "all"))

    def test_product(self):
        a, b, wild = CPE.format("V:Prod"), CPE.format("v:other"), CPE.format("v:*")
        for item, target, named in [
            ({"packageURL": "pkg:npm/%40a/b@1"}, "purl:pkg:npm/%40a/b", False), ({"product": "P"}, None, True),
            ({"product": "P", "cpes": [a, a]}, "cpe:2.3:a:v:prod", False), ({"product": "P", "cpes": [a, b]}, None, True),
            ({"product": "P", "cpes": [a, wild]}, None, True), ({"product": "P", "cpes": ["cpe:/a:v:prod"]}, None, True),
            ({"product": "P", "cpes": []}, None, True)]:
            record = cve(affected=[{"vendor": "V", **item}])
            self.assertEqual((pick(record, "product_status", "object"), record.names), ([target], {("p", "v")} if named else set()), item)
            self.assertEqual("extra" in pick(record, "product_status")[0], bool(item.get("cpes")), item)
        record = cve(affected=[{"packageURL": "npm/a"}])
        self.assertEqual([lint[5]["message"] for lint in record.lints], ["npm/a"])
        self.assertEqual((pick(record, "product_status", "object"), pick(record, "product_status")[0]["product"]), ([None], None))

    def test_rejected(self):
        record = cve(state="REJECTED", meta={"dateRejected": "2026-02-01T00:00:00Z"}, replacedBy=["CVE-2026-1001"],
                     rejectedReasons=[{"lang": "en", "value": "duplicate"}])
        self.assertEqual((record.state, pick(record, "withdrawn"), pick(record, "replacedBy", "object")),
                         ("rejected", [{"at": "2026-02-01T00:00:00Z", "reason": "duplicate"}], ["vuln:CVE-2026-1001"]))

    def test_links(self):
        """같은 주소와 표시는 한 주장. CVE Program 컨테이너의 사본은 다른 컨테이너에 없는 표시가 있을 때만."""
        link = lambda n, *tags: {"url": f"https://example.com/{n}", "tags": list(tags)}
        record = cve(references=[link(1, "patch"), link(1, "patch"), link(2, "third-party-advisory"), {"url": "https://example.com/3"}],
                     adp=[("CVE", {"references": [link(1, "patch", "x_transferred"), link(4, "vendor-advisory", "x_transferred")]})])
        found = [(c["value"], c["locator"], c["asserter"][:3]) for c in record.claims]
        self.assertEqual(found, [
            ({"url": "https://example.com/1", "tags": ["patch"]}, ["/containers/cna/references/0", "/containers/cna/references/1"], "cna"),
            ({"url": "https://example.com/4", "tags": ["vendor-advisory", "x_transferred"]}, ["/containers/adp/0/references/1"], "adp")])
        tags = ["patch", *"zyxwvutsrqponm"]
        self.assertEqual(pick(cve(references=[link(1, *tags)]), "hasReference")[0]["tags"], sorted(tags))

    def test_other_claims(self):
        record = cve(metrics=[{"format": "CVSS", "cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": 5.0,
                                                              "baseSeverity": "MEDIUM"}},
                              {"other": {"type": "ssvc", "content": {"x": 1}}}, {"other": {"type": "kev", "content": {}}},
                              {"other": {"type": "Red Hat severity", "content": {"value": "Low"}}}],
                     problemTypes=[{"descriptions": [{"cweId": "CWE-79", "description": "x"}, {"description": "y"}]}],
                     impacts=[{"capecId": "CAPEC-63"}], tags=["disputed"])
        self.assertEqual([v["kind"] for v in pick(record, "hasAssessment")], ["cvss", "ssvc", "vendor_rating"])
        self.assertEqual(pick(record, "hasAssessment")[0]["baseScore"], "5.0")
        self.assertEqual([pick(record, name, "object") for name in ("hasWeakness", "hasAttackPattern")], [["cwe:CWE-79"], ["capec:CAPEC-63"]])
        self.assertEqual(pick(record, "hasTag"), [{"tag": "disputed"}])

    def test_content_ignores_update_times(self):
        digests = {kn.digest(cve(meta={"dateUpdated": day}, title=title).content) for day in ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
                   for title in ("a",)}
        self.assertEqual(len(digests), 1)
        self.assertNotIn(kn.digest(cve(title="b").content), digests)


class NvdTest(unittest.TestCase):
    def nvd(self, **item):
        return convert("nvd", "CVE-2026-1000", {"id": "CVE-2026-1000", "published": "2026-01-02T03:04:05.678", "vulnStatus": "Analyzed",
                                                "lastModified": "2026-01-03T00:00:00.000", **item}, kn.nvd)

    def test_cpe(self):
        match = lambda name, vulnerable=True, **more: {"vulnerable": vulnerable, "criteria": name, **more}
        config = lambda *nodes, **more: {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(node)} for node in nodes], **more}
        exact = "cpe:2.3:a:v:p:1.0:{}:*:*:*:{}:*:*".format
        record = self.nvd(configurations=[
            config([match(CPE.format("v:p"), versionStartExcluding="1.0", versionEndIncluding="2.0")]),
            config([match(exact("rc1", "wordpress"))], [match("cpe:2.3:o:v:os:-:*:*:*:*:*:*:*", False)], operator="AND"),
            config([match(CPE.format(r"V:P\:Q")), match(CPE.format("v:-")), match(CPE.format("v:*"))]),
            config([match(CPE.format("v:p"), False)]),
            config([match(CPE.format("v:q")), match(CPE.format("v:r"), False)]),
            config([match(CPE.format("v:s"), False)], operator="AND")])
        got = [(c["object"], c["value"]["intervals"][0]) for c in record.claims]
        pull = lambda x: {k: v for k, v in x.items() if k not in ("raw", "from", "scheme")}
        self.assertEqual([(target, pull(x)) for target, x in got], [
            ("cpe:2.3:a:v:p", {"status": "affected", "kind": "range", "parseStatus": "ok", "start": "1.0", "startInclusive": False,
                               "upper": "2.0", "upperKind": "lessThanOrEqual"}),
            ("cpe:2.3:a:v:p", {"status": "affected", "kind": "exact", "parseStatus": "ok", "version": "1.0:rc1"}),
            (r"cpe:2.3:a:v:p\:q", {"status": "affected", "kind": "all", "parseStatus": "ok"}),
            ("cpe:2.3:a:v:-", {"status": "affected", "kind": "all", "parseStatus": "ok"}),
            (None, {"status": "affected", "kind": "all", "parseStatus": "ok"}),
            ("cpe:2.3:a:v:p", {"status": "unknown", "kind": "all", "parseStatus": "ok"}),
            ("cpe:2.3:a:v:q", {"status": "affected", "kind": "all", "parseStatus": "ok"}),
            ("cpe:2.3:a:v:r", {"status": "unknown", "kind": "all", "parseStatus": "ok"}),
            ("cpe:2.3:a:v:s", {"status": "unknown", "kind": "all", "parseStatus": "ok"})])
        second = record.claims[1]["value"]
        self.assertEqual((second["condition"], second["platforms"]), ({"ref": "/configurations/1"}, ["target_sw=wordpress"]))
        self.assertEqual(list(record.conditions), ["/configurations/1", "/configurations/5"])
        self.assertEqual([lint[5]["rule"] for lint in record.lints], ["CPE-FORM"])
        self.assertTrue(all(c["value"]["closure"] == "unknown" and not c["value"]["closureAllowed"] for c in record.claims))
        self.assertEqual(record.claims[0]["value"]["unit"], record.claims[1]["value"]["unit"])

    def test_only_nist_values(self):
        cvss = lambda source, score: {"source": source, "type": "Primary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N",
                                                                                       "baseScore": score}}
        weakness = lambda source, *names: {"source": source, "type": "Primary", "description": [{"lang": "en", "value": x} for x in names]}
        record = self.nvd(metrics={"cvssMetricV31": [cvss("cna@example.com", 9.8), cvss("nvd@nist.gov", 7.0)]},
                          weaknesses=[weakness("cna@example.com", "CWE-1"), weakness("nvd@nist.gov", "CWE-79", "NVD-CWE-noinfo")])
        self.assertEqual([v["baseScore"] for v in pick(record, "hasAssessment")], ["7.0"])
        self.assertEqual(pick(record, "hasWeakness", "object"), ["cwe:CWE-79"])

    def test_rejected(self):
        a, b = self.nvd(vulnStatus="Rejected"), self.nvd(vulnStatus="Rejected", lastModified="2026-01-04T00:00:00.000")
        self.assertEqual((a.state, a.claims, a.content == b.content, a.updated == b.updated), ("rejected", [], True, False))


class OsvTest(unittest.TestCase):
    ID = "GHSA-2222-3333-4444"

    def osv(self, source="ghsa", ident=ID, who="github", **more):
        return convert(source, ident, json.dumps({"id": ident, "modified": "2026-01-01T00:00:00Z", **more}).encode(), kn.osv, who)

    def package(self, ecosystem, name, *ranges, **more):
        return {"package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": [{k: v} for k, v in events]} for events in ranges], **more}

    def test_intervals(self):
        for events, want in [
            ([("introduced", "0"), ("fixed", "1.2")], [(None, "1.2", "fixed", "ok")]),
            ([("fixed", "1.2"), ("introduced", "2.0"), ("introduced", "1.0"), ("last_affected", "2.3")],
             [("1.0", "1.2", "fixed", "ok"), ("2.0", "2.3", "last_affected", "ok")]),
            ([("introduced", "1.0")], [("1.0", None, "none", "ok")]),
            ([("introduced", "0"), ("introduced", "1.0"), ("fixed", "2.0")], [(None, "2.0", "fixed", "ok")]),
            ([("introduced", "0.0.14"), ("fixed", "0.0.13")], [(None, None, "none", "sort_failed")]),
            ([("introduced", "1.0"), ("fixed", "1.0")], [("1.0", "1.0", "fixed", "sort_failed")]),
            ([("introduced", "0"), ("limit", "3.0")], [(None, None, "none", "limit_event")]),
            ([("introduced", "0"), ("fixed", "x y")], [(None, "x y", "fixed", "version_syntax")])]:
            value, = pick(self.osv(affected=[self.package("PyPI", "A_b", events)]), "product_status")
            self.assertEqual([(x["start"], x["upper"], x["upperKind"], x["parseStatus"]) for x in value["intervals"]], want, events)
            self.assertEqual(value["closureAllowed"], want[0][3] == "ok", events)

    def test_zero_is_special_only_as_a_start(self):
        value, = pick(self.osv(affected=[self.package("npm", "a", [("introduced", "0"), ("fixed", "0")])]), "product_status")
        self.assertEqual(value["intervals"][0]["parseStatus"], "version_syntax")

    def test_package_is_one_unit(self):
        """log4j처럼 같은 패키지가 여러 원소로 나뉘어 있으면 하나로 묶는다."""
        a = self.package("Maven", "org.x:y", [("introduced", "2.13.0"), ("fixed", "2.15.0")])
        b = self.package("Maven", "org.x:y", [("introduced", "2.0"), ("fixed", "2.12.2")], versions=["1.0-odd"],
                         database_specific={"last_known_affected_version_range": "<= 2.12.1"})
        c = self.package("Maven", "org.x:y", [("introduced", "3.0")], database_specific={"last_known_affected_version_range": "<= 3.1"})
        record = self.osv(affected=[a, self.package("Hex", "z", [("introduced", "0")]), b, c])
        claim, other = (c for c in record.claims if c["predicate"] == "product_status")
        self.assertEqual((claim["object"], claim["locator"]), ("purl:pkg:maven/org.x/y", ["/affected/0", "/affected/2", "/affected/3"]))
        self.assertEqual(claim["value"]["extra"], {"last_known_affected_version_range": ["<= 3.1"]})
        for version, want in {"2.14.0": "affected", "2.12.2": "unaffected", "1.0-odd": "affected", "4.0": "affected"}.items():
            self.assertEqual(verdict(claim, "pkg:maven/org.x/y", version).result, want, version)
        self.assertEqual((other["object"], other["value"]["product"], record.names), (None, {"name": "z"}, {("z", "")}))
        self.assertEqual(pick(record, "fixed_in"), [
            {"unit": claim["value"]["unit"], "product": claim["value"]["product"], "version": v, "raw": v} for v in ("2.15.0", "2.12.2")])

    def test_products(self):
        for ecosystem, name, target, shown in [
            ("npm", "@a/b", "pkg:npm/%40a/b", None), ("NuGet", "A.B", "pkg:nuget/a.b", "pkg:nuget/A.B"), ("PyPI", "A_b", "pkg:pypi/a-b", None),
            ("Go", "github.com/A/b", "pkg:golang/github.com/A/b", None), ("Packagist", "A/B", "pkg:composer/a/b", None),
            ("crates.io", "a_b", "pkg:cargo/a_b", None), ("RubyGems", "a", "pkg:gem/a", None)]:
            got, product, scheme = kn.osv_product(ecosystem, name)
            self.assertEqual((got, product), (f"purl:{target}", {"purl": shown or target}))
            self.assertIsNotNone(kv.parse(scheme, "1.2.3"))

    def test_several_cves_make_an_advisory(self):
        record = self.osv(aliases=["CVE-2026-1", "CVE-2026-1000", "CVE-2026-1001"], related=["CVE-2026-1002"], withdrawn="2026-01-02T00:00:00Z",
                          severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}],
                          database_specific={"severity": "HIGH", "cwe_ids": ["CWE-79"]})
        self.assertEqual((record.subject, record.state), (f"adv:{self.ID}", "withdrawn"))
        self.assertEqual(pick(record, "describes", "object"), ["vuln:CVE-2026-1000", "vuln:CVE-2026-1001"])
        self.assertIn((self.ID, "CVE-2026-1002", "related"), record.aliases)
        self.assertEqual([v["kind"] for v in pick(record, "hasAssessment")], ["cvss", "vendor_rating"])
        self.assertEqual(self.osv(aliases=["CVE-2026-1000"]).subject, f"vuln:{self.ID}")

    def test_go_custom_ranges(self):
        item = self.package("Go", "example.com/x", [("introduced", "0")], ecosystem_specific={"custom_ranges": [{"type": "ECOSYSTEM"}]})
        value, = pick(self.osv("go", "GO-2026-0001", "go-security", affected=[item]), "product_status")
        self.assertEqual([x["parseStatus"] for x in value["intervals"]], ["ok", "custom_ranges"])
        self.assertFalse(value["closureAllowed"])


class RustsecTest(unittest.TestCase):
    def test_requirements(self):
        for text, want in {
            ">=1.2": ("1.2.0", True, None, "none"), ">1.2.3": ("1.2.3", False, None, "none"), "<1.2.3": (None, None, "1.2.3", "lessThan"),
            "<=1.2.3": (None, None, "1.2.3", "lessThanOrEqual"), "=1.2.3": ("1.2.3", True, "1.2.3", "lessThanOrEqual"),
            "1.2.3": ("1.2.3", True, "2.0.0", "lessThan"), "^0.2.3": ("0.2.3", True, "0.3.0", "lessThan"),
            "^ 0.0.3": ("0.0.3", True, "0.0.4", "lessThan"), "0.0.0": ("0.0.0", True, "0.0.1", "lessThan"),
            ">=1.2.3-rc.1, <1.3": ("1.2.3-rc.1", True, "1.3.0", "lessThan"), "<1.3.0,>=1.2.3": ("1.2.3", True, "1.3.0", "lessThan"),
            ">1.2": None, "=1.2": None, "~1.2.3": None, "*": None, ">=1.0.0,>=2.0.0": None, "": None}.items():
            got = kn.cargo_range(text)
            self.assertEqual(got and tuple(got.values()), want, text)

    def advisory(self, extra="", versions="", ident="RUSTSEC-2026-0001"):
        text = f'```toml\n[advisory]\nid = "{ident}"\npackage = "x"\ndate = "2026-01-02"\n{extra}\n[versions]\n{versions}\n```\n\n# Title\n\nbody'
        return convert("rustsec", ident, text.encode(), kn.rustsec)

    def test_advisory(self):
        record = self.advisory('aliases = ["CVE-2026-1000"]\nlicense = "CC-BY-4.0"', 'patched = [">=1.2.3", ">2.0.0"]\nunaffected = ["<1.0.0"]')
        self.assertEqual((record.label, record.license, record.published), ("Title", "CC-BY-4.0", "2026-01-02"))
        self.assertEqual([v["version"] for v in pick(record, "fixed_in")], ["1.2.3", None])
        claim, = (c for c in record.claims if c["predicate"] == "product_status")
        for version, want in {"0.9.0": "unaffected", "1.0.0": "affected", "1.2.3": "unaffected"}.items():
            self.assertEqual(verdict(claim, "pkg:cargo/x", version).result, want, version)
        self.assertTrue(pick(self.advisory(), "product_status")[0]["unbounded"])
        self.assertIsNone(self.advisory('license = "CC0-1.0"').license)

    def test_informational_and_tool_ids(self):
        record = self.advisory('informational = "unmaintained"')
        self.assertEqual([c["predicate"] for c in record.claims], ["informational"])
        self.assertEqual(self.advisory(ident="CVE-2019-16760").subject, "vuln:CVE-2019-16760")


class DistroTest(unittest.TestCase):
    def debian(self, version, title="CVE-2026-1000 x", kind="vulnerability", name="x"):
        ident = title.partition(" ")[0]
        node = ET.fromstring(f"""<definition class="{kind}"><metadata><title>{title}</title><reference ref_id="CVE-2026-1000"/>
            <reference ref_id="CVE-2026-1000"/><debian><date>2026-01-02</date></debian><description> about </description></metadata>
            <criteria><criterion comment="Debian 12 is installed"/><criterion comment="{name} DPKG is earlier than {version}"/></criteria>
            </definition>""")
        return convert("debian", f"bookworm/{ident}/{title.partition(' ')[2]}", [node], kn.debian, "12")

    def test_debian(self):
        for version, status, upper, closure, fixed in [
            ("1:2.0-1", "affected", "1:2.0-1", "unaffected", ["1:2.0-1"]), ("0", "unknown", None, "unknown", []),
            ("1:2.0+dfsg-", "affected", "1:2.0+dfsg-", "unknown", ["1:2.0+dfsg-"])]:
            record = self.debian(version)
            value, = pick(record, "product_status")
            self.assertEqual((value["intervals"][0]["status"], value["intervals"][0].get("upper"), value["closure"],
                              [v["version"] for v in pick(record, "fixed_in")]), (status, upper, closure, fixed))
            self.assertEqual(value["closureAllowed"], closure == "unaffected")
        record = self.debian("2.0-1", "DSA-1-1 x", "patch", "y")
        self.assertEqual((record.subject, record.label, record.published), ("adv:DSA-1-1", "DSA-1-1 x (about)", "2026-01-02"))
        self.assertEqual(pick(record, "describes", "object"), ["vuln:CVE-2026-1000"])
        self.assertEqual(pick(record, "product_status", "object"), ["purl:pkg:deb/debian/y?arch=source&distro=debian-12"])
        self.assertEqual([lint[5]["rule"] for lint in record.lints], ["OVAL-TITLE"])

    def test_alpine(self):
        ident = "CVE-2026-1000"
        for secfixes, want, closure in [
            ({"1.0-r1": [ident]}, [("affected", None, "1.0-r1", "ok")], "unaffected"),
            ({"0": [ident]}, [("unaffected", None, None, "ok")], "unknown"),
            ({"1.0-r1": [ident], "0": [ident]}, [("unknown", None, "1.0-r1", "ok")], "unaffected"),
            ({"1.10-r0": [ident], "1.9-r0": [f"{ident} CVE-2026-1001"]},
             [("affected", None, "1.9-r0", "ok"), ("unknown", "1.9-r0", "1.10-r0", "ok")], "unaffected"),
            ({"1.0-r1": [ident], "bad!": [ident]}, [("affected", None, None, "version_syntax"), ("affected", None, "1.0-r1", "ok")], "unknown"),
            ({"0": [ident], "bad!": [ident]}, [("affected", None, None, "version_syntax"), ("unknown", None, None, "ok")], "unknown")]:
            record = convert("alpine", "v3.22/main/x", {"pkg": {"name": "x", "secfixes": secfixes | {"5": ["XSA-1"]}}}, kn.alpine, "3.22")
            value = next(c["value"] for c in record.claims if c["subject"] == f"vuln:{ident}")
            self.assertEqual([(x["status"], x.get("start"), x.get("upper"), x["parseStatus"]) for x in value["intervals"]], want, secfixes)
            self.assertEqual((value["closure"], value["closureAllowed"]), (closure, closure == "unaffected"), secfixes)
            fixed = {c["value"]["version"] for c in record.claims if c["predicate"] == "fixed_in" and c["subject"] == f"vuln:{ident}"}
            self.assertEqual(fixed, set(secfixes) - {"0"})
            self.assertEqual(record.excluded["CVE 번호가 없는 항목"], 1)


def table(*rows, head=True):
    return "<table>" + "".join("<tr>" + "".join(f"<td{' ' + x[1] if isinstance(x, tuple) else ''}>{x[0] if isinstance(x, tuple) else x}</td>"
                                                for x in row) + "</tr>" for row in rows) + "</table>"


class KisaTest(unittest.TestCase):
    """실제 공지는 저장소에 둘 수 없으므로 같은 모양의 HTML을 만들어 시험한다."""

    def kisa(self, *body, title="예시 제품 보안 업데이트 권고", **post):
        page = '<div class="content_html">' + "".join(body) + "</div>"
        page = f"<h2>x</h2>{page}\n<!-- SNS 공유 -->"
        post = {"title": title, "date": "2026-01-02", "state": "present", "contentHash": "0" * 64, "originals": [{"sha256": "0" * 64}]} | post
        return convert("kisa", "B0000133/1", page.encode(), kn.kisa, post, "https://www.boho.or.kr/{board}/{nttId}")

    def row(self, record, predicate="fixed_in"):
        return [(c["value"]["product"] and c["value"]["product"]["name"], c["locator"][0][-5:],
                 c["value"].get("version") if predicate == "fixed_in" else c["value"]["intervals"][0].get("upper"),
                 c["derivation"].rpartition("+")[2]) for c in record.claims if c["predicate"] == predicate]

    def test_merged_cells(self):
        record = self.kisa(table(["제품명", "취약점이 해결된 버전", "영향받지 않는 버전"], ["A", ("1.0 이상", 'rowspan="2"'), "9"], ["B", "9"]))
        self.assertEqual(self.row(record), [("A", "r2/c2", "1.0", "K7"), ("B", "r2/c2", "1.0", "K7")])
        record = self.kisa(table(["제품", "영향받는 버전"], [("A", 'rowspan="3"'), "1.0 이하"], ["2.0 미만"], ["모든 버전"]))
        self.assertEqual(self.row(record, "product_status"), [("A", "r2/c2", "1.0", "K1"), ("A", "r3/c1", "2.0", "K2"),
                                                              ("A", "r4/c1", None, "parsed:KISA-GRID")])

    def test_rowspan_zero_reaches_the_last_row(self):
        record = self.kisa(table(["제품", "해결 버전"], ["A", ("1.0", 'rowspan="0"')], ["B"], ["C"]))
        self.assertEqual([x[0] for x in self.row(record)], ["A", "B", "C"])

    def test_cells(self):
        for text, want in {"1.6.3이하": ("K1", None, "1.6.3", "lessThanOrEqual"), "3.2 버전 이하": ("K1", None, "3.2", "lessThanOrEqual"),
                           "1.0 이상 2.0 미만": ("K8", "1.0", "2.0", "lessThan"), "1.0 ~ 2.0": ("K5", "1.0", "2.0", "lessThanOrEqual"),
                           "1.0 및 이전 버전": ("K1", None, "1.0", "lessThanOrEqual"), "1.0 이상": None, "1.0 이전": None, "1.0~": None,
                           "모든 버전": None, "1.x 이하": None, "A 1.0 이하": None, "1.0 이하, 2.0 이하": None}.items():
            claim, = (c for c in self.kisa(table(["제품", "영향 버전"], ["A", text])).claims if c["predicate"] == "product_status")
            x = claim["value"]["intervals"][0]
            got = (claim["derivation"].rpartition("+")[2], x["start"], x["upper"], x["upperKind"]) if x["parseStatus"] == "ok" else None
            self.assertEqual((got, x["raw"], claim["value"]["closureAllowed"]), (want, text, False))
        for text, want in {"11.0.30 이상": "11.0.30", "v2.1": "v2.1", "16.1.3 이후": None, "1.0 미만": None, "1.0, 2.0": None}.items():
            self.assertEqual(pick(self.kisa(table(["제품", "해결 버전"], ["A", text])), "fixed_in")[0]["version"], want, text)

    def test_cve_column(self):
        record = self.kisa(table(["취약점", "CVE ID", "제품", "해결 버전", "동작환경"],
                                 ["설명", "CVE-2026-1000, CVE-2026-1001", "A", "1.0", "Windows"], ["설명", "추후 공개", "B", "2.0", ""]),
                           "<p>cve-2026-1002</p>")
        self.assertEqual([(c["subject"], c["value"]["version"]) for c in record.claims if c["predicate"] == "fixed_in"],
                         [("vuln:CVE-2026-1000", "1.0"), ("vuln:CVE-2026-1001", "1.0"), ("adv:KISA-B0000133-1", "2.0")])
        self.assertEqual(pick(record, "describes", "object"), ["vuln:CVE-2026-1000", "vuln:CVE-2026-1001"])
        self.assertEqual(pick(record, "mentions", "object"), ["vuln:CVE-2026-1002"])

    def test_context(self):
        value, = pick(self.kisa(table(["제품", "영향 버전", "동작환경"], ["A", "1.0 이하", "Windows"])), "product_status")
        self.assertEqual(value["context"], [{"header": "동작환경", "text": "Windows"}])

    def test_refused_tables(self):
        """해석하지 않는 표는 이유를 남기고, 공지는 그대로 남는다."""
        good = ["A", "1.0"]
        for rows, count in [
            ([[("제품", 'colspan="2"')], good], 1), ([["제품", "해결 버전"], ["제품명", "버전"], good], 1), ([["제품", "해결 버전"], ["A"]], 1),
            ([["제품", "비고", "해결 버전"], ["A", ("x", 'rowspan="2"'), "1"], [("B", 'colspan="2"'), "2"]], 1),
            ([["해결 버전", "패치 버전"], good], 1), ([["제품", "해결 버전"], ["A", ""]], 1), ([["제품", "비고"], good], 0), ([["제품", "해결 버전"]], 0)]:
            record = self.kisa(table(*rows))
            self.assertEqual((len(record.lints), pick(record, "fixed_in"), len(pick(record, "hasNotice"))), (count, [], 1), rows)

    def test_layout_table(self):
        inner = table(["제품", "해결 버전"], ["A", "1.0"])
        self.assertEqual(self.row(self.kisa(table([inner]))), [("A", "r2/c2", "1.0", "K6")])
        self.assertIn("table[2]", self.kisa(table([inner])).claims[1]["locator"][0])
        record = self.kisa(table(["제품", "해결 버전"], ["B", inner]))
        self.assertEqual((self.row(record), record.lints), ([("A", "r2/c2", "1.0", "K6")], []))

    def test_version_column_without_a_role(self):
        """영향인지 해결인지 적히지 않은 버전 열은 읽지 않지만, 있다는 것은 남긴다."""
        for heads, marked in ((["제품", "제품버전"], True), (["구분", "버전"], True), (["제품", "해결 버전", "제품버전"], False), (["제품", "비고"], False)):
            record = self.kisa(table(heads, ["A", "1.0", "2.0"][:len(heads)]))
            self.assertEqual([lint[5]["rule"] for lint in record.lints], ["KISA-VERSION-HEAD"] * marked)
            if marked:
                self.assertIn(f"원문 확인: {heads[1]}", record.lints[0][5]["message"])

    def test_no_cve(self):
        record = self.kisa("<p>본문</p>")
        self.assertEqual(pick(record, "describes", "object"), ["vuln:KISA-B0000133-1"])
        record = self.kisa("<p>CVE-2019-19169</p>", title="취약점(CVE-2019-19168) 권고")
        self.assertEqual(pick(record, "describes", "object"), [])
        self.assertEqual((pick(record, "mentions", "object"), [lint[5]["rule"] for lint in record.lints]),
                         (["vuln:CVE-2019-19168", "vuln:CVE-2019-19169"], ["KISA-CVE-MISMATCH"]))

    def test_files_and_deletion(self):
        record = self.kisa('<img src="data:image/png;base64,AA"/><img src="https://x/1.png"/>', state="deleted", deletedAt="2026-02-01T00:00:00+00:00",
                           attachments=[{"name": "a.pdf"}], images=[{"url": "https://x/1.png", "error": "404"},
                                                                    {"url": "https://x/2.png", "sha256": "1" * 64},
                                                                    {"url": "https://x/3.png", "sha256": "2" * 64, "former": True}])
        value, = pick(record, "hasNotice")
        self.assertEqual([x["status"] for x in value["images"]], ["embedded", "unavailable", "stored"])
        self.assertEqual(value["attachments"], [{"name": "a.pdf", "status": "unavailable"}])
        self.assertEqual([lint[5]["name"] for lint in record.lints], ["a.pdf", "1.png"])
        self.assertEqual((record.state, len(pick(record, "withdrawn"))), ("removed_at_source", 1))


class OutputTest(unittest.TestCase):
    KEV = {"cveID": "CVE-2026-1000", "dateAdded": "2026-01-02", "knownRansomwareCampaignUse": "Unknown"}  # noqa: RUF012

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "x.l1"
        self.out = kn.Output(self.path, CHECK)

    def lines(self, result, table):
        return [line for name in result["index"] if name.startswith(table) for line in kn.read_blocks(result, name)]

    def test_blocks(self):
        self.out.BLOCK = 50
        self.out.write("x", "1")
        for ident in ("CVE-2026-1000", "CVE-2026-2000", "CVE-2025-1000"):
            self.out.add("kev", ident, "f", ["/x"], {**self.KEV, "cveID": ident, "notes": "한글\t"}, kn.kev)
        result = self.out.close()
        self.assertEqual(sorted(x for x in result["index"] if x.startswith("claim")),
                         ["claim/vuln:CVE-2025-1", "claim/vuln:CVE-2026-1", "claim/vuln:CVE-2026-2"])
        self.assertEqual([line.split("\t")[0][5:] for line in sorted(self.lines(result, "claim/"))],
                         ["CVE-2025-1000", "CVE-2026-1000", "CVE-2026-2000"])
        self.assertEqual((len(self.lines(result, "record")), len(result["index"]["record"])), (3, 3))
        self.assertEqual([json.loads(line)[0][-9:] for line in self.lines(result, "entity")], ["2025-1000", "2026-1000", "2026-2000"])
        self.assertEqual(result["count"]["정규 kev"], 3)

    def test_quarantine_is_all_or_nothing(self):
        """레코드 뒤쪽이 틀리면 앞에서 만든 주장도 남기지 않고, 언급된 ID를 남긴다."""
        raw = json.dumps({"id": OsvTest.ID, "aliases": ["CVE-2026-1000"], "summary": "GHSA-cccc-ffff-gggg xGHSA-cccc-ffff-hhhh",
                          "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}], "database_specific": {"cwe_ids": ["CWE-x"]}}).encode()
        self.assertIsNone(self.out.add("ghsa", OsvTest.ID, "f", [""], raw, kn.osv, "github"))
        self.out.add("go", "GO-2026-0001", "f", [""], b"{broken", kn.osv, "go-security")
        result = self.out.close()
        self.assertEqual((self.lines(result, "claim"), self.lines(result, "alias")), ([], []))
        first, second = map(json.loads, self.lines(result, "quarantine"))
        self.assertEqual((first[0], first[4]), (f"ghsa:{OsvTest.ID}", ["CVE-2026-1000", OsvTest.ID, "GHSA-cccc-ffff-gggg"]))
        self.assertEqual(second[4], ["GO-2026-0001"])
        self.assertEqual([json.loads(line)[5] for line in self.lines(result, "record")], ["quarantined"] * 2)

    def test_control_characters_and_surrogates(self):
        for text in ("a\u2028b", "a\nb", "\ud800"):
            self.out.add("kev", "CVE-2026-1000", "f", [""], self.KEV | {"x": text}, kn.kev)
        result = self.out.close()
        self.assertEqual((result["count"]["정규 kev"], result["count"]["격리 kev"]), (2, 1))
        self.assertEqual([json.loads(line.split("\t")[7])["content"]["x"] for line in self.lines(result, "claim/")], ["a\u2028b", "a\nb"])

    def test_label_and_ids_are_checked_too(self):
        def fill(record, raw):
            record.subject, record.label = "vuln:CVE-2026-1000", raw["x"][0]
            record.claim("informational", raw["x"][1], {"type": "notice", "product": {"name": "x"}}, "kisa", "a")
            record.aliases += [("A", "B", "alias"), ("A", "C", "alias"), ("A", "B", "alias")]
        for label, target in (("\ud800", "cpe:2.3:a:v:p"), ("x", "cpe:2.3:a:v:p\x01"), ("x", "cpe:2.3:a:v:p")):
            self.out.add("kisa", "B0000133/1", "f", [""], {"x": (label, target)}, fill)
        result = self.out.close()
        self.assertEqual((result["count"]["정규 kisa"], result["count"]["격리 kisa"]), (1, 2))
        self.assertEqual([json.loads(line)[1] for line in self.lines(result, "alias")], ["B", "C"])

    def test_kisa_drops_only_the_bad_claim(self):
        def convert(record, raw):
            record.lenient, record.subject = True, "adv:KISA-B0000133-1"
            record.claim("mentions", "vuln:CVE-1", None, "kisa", "a")
            record.claim("mentions", "vuln:CVE-2026-1000", None, "kisa", "b")
        self.out.add("kisa", "B0000133/1", "f", [""], b"", convert)
        result = self.out.close()
        self.assertEqual((len(self.lines(result, "claim/")), json.loads(self.lines(result, "issue")[0])[5]["rule"]), (1, "CLAIM-SCHEMA"))
        self.assertEqual([json.loads(line)[0] for line in self.lines(result, "entity")], ["adv:KISA-B0000133-1", "vuln:CVE-2026-1000"])


if __name__ == "__main__":
    unittest.main()
