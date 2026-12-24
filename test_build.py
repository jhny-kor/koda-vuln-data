"""작은 저장소를 만들어 스냅숏 → 정규화 → 빌드 → 조회를 끝까지 돌린다."""
import bz2
import contextlib
import gzip
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from collections import Counter
from concurrent.futures.process import BrokenProcessPool
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import collect
import knowledge_build as kb
import knowledge_normalize as kn
import knowledge_query as kq

HERE = Path(__file__).parent
NOW = datetime(2026, 12, 24, 3, tzinfo=UTC)
ORG = "f0158376-9dc2-43b6-827c-5f631a4d8d09"
BRACE = "pkg:npm/brace-expansion"


# ── 자료 조각 ─────────────────────────────────────────

def cve(ident, *affected, state="PUBLISHED", **cna):
    return {"dataType": "CVE_RECORD", "cveMetadata": {"cveId": ident, "state": state, "dateRejected": "2026-02-01T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"orgId": ORG}, "affected": list(affected), **cna}}}


def cvss(vector, score):
    return {"version": "3.1", "vectorString": f"CVSS:3.1/{vector}", "baseScore": score, "baseSeverity": "HIGH"}


CVES = {x["cveMetadata"]["cveId"]: x for x in (
    cve("CVE-2021-44228", {"vendor": "Apache Software Foundation", "product": "Apache Log4j2", "defaultStatus": "unaffected", "versions": [
        {"version": "2.0-beta9", "status": "affected", "lessThan": "log4j-core*", "versionType": "custom"}]},
        title="Apache Log4j2 JNDI", metrics=[{"cvssV3_1": cvss("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0)}],
        problemTypes=[{"descriptions": [{"cweId": "CWE-502"}, {"cweId": "CWE-9999"}]}],
        references=[{"url": "https://logging.apache.org/log4j", "tags": ["vendor-advisory"]},
                    {"url": "https://example.com/both", "tags": ["exploit", "patch"]}]),
    cve("CVE-2026-13149", {"vendor": "juliangruber", "product": "brace-expansion", "versions": [
        {"version": "0", "status": "affected", "lessThanOrEqual": "5.0.6", "versionType": "semver"}]}, title="brace \x1b[31m\u202e"),
    cve("CVE-2026-1002", state="REJECTED", replacedBy=["CVE-2021-44228"], rejectedReasons=[{"lang": "en", "value": "duplicate"}]),
    cve("CVE-2026-2001", {"vendor": "v", "product": "p", "versions": [{"version": "1.0", "status": "affected"}]}),
    cve("CVE-2026-2002", {"vendor": "v", "product": "p", "versions": [{"version": "1.0", "status": "affected"}]}))}


def nvd(ident, *configurations, score=None, status="Analyzed"):
    metrics = {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": cvss("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score)}]}
    return {"cve": {"id": ident, "published": "2026-01-01T00:00:00.000", "lastModified": "2026-01-02T00:00:00.000", "vulnStatus": status,
                    "configurations": list(configurations), **({"metrics": metrics} if score else {})}}


def matches(*names, **more):
    return {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:{x}:*:*:*:*:*:*:*:*", **more} for x in names]}


NVDS = [nvd("CVE-2021-44228", {"nodes": [matches("a:apache:log4j", versionStartIncluding="2.0.1", versionEndExcluding="2.15.0")]},
            {"operator": "AND", "nodes": [matches("a:siemens:tool"), matches("o:siemens:base") | {"cpeMatch": [
                {"vulnerable": False, "criteria": "cpe:2.3:o:siemens:base:-:*:*:*:*:*:*:*"}]}]}, score=9.7),
        nvd("CVE-2026-13149"), nvd("CVE-2026-1002", status="Rejected"),
        nvd("CVE-2026-2001"), nvd("CVE-2026-2002", {"nodes": [matches("a:v:p"), matches("o:v:p")]})]


def osv(ident, *affected, aliases=(), **more):
    return {"id": ident, "modified": "2026-01-01T00:00:00Z", "aliases": list(aliases), "summary": f"{ident} 요약", "affected": [
        {"package": {"ecosystem": ecosystem, "name": name},
         "ranges": [{"type": "SEMVER" if ecosystem == "Go" else "ECOSYSTEM", "events": [{"introduced": low}, {"fixed": high}]}]}
        for ecosystem, name, low, high in affected], **more}


CORE = "org.apache.logging.log4j:log4j-core"
GHSAS = [
    osv("GHSA-jfh8-c2jp-5v3q", ("Maven", CORE, "2.13.0", "2.15.0"), ("Maven", CORE, "2.4", "2.12.2"), ("Maven", CORE, "2.0-beta9", "2.3.1"),
        aliases=["CVE-2021-44228"]),
    osv("GHSA-2222-2222-2222", ("npm", "brace-expansion", "3.0.0", "5.0.7"), ("npm", "brace-expansion", "0", "2.1.3"), aliases=["CVE-2026-13149"]),
    osv("GHSA-3333-3333-3333", ("npm", "rejected", "0", "1.0.0"), aliases=["CVE-2026-1002"]),
    osv("GHSA-4444-4444-4444", ("npm", "gone", "0", "1.0.0"), aliases=["CVE-2017-16087"], withdrawn="2026-02-02T00:00:00Z"),
    osv("GHSA-5555-5555-5555", ("npm", "many", "0", "2.0.0"), aliases=["CVE-2026-2001", "CVE-2026-2002"]),
    osv("GHSA-6666-6666-6666", ("Go", "example.com/x/v2", "0", "2.3.0"), aliases=["GO-2026-0001"]),
    osv("GHSA-7777-7777-7777", ("Go", "example.com/shared", "0", "1.0.0"), aliases=["CVE-2026-2002"])]
GOS = [osv("GO-2026-0001", ("Go", "example.com/x/v2", "0", "2.2.0"), aliases=["GHSA-6666-6666-6666"], database_specific={"review_status": "REVIEWED"}),
       osv("GO-2026-0002", database_specific={"review_status": "UNREVIEWED"}),
       osv("GO-2026-0003", ("Go", "example.com/shared", "0", "1.1.0"), aliases=["CVE-2026-2001", "CVE-2026-2002"], database_specific={"review_status": "REVIEWED"}),
       osv("GO-2026-0004", ("Go", "example.com/shared", "0", "1.2.0"), aliases=["CVE-2026-2001", "CVE-2026-2002"], withdrawn="2026-02-02T00:00:00Z",
           database_specific={"review_status": "REVIEWED"})]
MANY = '```toml\n[advisory]\nid = "RUSTSEC-2024-0339"\npackage = "tor"\ndate = "2024-05-01"\naliases = ["CVE-2026-2001", "CVE-2026-2002", ' \
       '"TROVE-2024-003"]\n[versions]\npatched = []\n```\n\n# tor\n'
RUSTSEC = '```toml\n[advisory]\nid = "RUSTSEC-2016-0005"\npackage = "rust-crypto"\ndate = "2016-09-06"\ninformational = "unmaintained"\n' \
          '[versions]\npatched = []\n```\n\n# rust-crypto is unmaintained\n'


def oval(*definitions):
    """(제목, 분류, 취약점들, 패키지, 버전)"""
    parts = {name: "" for name in ("definitions", "tests", "objects", "states")}
    for n, (title, kind, about, name, version) in enumerate(definitions):
        parts["definitions"] += (
            f'<definition id="d{n}" class="{kind}"><metadata><title>{title}</title>' + "".join(f'<reference ref_id="{x}"/>' for x in about)
            + '<debian><date>2026-01-02</date></debian><description>about</description></metadata><criteria>'
            f'<criterion comment="Debian 12 is installed"/><criterion test_ref="t{n}" comment="{name} DPKG is earlier than {version}"/>'
            "</criteria></definition>")
        parts["tests"] += f'<t id="t{n}"><object object_ref="o{n}"/><state state_ref="s{n}"/></t>'
        parts["objects"] += f'<o id="o{n}"><name>{name}</name></o>'
        parts["states"] += f'<s id="s{n}"><evr operation="less than">{version if ":" in version else "0:" + version}</evr></s>'
    text = '<oval_definitions xmlns="urn:x">' + "".join(f"<{name}>{body}</{name}>" for name, body in parts.items()) + "</oval_definitions>"
    return bz2.compress(text.encode())


OVAL = [("CVE-2026-2001 xorg-server", "vulnerability", ["CVE-2026-2001"], "xorg-server", "2:21.1.7-3+deb12u3"),
        ("DSA-5576-2 xorg-server", "patch", ["CVE-2026-2001"], "xorg-server", "2:21.1.7-3+deb12u4"),
        ("DSA-5460-1 curl", "patch", [], "curl", "7.88.1-10+deb12u1"), ("CVE-2026-2002 apt", "vulnerability", ["CVE-2026-2002"], "apt", "0")]


def notice(*rows, body=""):
    cells = "".join("<tr>" + "".join(f"<td>{x}</td>" for x in row) + "</tr>" for row in rows)
    return f'<h2>x</h2><div class="content_html"><table>{cells}</table>{body}</div>\n<!-- SNS 공유 -->'


HEAD = ["CVE ID", "제품", "영향 버전", "해결 버전"]
NOTICES = {
    "B0000133/1": ("Apache 제품 보안 업데이트", notice(HEAD, ["CVE-2021-44228", "Apache Log4j", "2.14.1 이하", "2.15.0 이상"],
                                                 ["CVE-2026-2002", "V P", "1.0 이하", "16.1.3 이후"]), []),
    "B0000133/2": ("한컴오피스 보안 업데이트 권고", notice(HEAD[1:], ["한컴오피스 2022", "12.0.0.1 이하", "12.0.0.2"]), ["a.pdf"]),
    "B0000302/3": ("본문에만 있는 번호", notice(["x"], body="<p>cve-2026-13149</p>"), []),
    # 언급한 CVE의 것인지 알 수 없는 해결 버전. 제품 칸이 없고 옆 칸만 다르다
    "B0000302/4": ("어느 번호의 것인지 모르는 버전", notice(["구분", "해결 버전"], ["서버", "3.1"], ["단말", "3.1"], body="<p>CVE-2026-13149</p>"), []),
    "B0000302/5": ("이름만 있는 표", notice(["제품"], ["이름만 있는 제품"]), []),
    "B0000302/6": ("영향 버전만 적은 공지", notice(["제품", "영향 버전"], ["언급 제품", "7.0 이하"], body="<p>CVE-2026-1002</p>"), [])}


def entry(ident, name, names=(), cpe=(), about=(), vendors=(), evidence="KISA-B0000133-1", **more):
    body = NOTICES[evidence[5:].replace("-", "/")][1]
    return {"id": ident, "name": name, "names": list(names), "vendors": list(vendors), "cpe": list(cpe), "about": list(about),
            "evidence": [{"id": evidence, "sha256": kn.hashlib.sha256(body.encode()).hexdigest()}], "reviewedBy": None, "reviewed": None} | more


TABLE = [entry("log4j", "로그포제이", ["Apache Log4j", "Apache Log4j2"], ["cpe:2.3:a:apache:log4j"], vendors=["Apache Software Foundation"],
               reviewedBy="r", reviewed="2026-12-24"),
         entry("hancom", "한컴오피스", ["한컴오피스 2022"], evidence="KISA-B0000133-2"),
         entry("server", "서버 제품", ["p"], about=["KISA-B0000302-4", "CVE-2026-2001"], vendors=["다른 회사"], evidence="KISA-B0000302-4")]
ASF, NA = "Apache Software Foundation", {"vendor": "n/a", "product": "n/a"}


def tangled(mini):
    """대응표가 잇거나 잇지 말아야 하는 여러 모양의 원문을 더한다. 표는 TANGLED."""
    more = [cve("CVE-2021-40000", {"vendor": "v", "product": "q"}),
            cve("CVE-2026-3001", {"vendor": ASF, "product": "Apache Log4j", "cpes": ["cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*"]}),      # 식별자가 있다
            cve("CVE-2026-3002", {"product": "Apache Log4j"}),                                                                      # 공급자가 없다
            *(cve(f"CVE-2026-300{n}", NA, *[{"vendor": "딴 회사", "product": "Apache Log4j3"}] * (n == 4), descriptions=[{"lang": "en", "value": f"An issue in {text} allows x."}])
              for n, text in ((3, "Apache  LOG4J 1.x"), (4, "Apache Log4j"), (5, "xApache Log4jx"))),
            *(cve(f"CVE-2026-31{n:02}", NA, title=f"Apache Log4j {n}") for n in range(20)),                                         # 제목에만, 나눠 읽는 모든 부분에
            cve("CVE-2026-3200", NA, descriptions=[{"lang": "en", "value": f"A product of {ASF}."}]), cve("CVE-2026-3201", NA)]     # 공급자만, ADP에만
    more[-1]["containers"]["adp"] = [{"providerMetadata": {"orgId": ORG}, "descriptions": [{"lang": "en", "value": "Apache Log4j"}]}]
    mini.cvelist(CVES | {x["cveMetadata"]["cveId"]: x for x in more})
    mini.nvd([*NVDS, *(nvd(x["cveMetadata"]["cveId"]) for x in more if x["cveMetadata"]["cveId"] != "CVE-2026-3004"),
              nvd("CVE-2026-3004", {"nodes": [matches("a:other:apache_log4j2", versionEndExcluding="3.0")]})])
    mini.kisa(NOTICES | {
        "B0000302/10": ("제조사를 적은 공지", notice(["제조사", "제품", "영향 버전"], ["딴 회사", "Apache Log4j", "1.0 이하"], [ASF, "Apache Log4j2", "2.0 이하"]), []),
        "B0000302/11": ("제품만 적은 공지", notice(["제품"], ["Apache Log4j2"]), []), "B0000302/12": ("본문만 있는 공지", notice(["x"]), []),
        "B0000302/13": ("로그포제이 안내", notice(["x"], body="<p>CVE-2021-44228</p>"), []), "B0000302/14": ("로그포제이 다른 안내", notice(["x"]), []),
        "B0000302/16": ("제조사 표기가 둘인 공지", notice(["제조사명", "제품", "영향 버전"], ["(주)아파치", "Apache Log4j4", "1.0 이하"], [ASF, "Apache Log4j4", "2.0 이하"]), []),
        "B0000302/17": ("영향 버전이 많은 공지", notice(["제품", "영향 버전"], *(["Apache Log4j2", f"3.{n} 이하"] for n in range(25))), []),
        "B0000302/18": ("패키지 이름을 적은 공지", notice(HEAD[:3], *(["CVE-2021-44228", "log4j-core", f"2.{n} 이하"] for n in range(8))), []),
        "B0000302/19": ("삭제된 공지", notice(["제품", "영향 버전"], *(["없어진 제품", f"4.{n} 이하"] for n in range(25))), []),
        "B0000302/15": ("CVE로 이어진 공지", notice(["CVE ID", "제품"], ["CVE-2021-44228", "Apache Log4j3"]), [])}, B0000302_19={"state": "deleted", "deletedAt": "2026-12-23T00:00:00+00:00"})


TANGLED = [entry("log4j", "로그포제이", ["Apache Log4j", "Apache Log4j2", "Apache Log4j3", "Apache Log4j4"], ["cpe:2.3:a:apache:log4j"], ["KISA-B0000302-12", "CVE-2026-3004"], [ASF])]


# ── 저장소 ────────────────────────────────────────────

def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


def git(folder, *arguments):
    return subprocess.run(["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments], check=True,
                          capture_output=True, text=True).stdout.strip()


class Mini:
    """수집을 마친 것과 같은 모양의 폴더."""

    def __init__(self, folder):
        self.root = Path(folder)
        for name in kb.CODE:
            (shutil.copytree if (HERE / name).is_dir() else shutil.copy)(HERE / name, self.root / name)
        (self.root / ".gitignore").write_text("raw/\nstate/\nbuild/\n.collector.lock\n")
        git(self.root, "init", "-q")
        self.commit()
        self.store = collect.Store(self.root)
        with self.store.lock():
            self.fill()

    def commit(self):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "x")

    def table(self, products, commit=True, **more):
        (self.root / "curation").mkdir(exist_ok=True)
        (self.root / "curation/products.json").write_text(json.dumps({"version": 1, "date": "2026-12-24", "products": products} | more))
        if commit:
            self.commit()

    def put(self, data):
        data = data if isinstance(data, bytes) else json.dumps(data).encode()
        sha = kn.hashlib.sha256(data).hexdigest()
        path = self.store.object(sha)
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        return {"sha256": sha, "size": len(data)}

    def state(self, name, records, files=(), counts=None, **more):
        files = [{"name": label, "url": f"https://example.com/{label}", "chain": [], "receivedAt": "2026-12-23T23:00:00+00:00"} | self.put(data)
                 for label, data in files]
        run = {"checkedAt": "2026-12-24T00:00:00+00:00", "dataDate": "2026-12-23", "counts": {"records": records} | (counts or {}), "files": files,
               "warnings": [], "configCommit": "0" * 40, **more}
        self.store.write(name, {"runs": [run], "max": {}})

    def repository_reset(self, name, files):
        shutil.rmtree(self.store.raw / "git" / name)
        self.repository(name, files)

    def repository(self, name, files):
        folder = self.store.raw / "git" / name
        folder.mkdir(parents=True)
        for path, text in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_text(text)
        git(folder, "init", "-q")
        git(folder, "add", "-A")
        git(folder, "commit", "-q", "-m", "x")
        self.state(name, len(files), git={"commit": git(folder, "rev-parse", "HEAD"), "tree": git(folder, "rev-parse", "HEAD^{tree}")})

    def fill(self):
        self.cvelist()
        self.nvd()
        self.state("kev", 1, [("kev.json", {"catalogVersion": "2026.12.22", "vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}]})])
        scores = "#model_version:v2025.03.14,score_date:2026-12-23T12:00:00Z\ncve,epss,percentile\n" + "".join(
            f"{x},0.5,0.90\n" for x in CVES if x != "CVE-2026-1002")
        self.state("epss", 4, [("epss.csv.gz", gzip.compress(scores.encode(), mtime=0))])
        weakness = ('<Weakness_Catalog xmlns="urn:x" Version="4.19"><Weaknesses><Weakness ID="502" Name="Deserialization" Status="Draft"/></Weaknesses>'
                    '<Groupings/><Views/></Weakness_Catalog>')
        self.state("cwe", 1, [("cwe.zip", zipped({"cwec_v4.19.xml": weakness}))], {"categories": 0, "views": 0})
        pattern = ('<Attack_Pattern_Catalog xmlns="urn:x" Version="3.9"><Attack_Patterns><Attack_Pattern ID="63" Name="XSS" Status="Stable"/>'
                   '</Attack_Patterns></Attack_Pattern_Catalog>')
        self.state("capec", 1, [("capec.xml", pattern.encode())])
        self.repository("ghsa", {f"advisories/github-reviewed/2026/01/{x['id']}/{x['id']}.json": json.dumps(x) for x in GHSAS})
        self.repository("rustsec", {"crates/rust-crypto/RUSTSEC-2016-0005.md": RUSTSEC, "crates/tor/RUSTSEC-2024-0339.md": MANY})
        self.state("go", len(GOS), [("vulndb.zip", zipped({f"ID/{x['id']}.json": json.dumps(x) for x in GOS}))])
        self.state("debian", len(OVAL), [("oval-definitions-bookworm.xml.bz2", oval(*OVAL))])
        packages = [{"pkg": {"name": "avahi", "secfixes": {"0": ["CVE-2026-2002"], "1.0-r1": ["CVE-2026-2001"]}}}]
        self.state("alpine", 2, [("last-update", b"1"), ("v3.22-main.json", {"distroversion": "v3.22", "reponame": "main", "packages": packages})])
        self.kisa()

    def cvelist(self, records=None):
        records = CVES if records is None else records
        files = {f"cves/{x[4:8]}/{x[9:-3]}xxx/{x}.json": json.dumps(data) for x, data in records.items()}
        self.state("cvelist", len(records), [("cves.zip.zip", zipped({"cves.zip": zipped(files)}))])

    def nvd(self, records=NVDS):
        self.state("nvd", len(records), [("nvd-2026.json.gz", gzip.compress(json.dumps({"vulnerabilities": records}).encode(), mtime=0))])

    def kisa(self, notices=None, **changes):
        """changes: 글마다 바꿀 칸. 글 이름의 /는 _로 적는다."""
        posts = {key: {"title": title, "date": "2026-01-02", "state": "present", "contentHash": "0" * 64, "originals": [self.put(body.encode())],
                       "attachments": [{"name": name} for name in files], "images": []} for key, (title, body, files) in (notices or NOTICES).items()}
        for key, change in changes.items():
            posts[key.replace("_", "/")] |= change
        states = Counter(post["state"] for post in posts.values())          # 수집기는 records에 목록에 있는 글만 센다
        self.state("kisa", states["present"], [("kisa-index.json", {"formatVersion": 1, "posts": posts})],
                   {x: states[x] for x in ("missing", "unlisted", "deleted")})

    def snapshot(self, now=NOW):
        return kb.take_snapshot(self.root, now)

    def build(self, now=NOW, **options):
        return kb.build(self.root, self.snapshot(now), workers=0, **options)


class Base(unittest.TestCase):
    table = None                                        # 대응표를 넣은 빌드로 시험할 때
    prepare = staticmethod(lambda mini: None)

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.mini = Mini(folder.name)
        with cls.mini.store.lock():
            cls.prepare(cls.mini)
        if cls.table:
            cls.mini.table(cls.table)
        cls.folder = cls.mini.build()
        cls.manifest = json.loads((cls.folder / "build-manifest.json").read_text())
        cls.report = {(x["id"], x["source"]): x for x in json.loads((cls.folder / "validation-report.json").read_text())["checks"]}
        cls.db = sqlite3.connect(cls.folder / "knowledge.db")
        cls.addClassCleanup(cls.db.close)

    def rows(self, sql, *arguments):
        return self.db.execute(sql, arguments).fetchall()

    def issues(self, kind):
        return [(subject, json.loads(detail)) for subject, detail in self.rows(
            "SELECT e.id, detail FROM issue i JOIN entity e ON e.n = subject WHERE i.kind = ? ORDER BY i.n", kind)]


class BuildTest(Base):
    def test_every_source_is_counted(self):
        self.assertEqual(self.manifest["counts"]["sources"]["go"], {"input": 4, "normalized": 3, "quarantined": 0, "excluded": 1})
        self.assertEqual({row[0] for row in self.rows("SELECT DISTINCT source_id FROM record")}, set(collect.COLLECT))
        self.assertEqual([x for x in self.report.values() if x["status"] not in ("pass", "report")], [])

    def test_aliases(self):
        entity = dict(self.rows("SELECT value, id FROM identifier JOIN entity ON n = entity"))
        self.assertEqual(entity["GHSA-jfh8-c2jp-5v3q"], "vuln:CVE-2021-44228")
        self.assertEqual(entity["GO-2026-0001"], "vuln:GHSA-6666-6666-6666")
        self.assertEqual(entity["GHSA-3333-3333-3333"], "vuln:GHSA-3333-3333-3333")         # 거부된 CVE와는 묶지 않는다
        self.assertEqual(entity["GHSA-5555-5555-5555"], "adv:GHSA-5555-5555-5555")
        self.assertEqual(entity["KISA-B0000133-2"], "adv:KISA-B0000133-2")
        self.assertEqual(entity["TROVE-2024-003"], "adv:RUSTSEC-2024-0339")                 # 받지 않는 출처의 ID도 권고로 찾는다
        self.assertEqual(entity["CVE-2017-16087"], "vuln:CVE-2017-16087")                   # 철회된 레코드만 적은 별칭도
        self.assertEqual(self.report["찾을 수 없는 별칭", None]["observed"], 0)
        self.assertNotIn("KISA-B0000133-2", [value for value, target in entity.items() if target.startswith("vuln:")])
        self.assertEqual({(subject, detail["reason"]) for subject, detail in self.issues("alias_rejected")},
                         {("vuln:CVE-2026-1002", "rejected_cve"), ("vuln:GHSA-3333-3333-3333", "rejected_cve")})

    def test_conflicts(self):
        self.assertEqual([(s, d["values"], d["notation_only"]) for s, d in self.issues("conflict_fixed")], [
            ("vuln:GHSA-6666-6666-6666", {"github": ["2.3.0"], "go-security": ["2.2.0"]}, False)])
        found = self.issues("conflict_verdict")
        self.assertEqual([(s, d["version"], len(d["claims"]), [(x["record_id"], x["result"]) for x in d["verdicts"]]) for s, d in found], [
            # 여러 취약점을 함께 다루는 권고와도 맞춰 본다. 철회된 권고(GO-2026-0004)는 빼고
            ("vuln:CVE-2026-2002", "1.0.0", 1, [("ghsa:GHSA-7777-7777-7777", "unaffected"), ("go:GO-2026-0003", "affected")]),
            ("vuln:GHSA-6666-6666-6666", "2.2.0", 2, [("ghsa:GHSA-6666-6666-6666", "affected"), ("go:GO-2026-0001", "unaffected")])])
        scores = self.issues("conflict_severity")
        self.assertEqual(sorted(json.dumps(d["values"]) for _, d in scores), [f'{{"cna:{ORG}": ["10.0"], "nist-nvd": ["9.7"]}}', '{"nist-nvd": ["9.7"]}'])
        self.assertEqual([d["recomputed"] for _, d in scores if "recomputed" in d], ["9.8"])
        self.assertEqual([(s, detail.get("record_ids")) for s, detail in self.issues("dangling_id")],
                         [("cwe:CWE-9999", None), ("vuln:CVE-2017-16087", ["ghsa:GHSA-4444-4444-4444"])])
        self.assertEqual([d["name"] for _, d in self.issues("attachment_unavailable")], ["a.pdf"])

    def test_kisa_names_are_linked_only_when_one_fits(self):
        rows = self.rows("SELECT subject, object, derivation, json_extract(value, '$.product.name') FROM claim_row WHERE asserter = 'kisa' "
                         "AND predicate = 'fixed_in' ORDER BY n")
        self.assertEqual([(s, o) for s, o, _, _ in rows], [
            ("adv:KISA-B0000133-2", None), ("adv:KISA-B0000302-4", None), ("adv:KISA-B0000302-4", None), ("vuln:CVE-2021-44228", "cpe:2.3:a:apache:log4j"), ("vuln:CVE-2026-2002", None)])  # a:v:p와 o:v:p 둘 다 맞음
        self.assertTrue(rows[3][2].endswith("+KISA-PRODUCT"))
        self.assertEqual(self.report["KISA 이름을 CPE에 이은 결과", "kisa"]["observed"], {"CVE 칸이 없음": 3, "맞는 제품이 여럿": 2, "이음": 2})
        self.assertIn(("apache log4j", "cpe:2.3:a:apache:log4j"), self.rows("SELECT key, id FROM name_index JOIN entity ON n = entity"))

    def test_order_is_the_documented_one(self):
        self.assertEqual(self.rows("SELECT n FROM claim_row ORDER BY subject, predicate, object, record_id, locator, asserter, derivation, value"),
                         self.rows("SELECT n FROM claim ORDER BY n"))
        self.assertEqual(self.rows("SELECT i.n FROM issue i JOIN entity e ON e.n = subject ORDER BY e.id, i.kind, predicate, detail"),
                         self.rows("SELECT n FROM issue ORDER BY n"))

    def test_manifest_describes_the_files(self):
        meta = dict(self.rows("SELECT * FROM meta"))
        self.assertEqual(set(meta), {"schema_version", "comparator_version", "comparator_vectors_sha256", "build_id", "build_sequence",
                                     "builder_commit", "logical_hash", "schema_hash"})
        for key in ("logical_hash", "schema_hash", "build_id", "comparator_vectors_sha256"):
            self.assertEqual(meta[key], self.manifest[key])
        for name, sha in self.manifest["files"].items():
            self.assertEqual(collect.file_sha(self.folder / name), sha)
        self.assertEqual(self.manifest["counts"]["tables"]["claim"], self.rows("SELECT count(*) FROM claim")[0][0])
        self.assertEqual((self.manifest["build_sequence"], self.manifest["build_id"][:16]), (20261224030000, "20261224T030000Z"))

    def test_indexes_and_foreign_keys_are_those_of_the_schema(self):
        plain = sqlite3.connect(":memory:")
        plain.executescript((HERE / "schema/knowledge.sql").read_text())
        listed = "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        self.assertEqual(self.rows(listed), plain.execute(listed).fetchall())
        plain.close()


    def test_broken_invariants_are_found(self):
        tables = self.manifest["counts"]["tables"]
        refs = kb.logical_hash(self.folder / "knowledge.db", tables, map)[1]
        self.assertEqual(len(refs), 1)
        other = "(SELECT n FROM entity WHERE id = 'vuln:CVE-2026-2001')"
        for ident, change in {
                None: "SELECT 1", "외래 키": "UPDATE claim SET object = 999999 WHERE n = 1",
                "KISA 번호는 권고": f"INSERT INTO identifier VALUES('KISA-B0000133-9', {other})",
                "공지 묶음에는 ID가 없음": "INSERT INTO identifier SELECT id, n FROM entity WHERE granularity = 'advisory_set'",
                "제품이 아닌 엔터티는 ID로 찾음": "DELETE FROM identifier WHERE value = 'CWE-502'",
                "모든 CVE 레코드": "DELETE FROM identifier WHERE value = 'CVE-2026-1002'",
                "한 엔터티에 CVE 하나": f"INSERT INTO identifier VALUES('CVE-2026-9999', {other})",
                "등록된 규칙": "UPDATE claim SET derivation = 'parsed:NEW' WHERE n = 1", "병합 근거": "DELETE FROM alias_assertion",
                "이슈의 주장 번호": f"UPDATE issue SET subject = {other} WHERE kind = 'conflict_severity'",
                "조건 원문": "DELETE FROM condition", "격리된 레코드": "UPDATE record SET state = 'quarantined' WHERE n = 1",
                "공지마다 hasNotice 하나": "DELETE FROM claim WHERE predicate = 'hasNotice'"}.items():
            with self.subTest(ident), tempfile.TemporaryDirectory() as folder:
                path, report = shutil.copy(self.folder / "knowledge.db", folder), kb.Report([])
                with contextlib.closing(sqlite3.connect(path)) as db, db:
                    db.execute(change)
                kb.check_database(path, SimpleNamespace(quarantine=[]), refs, report)
                failed = {x["id"] for x in report.failures()}
                self.assertTrue(ident in failed if ident else not failed, failed)


class TableTest(Base):
    """대응표(설계서 10.4절)."""
    table = TABLE

    def test_names_are_linked_and_identifiers_are_left_alone(self):
        rows = self.rows("SELECT subject, object, asserter, derivation FROM claim_row WHERE predicate IN ('product_status', 'fixed_in') "
                         "AND (object LIKE 'product:%' OR object = 'cpe:2.3:a:apache:log4j') ORDER BY object, asserter, subject, n")
        self.assertEqual([(s, o, who, "KODA-PRODUCT" in rule, "KISA-PRODUCT" in rule) for s, o, who, rule in rows], [
            ("vuln:CVE-2021-44228", "cpe:2.3:a:apache:log4j", "nist-nvd", False, False),
            ("adv:KISA-B0000133-2", "product:hancom", "kisa", True, False), ("adv:KISA-B0000133-2", "product:hancom", "kisa", True, False),
            ("vuln:CVE-2021-44228", "product:log4j", f"cna:{ORG}", True, False),
            ("vuln:CVE-2021-44228", "product:log4j", "kisa", True, False), ("vuln:CVE-2021-44228", "product:log4j", "kisa", True, False),
            ("adv:KISA-B0000302-4", "product:server", "koda-curation", False, False),       # 공급자가 다른 이름 p는 잇지 않는다
            ("vuln:CVE-2026-2001", "product:server", "koda-curation", False, False)])
        self.assertEqual(self.rows("SELECT value, id FROM identifier JOIN entity ON n = entity WHERE kind = 'product'"), [("cpe:2.3:a:apache:log4j", "product:log4j")])
        self.assertEqual(self.rows("SELECT key, id FROM name_index JOIN entity ON n = entity WHERE key LIKE '%log4j%' AND id NOT LIKE 'purl:%' OR id = 'product:log4j' ORDER BY key"),
                         [(x, "product:log4j") for x in ("apache log4j", "apache log4j2", "log4j", "로그포제이")])
        self.assertEqual(self.rows("SELECT count(*) FROM named_product WHERE name_key IN ('apache log4j', '한컴오피스 2022')"), [(2,)])     # 이은 뒤에도 남는다
        self.assertEqual([x for _, x in self.issues("lint") if x["rule"] == "KODA-PRODUCT"], [])      # 규칙이 이은 CPE도 대응표의 것이다

    def test_table_is_in_the_data_with_its_review(self):
        self.assertEqual(self.rows("SELECT subject, value ->> 'name', value ->> 'status', record_id, logical_path FROM claim_row WHERE predicate = 'catalogEntry' "
                                   "AND asserter = 'koda-curation' ORDER BY n"), [
            ("product:hancom", "한컴오피스", "unreviewed", "curation:hancom", "curation/products.json"),
            ("product:log4j", "로그포제이", "reviewed", "curation:log4j", "curation/products.json"),
            ("product:server", "서버 제품", "unreviewed", "curation:server", "curation/products.json")])
        seen = {ident: x for (ident, source), x in self.report.items() if source == "curation"}
        self.assertEqual({x["status"] for x in seen.values()}, {"report"})
        self.assertEqual(seen["사람이 검토하지 않은 대응표 항목"]["items"], ["hancom", "server"])
        self.assertEqual(seen["대응표 제품을 직접 가리키는 취약점과 공지"]["observed"], {"product:hancom": 1, "product:log4j": 1, "product:server": 2})
        self.assertEqual({ident: x["items"] for ident, x in seen.items() if ident.startswith("대응표 후보")}, {
            "대응표 후보: 표의 이름이나 공급자가 있지만 이어지지 않은 제품 이름": [["p", "v"], ["v p", ""]],
            "대응표 후보: 제목에 표의 이름이나 공급자가 있지만 이어지지 않은 KISA 공지": [],
            "대응표 후보: 제목이나 설명에 표의 이름이나 공급자가 있지만 이어지지 않은 CVE": []})


class TangledTableTest(Base):
    table, prepare = TANGLED, staticmethod(tangled)

    def test_only_what_the_original_says_is_linked(self):
        rows = dict(self.rows("SELECT subject || ' ' || (value ->> '$.product.name'), object FROM claim_row WHERE predicate = 'product_status' "
                              "AND (subject LIKE 'vuln:CVE-2026-300%' AND asserter LIKE 'cna:%' OR subject = 'adv:KISA-B0000302-10') AND subject NOT GLOB '*-31[0-9][0-9]' ORDER BY n"))
        self.assertEqual(rows, {
            "vuln:CVE-2026-3001 Apache Log4j": "cpe:2.3:a:other:thing",         # 출처가 적은 식별자는 바꾸지 않는다
            "vuln:CVE-2026-3002 Apache Log4j": None,                            # 공급자가 없어도 되는 것은 KISA뿐이다
            "vuln:CVE-2026-3003 n/a": None, "vuln:CVE-2026-3004 n/a": None, "vuln:CVE-2026-3005 n/a": None,
            "vuln:CVE-2026-3004 Apache Log4j3": None,                           # 공급자가 다르다
            "adv:KISA-B0000302-10 Apache Log4j": None, "adv:KISA-B0000302-10 Apache Log4j2": "product:log4j"})       # 제조사 칸이 다르면 잇지 않는다

    def test_what_was_not_linked_is_reported(self):
        seen = {ident.removeprefix("대응표 후보: "): x["items"] for (ident, source), x in self.report.items()
                if source == "curation" and ident.startswith("대응표 후보")}
        self.assertEqual(self.report["제목이나 설명을 읽지 못해 대응표와 맞춰 보지 못한 CVE", "curation"]["items"], [])
        self.assertEqual(seen, {
            "표의 이름이나 공급자가 있지만 이어지지 않은 제품 이름": [
                ["apache log4j", ""], ["apache log4j2", ""], ["apache log4j3", "딴 회사"],       # 3002, 공지 11, 3004. 공지 15는 CVE로 닿는다
                ["apache log4j4", ""]],                                                             # 공지 16: 한 행은 이어졌지만 다른 행이 남았다
            "제목에 표의 이름이나 공급자가 있지만 이어지지 않은 KISA 공지": [["KISA-B0000302-14", "로그포제이 다른 안내"]],     # 13은 이어진 CVE를 언급한다
            "제목이나 설명에 표의 이름이나 공급자가 있지만 이어지지 않은 CVE": ["CVE-2026-3003", *(f"CVE-2026-31{n:02}" for n in range(20)), "CVE-2026-3200", "CVE-2026-3201"]})


class RefusalTest(unittest.TestCase):
    """빌드를 거부하거나 해시가 달라져야 하는 경우. 시험마다 저장소를 새로 만든다."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.mini = Mini(folder.name)
        self.lock = self.mini.store.lock()
        self.lock.__enter__()
        self.addCleanup(self.lock.__exit__, None, None, None)

    def assertRefused(self, text, **options):
        with self.assertRaises(collect.Fail) as caught:
            self.mini.build(**options)
        self.assertIn(text, str(caught.exception))
        self.assertEqual([x.name for x in (self.mini.root / "build").glob("*") if x.is_dir()] if (self.mini.root / "build").exists() else [], [])

    def hash(self, **options):
        folder = self.mini.build(**options)
        return json.loads((folder / "build-manifest.json").read_text())["logical_hash"]

    def test_same_input_same_hash_and_one_change_changes_it(self):
        snapshot = self.mini.snapshot()
        with tempfile.TemporaryDirectory() as folder:
            path, hashes = Path(folder) / "knowledge.db", []
            for backwards in (False, True):
                path.unlink(missing_ok=True)
                hashes.append(kb.compute(self.mini.root, snapshot, path.parent, path.parent, kb.Report([]), workers=0, backwards=backwards)["logical_hash"])
            self.assertEqual(hashes[0], hashes[1])
            with contextlib.closing(sqlite3.connect(path)) as db:
                tables = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in kb.TABLES}
            self.assertEqual(kb.logical_hash(path, tables, map)[0], hashes[0])
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE claim SET value = '{\"at\":null,\"reason\":\"x\"}' WHERE predicate = 'withdrawn' AND asserter = 'cve-program'")
            self.assertNotEqual(kb.logical_hash(path, tables, map)[0], hashes[0])
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE claim SET subject = (SELECT max(n) FROM entity) WHERE n = 1")
            self.assertRaisesRegex(collect.Fail, "번호나 순서가 틀림", kb.logical_hash, path, tables, map)

    def test_hash_covers_every_chunk(self):
        folder = self.mini.build()
        path, tables = folder / "knowledge.db", json.loads((folder / "build-manifest.json").read_text())["counts"]["tables"]
        with mock.patch.object(kb, "CHUNK", 3):
            before = kb.logical_hash(path, tables, map)[0]
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE claim SET derivation = 'parsed:x' WHERE n = 1")
            self.assertNotEqual(kb.logical_hash(path, tables, map)[0], before)
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE claim SET subject = (SELECT max(n) FROM entity) WHERE n = 3")
            self.assertRaisesRegex(collect.Fail, "조각 사이의 순서가 틀림", kb.logical_hash, path, tables, map)

    def test_rebuild(self):
        folder = self.mini.build()
        path = folder / "build-manifest.json"
        kb.rebuild(self.mini.root, folder)
        manifest = json.loads(path.read_text())
        self.assertEqual([x["logical_hash"] for x in manifest["rebuilds"]], [manifest["logical_hash"]])
        builder = manifest["builder"]
        for change, text in (({"logical_hash": "0" * 64}, "논리 해시가 다름"), ({"curation": {"curation/x": "0"}}, "스냅숏과 다름"),
                             ({"builder": builder | {"environment": {"python": "3.0"}}}, "빌드 환경이 다름"),
                             ({"builder": builder | {"files": {}}}, "빌더 코드가 그 빌드와 다름")):
            path.write_text(json.dumps(manifest | change))
            self.assertRaisesRegex(collect.Fail, text, kb.rebuild, self.mini.root, folder)
        path.write_text(json.dumps(manifest))
        self.assertRaisesRegex(collect.Fail, "이미 있는 빌드", self.mini.build)
        (self.mini.root / "curation").mkdir()               # 커밋하지 않은 새 파일은 해시가 달라지기 전에 알아챈다
        (self.mini.root / "curation/alias-deny.json").write_text("[]")
        self.assertRaisesRegex(collect.Fail, "커밋하지 않은", kb.rebuild, self.mini.root, folder)

    def test_rebuild_needs_the_files_of_the_build(self):
        folder = self.mini.build()
        with open(folder / "knowledge.db", "r+b") as file:
            file.seek(-10, 2)
            file.write(b"0123456789")
        self.assertRaisesRegex(collect.Fail, "knowledge.db이 매니페스트와 다름", kb.rebuild, self.mini.root, folder)

    def test_kisa_notices_not_on_the_list_are_kept_and_marked(self):
        failed = {"since": "2026-12-20T00:00:00+00:00", "reason": "시스템 에러"}
        states = [{"B0000133_1": {"state": "missing"}, "B0000133_2": {"state": "unlisted", "bodyError": failed},
                   "B0000302_3": {"state": "deleted", "deletedAt": "2026-12-23T00:00:00+00:00"}},
                  {"B0000133_1": {"state": "missing", "originals": []}, "B0000302_3": {"bodyError": failed, "originals": []}}]
        want = [([("adv:KISA-B0000133-1", "kisa-missing"), ("adv:KISA-B0000133-2", "kisa-body-failed"), ("adv:KISA-B0000133-2", "kisa-unlisted")],
                 ["kisa:B0000302/3"], []),
                ([("adv:KISA-B0000133-1", "kisa-body-failed"), ("adv:KISA-B0000133-1", "kisa-missing"), ("adv:KISA-B0000302-3", "kisa-body-failed")],
                 [], ["kisa:B0000133/1", "kisa:B0000302/3"])]
        for n, changes in enumerate(states):
            self.mini.kisa(**changes)
            folder = self.mini.build(NOW + timedelta(minutes=n))
            report = {x["id"]: x for x in json.loads((folder / "validation-report.json").read_text())["checks"]}
            with contextlib.closing(sqlite3.connect(folder / "knowledge.db")) as db:
                marks = db.execute("SELECT e.id, detail ->> 'rule', detail FROM issue i JOIN entity e ON e.n = subject WHERE i.kind = 'lint' ORDER BY 1, 2")
                marks = [(subject, rule, json.loads(detail)["claims"]) for subject, rule, detail in marks]
                listed = [ident for ident, in db.execute("SELECT r.id FROM record r JOIN source_file f ON f.n = r.file WHERE logical_path = 'kisa-index.json' "
                                                         "AND r.source_id = 'kisa' ORDER BY 1")]
                places = db.execute("SELECT locator, record_locator FROM claim_row WHERE predicate = 'hasNotice' ORDER BY record_id").fetchall()
                self.assertEqual((len(places), places[0]), (len(NOTICES), (('["/title"]', '["/posts/B0000133~11"]') if n else ('["h2"]', '["content_html"]'))))
            self.assertEqual(([x[:2] for x in marks], report["원문이 삭제된 KISA 공지"]["items"], listed), want[n])
            self.assertTrue(all(claims for _, _, claims in marks))          # 표시는 그 공지의 주장에 붙는다
        self.mini.kisa(B0000302_3={"originals": []})
        with self.assertRaisesRegex(collect.Fail, "보관한 원본이 없음"):
            self.mini.build(NOW + timedelta(minutes=9))

    def test_lost_original_is_not_called_never_received(self):
        lost = {"sha256": "1" * 64, "size": 1, "lost": "2026-12-23T00:00:00+00:00"}
        key, (title, body, _) = "B0000302/3", NOTICES["B0000302/3"]
        for n, (change, text) in enumerate((({"state": "deleted", "deletedAt": lost["lost"], "originals": [lost]}, "본문을 읽지 못함: 보관한 본문이 손상되어 없음"),
                                            ({"originals": [self.mini.put(body.encode()), lost]},
                                             "본문을 읽지 못함: 보관한 본문이 손상되어 없음 (이전에 받은 본문을 씀)"))):
            self.mini.kisa(**{key.replace("/", "_"): change})
            with contextlib.closing(sqlite3.connect(self.mini.build(NOW + timedelta(minutes=n + 1)) / "knowledge.db")) as db:
                marks = db.execute("SELECT detail ->> 'message' FROM issue JOIN entity e ON e.n = subject WHERE e.id = 'adv:KISA-B0000302-3'").fetchall()
                self.assertEqual(marks, [(text,)])
                self.assertEqual(db.execute("SELECT content_hash FROM record WHERE id = 'kisa:B0000302/3'").fetchone(),
                                 (kb.normalize.digest([title, "2026-01-02"]),))        # 없는 본문의 해시를 적지 않는다
        self.mini.kisa(B0000302_3={"originals": [lost]})
        self.assertRaisesRegex(collect.Fail, "보관한 원본이 없음", self.mini.build)

    def test_deny_list_is_checked(self):
        (self.mini.root / "curation").mkdir()
        path = self.mini.root / "curation/alias-deny.json"
        good = {"ids": ["GHSA-2222-2222-2222", "CVE-2026-13149"], "reason": "x", "url": "https://example.com", "by": "x", "date": "2026-12-24"}
        for text in ("null", "{}", "5"):
            path.write_text(text)
            self.mini.commit()
            self.assertRefused("alias-deny.json이 목록이 아님")
        for item, text in ((good | {"url": ""}, "alias-deny.json 항목이 틀림"), (good | {"ids": ["CVE-2026-13149"]}, "alias-deny.json 항목이 틀림"),
                           (good | {"ids": ["GHSA-2222-2222-2222", "CVE-2026-13148"]}, "쓰이지 않거나")):       # 번호를 잘못 적음
            path.write_text(json.dumps([item]))
            self.mini.commit()
            self.assertRefused(text)
        path.write_text(json.dumps([good]))
        self.mini.commit()
        with contextlib.closing(sqlite3.connect(self.mini.build() / "knowledge.db")) as db:
            self.assertEqual(db.execute("SELECT id FROM identifier JOIN entity ON n = entity WHERE value = 'GHSA-2222-2222-2222'").fetchone(),
                             ("vuln:GHSA-2222-2222-2222",))
        shutil.rmtree(self.mini.root / "curation")          # 폴더를 통째로 지운 것도 커밋하지 않은 변경이다
        self.assertRaisesRegex(collect.Fail, "커밋하지 않은", self.mini.snapshot)

    def test_denied_pair_joined_another_way(self):
        self.mini.repository_reset("ghsa", {f"advisories/github-reviewed/2026/01/{x['id']}/{x['id']}.json": json.dumps(x) for x in [
            *GHSAS, osv("GHSA-8888-8888-8888", ("npm", "z", "0", "1.0.0"), aliases=["GHSA-2222-2222-2222", "CVE-2026-13149"])]})
        (self.mini.root / "curation").mkdir()
        (self.mini.root / "curation/alias-deny.json").write_text(json.dumps([
            {"ids": ["GHSA-2222-2222-2222", "CVE-2026-13149"], "reason": "x", "url": "https://example.com", "by": "x", "date": "2026-12-24"}]))
        self.mini.commit()
        self.assertRefused("다른 길로 이어진")

    def test_table_mistakes_stop_the_build(self):
        good, other = TABLE[0], TABLE[1]
        for products, text in (
                ([good | {"versionGrammar": {}}], "칸이 틀림"), ([{k: v for k, v in good.items() if k != "reviewed"}], "칸이 틀림"), (["x"], "칸이 틀림"),
                ([good | {"evidence": []}], "항목이 틀림"), ([good | {"evidence": [{"id": "CVE-2021-44228", "sha256": "0" * 64}]}], "항목이 틀림"),
                ([good | {"evidence": [{"id": "KISA-B0000133-1", "sha256": "0"}]}], "항목이 틀림"), ([good | {"names": [" "]}], "항목이 틀림"),
                ([good | {"id": "Log4j"}], "항목이 틀림"), ([good | {"cpe": ["cpe:2.3:a:Apache:log4j"]}], "항목이 틀림"), ([good | {"cpe": ["cpe:2.3:a:apache"]}], "항목이 틀림"),
                ([good | {"about": ["KISA-1"]}], "항목이 틀림"), ([good | {"reviewed": None}], "항목이 틀림"),
                *(([good | change], "항목이 틀림") for change in (
                    {"reviewed": "아직"}, {"reviewed": "2026-02-30"}, {"reviewedBy": "-"}, {"reviewedBy": 1}, {"note": 1}, {"about": ["CVE-2026-2001"] * 2})),
                ([good, other | {"id": "log4j"}], "겹침: log4j"), ([good, other | {"cpe": good["cpe"]}], "겹침: cpe:2.3:a:apache:log4j"),
                ([good, other | {"names": ["APACHE  log4j"]}], "겹침: ('이름', 'apache log4j')"), ({}, "모양이 틀림")):
            self.mini.table(products, commit=False)
            with self.assertRaises(collect.Fail) as caught:
                kb.load_products(self.mini.root)
            self.assertIn(text, str(caught.exception))
        for more in ({"version": 2}, {"date": "어제"}, {"date": "2026-13-01"}, {"date": 1}, {"x": 1}):
            self.mini.table([good], commit=False, **more)
            self.assertRaisesRegex(collect.Fail, "모양이 틀림", kb.load_products, self.mini.root)
        self.mini.table([good | {"id": "Log4j"}])
        self.assertRaisesRegex(collect.Fail, "항목이 틀림", self.mini.snapshot)         # 오래 걸리는 일을 시작하기 전에 멈춘다
        for change in ({"about": ["CVE-1999-0001"]}, {"evidence": [{"id": "KISA-B0000133-99", "sha256": "0" * 64}]}):
            self.mini.table([good | change])
            self.assertRefused("자료에 없는 원문")

    def test_table_and_rule_disagree_and_things_to_look_at(self):
        """대응표가 이기고 이슈를 남긴다. 근거가 바뀌거나 CPE가 자료에 없으면 멈추지 않고 보고한다."""
        tangled(self.mini)                              # 같은 묶음의 앞쪽에 다른 주어가 있어야 이슈의 주장 번호를 제대로 시험한다
        self.mini.table([TABLE[0] | {"cpe": ["cpe:2.3:a:apache:log4j_core"], "about": ["CVE-2026-1002"], "evidence": [{"id": "KISA-B0000133-1", "sha256": "0" * 64}]},
                         entry("hancom", "한컴오피스", evidence="KISA-B0000133-2")])
        folder = self.mini.build()
        with contextlib.closing(sqlite3.connect(folder / "knowledge.db")) as db:
            found = [json.loads(x) for x, in db.execute("SELECT detail FROM issue WHERE kind = 'lint' AND detail LIKE '%KODA-PRODUCT%'")]
            self.assertEqual({x["message"] for x in found}, {"대응표는 product:log4j, 규칙 KISA-PRODUCT는 cpe:2.3:a:apache:log4j"})
            self.assertEqual(len(found), 2)
            for x in found:
                self.assertEqual(db.execute("SELECT object, record_id FROM claim_row WHERE n = ?", x["claims"]).fetchone(), ("product:log4j", "kisa:B0000133/1"))
        seen = {x["id"]: x["items"] for x in json.loads((folder / "validation-report.json").read_text())["checks"] if x["source"] == "curation"}
        self.assertEqual((seen["대응표를 만든 뒤 바뀐 근거 공지"], seen["자료에 없는 대응표의 CPE"], seen["철회되거나 삭제된 원문을 가리키는 대응표 항목"]),
                         ([["log4j", "KISA-B0000133-1"]], ["cpe:2.3:a:apache:log4j_core"], [["log4j", "CVE-2026-1002"]]))
        self.assertIn(["KISA-B0000133-2", "한컴오피스 보안 업데이트 권고"], seen["대응표 후보: 제목에 표의 이름이나 공급자가 있지만 이어지지 않은 KISA 공지"])
        self.assertIn(["한컴오피스 2022", ""], seen["대응표 후보: 표의 이름이나 공급자가 있지만 이어지지 않은 제품 이름"])
        kb.rebuild(self.mini.root, folder)

    def test_files_git_ignores_do_not_change_the_code(self):
        (self.mini.root / ".gitignore").write_text(".DS_Store\nraw/\nstate/\nbuild/\n.collector.lock\n")
        self.mini.commit()
        before = self.mini.snapshot()["builder"]["files"]
        (self.mini.root / "schema/.DS_Store").write_text("x")
        self.assertEqual(self.mini.snapshot()["builder"]["files"], before)
        self.assertIn("schema/knowledge.sql", before)

    def test_missing_source(self):
        (self.mini.root / "state/ghsa.json").unlink()
        self.assertRefused("한 번도 받지 못한 출처: ghsa")

    def test_uncommitted_code_and_curation(self):
        (self.mini.root / "knowledge_versions.py").write_text("x")
        self.assertRefused("커밋하지 않은")

    def test_old_required_source(self):
        self.assertRefused("cvelist: 자료가 오래됨", now=NOW + timedelta(days=4))

    def test_changed_original(self):
        path = self.mini.store.object(self.mini.store.source("kev")["runs"][0]["files"][0]["sha256"])
        path.write_bytes(path.read_bytes().replace(b"Known", b"Unkno"))
        self.assertRefused(path.name)

    def test_changed_git_object(self):
        folder = self.mini.store.raw / "git/ghsa/.git/objects"
        path = max((x for x in folder.rglob("*") if x.is_file()), key=lambda x: x.stat().st_size)
        path.chmod(0o644)
        path.write_bytes(path.read_bytes()[:-3])
        self.assertRefused("git fsck 실패")

    def test_git_tree_is_the_recorded_one(self):
        run = self.mini.store.source("rustsec")
        run["runs"][0]["git"]["tree"] = "0" * 40
        self.mini.store.write("rustsec", run)
        self.assertRefused("rustsec: 커밋의 트리가 기록과 다름")

    def test_lost_record_is_noticed(self):
        run = self.mini.store.source("kev")
        run["runs"][0]["counts"]["records"] = 2
        self.mini.store.write("kev", run)
        self.assertRefused("수집한 건수와 읽은 건수 kev")
        report, = (self.mini.root / "build").glob("failed-*.json")
        self.assertEqual([x["id"] for x in json.loads(report.read_text())["checks"] if x["status"] == "fail"], ["수집한 건수와 읽은 건수"])
        (self.mini.root / "curation").mkdir()               # 건수가 맞지 않는 것은 허용 기록으로도 넘기지 못한다
        (self.mini.root / "curation/overrides.json").write_text(json.dumps([{
            "source": "kev", "check": "수집한 건수와 읽은 건수", "input": kb.input_hash(self.mini.snapshot()["inputs"]["kev"]),
            "reason": "x", "url": "https://example.com", "by": "x", "date": "2026-12-24"}]))
        self.mini.commit()
        self.assertRefused("수집한 건수와 읽은 건수 kev")

    def test_lag_needs_a_record_bound_to_the_input(self):
        self.mini.nvd(NVDS[:-1])
        self.assertRefused("cvelist와 NVD 중 한쪽에만 있는 CVE nvd 1")
        entry = {"source": "nvd", "check": "cvelist와 NVD 중 한쪽에만 있는 CVE", "input": kb.input_hash(self.mini.snapshot()["inputs"]["nvd"]),
                 "reason": "x", "url": "https://example.com", "by": "x", "date": "2026-12-24"}
        (self.mini.root / "curation").mkdir()
        path = self.mini.root / "curation/overrides.json"
        path.write_text(json.dumps([entry | {"input": "0" * 64}]))
        self.mini.commit()
        self.assertRefused("한쪽에만 있는 CVE")
        path.write_text(json.dumps([entry]))
        self.mini.commit()
        folder = self.mini.build()
        self.assertEqual(json.loads((folder / "build-manifest.json").read_text())["overrides"], [entry])
        with contextlib.closing(sqlite3.connect(folder / "knowledge.db")) as db:
            self.assertEqual(db.execute("SELECT id FROM issue JOIN entity e ON e.n = subject WHERE issue.kind = 'source_lag'").fetchall(),
                             [("vuln:CVE-2026-2002",)])

    def test_quarantined_record_stops_or_is_noted(self):
        empty = {"cveMetadata": {"state": "PUBLISHED"}}
        broken = json.loads(json.dumps(CVES)) | {"CVE-2026-2001": empty | {"x": "GHSA-2222-2222-2222"}}
        self.mini.cvelist(broken)
        self.mini.table(TABLE)
        self.assertRefused("격리 비율 cvelist 1")
        limit, kb.QUARANTINE_LIMIT = kb.QUARANTINE_LIMIT, 1
        self.addCleanup(setattr, kb, "QUARANTINE_LIMIT", limit)
        folder = self.mini.build()
        report = {x["id"]: x for x in json.loads((folder / "validation-report.json").read_text())["checks"]}
        self.assertEqual(report["제목이나 설명을 읽지 못해 대응표와 맞춰 보지 못한 CVE"]["items"], ["CVE-2026-2001"])      # 대응표 후보를 찾다가 멈추지 않는다
        lost, = json.loads((folder / "quarantined-ids.json").read_text())
        self.assertEqual((lost["record_id"], lost["related_ids"]), ("cvelist:CVE-2026-2001", ["CVE-2026-2001", "GHSA-2222-2222-2222"]))
        build = kq.Build(folder, NOW)
        self.addCleanup(build.close)
        self.assertEqual({x["subject"] for x in kq.by_id(build, "CVE-2026-2001")["issues"] if x["kind"] == "quarantined"}, {"vuln:CVE-2026-2001"})
        # GitHub은 영향 없음이라고 하지만 격리된 레코드가 이 취약점을 언급하므로 영향 없음을 내지 않는다
        found, = kq.by_package(build, f"{BRACE}@2.1.7")["vulnerabilities"]
        self.assertEqual((found["result"], kq.reasons_of(found)), ("unknown", ["격리된 레코드 있음(1건)"]))
        # GitHub이 가리키는 CVE 자신이 격리되고 서로를 언급하지 않아도 같다
        self.mini.cvelist(json.loads(json.dumps(CVES)) | {"CVE-2026-13149": empty})
        build = kq.Build(self.mini.build(NOW + timedelta(minutes=1)), NOW)
        self.addCleanup(build.close)
        found, = kq.by_package(build, f"{BRACE}@2.1.7")["vulnerabilities"]
        self.assertEqual((found["id"], found["result"], kq.reasons_of(found)), ("CVE-2026-13149", "unknown", ["격리된 레코드 있음(1건)"]))

    def test_shipped_build_is_not_silently_ignored(self):
        (self.mini.root / "shipped.json").write_text("{}")
        self.assertRefused("반입한 빌드")


class PartsTest(unittest.TestCase):
    def test_unreadable_cve_does_not_stop_the_search(self):
        def boxes(cna, **more):
            return {"containers": {"cna": cna, **more}}
        good = boxes({"title": "x", "descriptions": [{"value": "Apache Log4j"}]})
        bad = [{}, [], None, {"containers": {}}, boxes(None), boxes({"title": 1}), boxes({"descriptions": None}), boxes({"descriptions": [{"lang": "en"}]}),
               boxes({"descriptions": [{"value": None}]}), boxes({}, adp=None), boxes({}, adp=[1])]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cves.zip"
            path.write_bytes(zipped({f"cves/CVE-2026-{n:04}.json": json.dumps(data) for n, data in enumerate([good, *bad, boxes({}), good])}
                                    | {"cves/CVE-2026-9999.json": "{", "cves/delta.json": "{}"}))
            self.assertEqual(kb.search_cves(path, 0, 1, {"products": TANGLED}),
                             (["CVE-2026-0000", "CVE-2026-0013"], [f"CVE-2026-{n:04}" for n in range(1, 12)] + ["CVE-2026-9999"]))

    def test_merge_aliases(self):
        states = {f"cvelist:CVE-2026-{n}": "active" for n in range(1, 5)} | {"cvelist:CVE-2026-9": "rejected"} | {
            f"ghsa:G{n}": "active" for n in range(40)} | {"ghsa:W": "withdrawn", "ghsa:A": "active"}
        def merge(*rows, deny=frozenset()):
            merged, rejected, _ = kb.merge_aliases([(a, b, "alias", f"ghsa:{a}") for a, b in rows], states, {"A"}, deny)
            return merged, [reason for _, reason in rejected]
        same = lambda first, *ids: dict.fromkeys(ids, first)
        self.assertEqual(merge(("G1", "CVE-2026-1"), ("G2", "G1")), (same("CVE-2026-1", "G1", "G2", "CVE-2026-1"), []))
        self.assertEqual(merge(("G1", "CAN-2001-1"), ("G1", "CVE-2026-1"))[0]["G1"], "CVE-2026-1")
        self.assertEqual(merge(("G1", "CVE-2026-1"), ("G2", "CVE-2026-2"), ("G2", "G1")), ({}, ["multi_cve"]))
        self.assertEqual(merge(("G1", "CVE-2026-9"), ("G2", "CVE-2026-8")), ({}, ["rejected_cve", "unknown_cve"]))
        self.assertEqual(merge(("W", "CVE-2026-1"), ("A", "G1")), ({}, []))
        self.assertEqual(merge(("G1", "A")), ({}, ["advisory"]))
        self.assertEqual(merge(*(("G0", f"G{n}") for n in range(1, 7)))[1], ["too_many_aliases"] * 6)
        self.assertEqual(len(merge(*(("G0", f"G{n}") for n in range(1, 6)))[0]), 6)
        chain = [(f"G{n}", f"G{n + 1}") for n in range(17)]
        self.assertEqual((len(merge(*chain[:15])[0]), merge(*chain[:16])), (16, ({}, ["too_many_members"])))
        self.assertEqual(merge(("G1", "PYSEC-2026-1"))[0]["PYSEC-2026-1"], "G1")           # 받지 않는 출처의 ID는 대표가 되지 않는다
        states["cvelist:CVE-2026-4"] = "quarantined"                                      # 격리 표시가 묶음 전체에 붙어야 한다
        self.assertEqual(merge(("G1", "CVE-2026-4")), (same("CVE-2026-4", "G1", "CVE-2026-4"), []))
        self.assertEqual(merge(("G1", "CVE-2026-1"), deny={frozenset(("CVE-2026-1", "G1"))}), ({}, ["denied"]))

    def test_cvss(self):
        """점수는 FIRST 규격 문서의 예와 널리 쓰는 벡터."""
        for vector, want in {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
                             "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4, "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N": 4.7,
                             "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1, "CVSS:3.1/AV:P/AC:L/PR:H/UI:R/S:U/C:N/I:N/A:N": 0.0,
                             "CVSS:3.1/AV:N": None, "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": None}.items():
            self.assertEqual(kb.cvss3(vector), want, vector)

    def test_identity_conflict_needs_the_same_type(self):
        def rows(*items):
            return [["vuln:CVE-2026-1000", "product_status", f"purl:pkg:{target}", f"{who}:x", "[]", who, "verbatim", json.dumps(
                {"unit": who, "intervals": []})] for who, target in items]
        found = lambda *items: [d["products"] for kind, _, d in kb.product_conflicts(list(enumerate(rows(*items))), []) if kind == "conflict_identity"]
        self.assertEqual(found(("github", "golang/a"), ("go-security", "golang/b")), [{"github": ["pkg:golang/a"], "go-security": ["pkg:golang/b"]}])
        self.assertEqual(found(("github", "golang/a"), ("github", "golang/b"), ("go-security", "golang/b")), [])
        self.assertEqual(found(("github", "npm/a"), ("rustsec", "cargo/a")), [])
        self.assertEqual(found(("debian", "deb/debian/a"), ("x", "deb/debian/b")), [])

    def test_kisa_name_must_be_the_product_with_or_without_the_vendor(self):
        def linked(name, *others):
            rows = [["vuln:CVE-2026-1000", "product_status", target, record, "[]", who, "verbatim", "{}"] for target, record, who in others]
            rows.append(["vuln:CVE-2026-1000", "fixed_in", "", "kisa:1", "[]", "kisa", "parsed:K7", json.dumps({"product": {"name": name}})])
            kb.link_kisa(rows)
            return rows[-1][2]
        httpd = ("cpe:2.3:a:apache:http_server", "nvd:1", "nist-nvd")
        for name, want in {"Apache HTTP Server": httpd[0], "http-server": httpd[0], "HTTP Server Pro": "", "Apache Server": "", "Apache": ""}.items():
            self.assertEqual(linked(name, httpd), want, name)
        kb.start_worker(frozenset({"nvd:W"}))
        self.addCleanup(kb.start_worker, frozenset())
        self.assertEqual(linked("HTTP Server", ("cpe:2.3:a:apache:http_server", "nvd:W", "nist-nvd")), "")
        self.assertEqual(linked("HTTP Server", ("cpe:2.3:a:apache:http_server", "kisa:2", "kisa")), "")

    def test_merge_bucket(self):
        def line(predicate, target, record, who, value, locator="[]"):
            return "\t".join(["vuln:CVE-2026-1000", predicate, target, record, locator, who, "verbatim", json.dumps(value)])
        score = lambda text: {"kind": "cvss", "version": "2.0", "baseScore": text}
        lines = [line("fixed_in", "", "kisa:1", "kisa", {"product": {"name": "B"}, "version": "1.0"}),
                 line("fixed_in", "cpe:2.3:a:a:a", "nvd:1", "nist-nvd", {"product": None, "version": "1.0"}),
                 line("product_status", "cpe:2.3:a:b:b", "nvd:1", "nist-nvd", {"product": None}, '["/a"]'),
                 line("product_status", "cpe:2.3:a:b:b", "cvelist:W", "cna:x", {"product": None}),
                 line("fixed_in", "cpe:2.3:a:a:a", "cvelist:W", "cna:x", {"product": None, "version": "9.0"}),       # 철회된 레코드
                 *(line("hasAssessment", "", f"{who}:1", who, score(text)).replace('": "', '":"') for who, text in (("x", "10"), ("y", "10.0")))]
        kb.start_worker(frozenset({"cvelist:W"}))
        self.addCleanup(kb.start_worker, frozenset())
        lint = ["vuln:CVE-2026-1000", "lint", "product_status", "nvd:1", ["/a"], {"rule": "x"}]
        out = kb.merge_bucket(([], lines + lines[:2], {}, [lint]))
        text = out["text"].split("\n")
        self.assertEqual((out["count"], out["duplicates"], text), (7, 2, sorted(text)))
        at = next(n for n, x in enumerate(text) if '["/a"]' in x)
        self.assertEqual(out["issues"], [("vuln:CVE-2026-1000", "lint", "product_status", {"rule": "x", "claims": [at]})])
        self.assertRaisesRegex(collect.Fail, "주장이 없는 주어", kb.merge_bucket, ([], lines, {}, [["vuln:CVE-2026-1001", *lint[1:]]]))

    def test_verdicts_conflict_only_when_opposite(self):
        def found(*uppers):
            rows = [["v", "product_status", "purl:pkg:npm/a", f"r{n}", "[]", f"w{n}", "verbatim", json.dumps({"unit": f"u{n}", "closure": closure,
                     "closureAllowed": True, "scheme": "npm", "intervals": [{"kind": "range", "parseStatus": "ok", "scheme": "npm", "start": None,
                     "startInclusive": None, "upper": upper, "upperKind": "fixed", "status": "affected", "from": "", "raw": {}}]})]
                    for n, (upper, closure) in enumerate(uppers)]
            return [d["version"] for kind, _, d in kb.product_conflicts(list(enumerate(rows)), []) if kind == "conflict_verdict"]
        self.assertEqual(found(("1.0.0", "unaffected"), ("2.0.0", "unaffected")), ["1.0.0"])
        self.assertEqual(found(("1.0.0", "unknown"), ("2.0.0", "unaffected")), [])

    def test_names_of_products(self):
        self.assertEqual(kb.product_names(r"cpe:2.3:a:apache:http_server"), {"http_server", "http server"})
        self.assertEqual(kb.product_names("purl:pkg:maven/org.x/y"), {"y", "org.x/y"})

    def test_counts(self):
        def failed(name="nvd", count=(1000, 1000, 0), notices=(), epss=()):
            entry = {"counts": {"records": count[0]}, "stale": False, "dataDate": "2026-12-23", "freshness": {}}
            states = {f"{x}:CVE-{n}": "active" for x in ("cvelist", "nvd") for n in range(100)} | {f"epss:CVE-{n}": "active" for n in epss}
            merge = SimpleNamespace(results=[], states=states, quarantine=[], records={}, alias_count={}, canonical=str,
                                    useless_deny=[], lost_aliases=[])
            numbers = Counter(dict(zip((f"입력 {name}", f"정규 {name}", f"격리 {name}"), count)))
            report = kb.Report([])
            with mock.patch.object(kb, "rows_of", return_value=notices):
                kb.check_counts(numbers, {"inputs": {name: entry}}, merge, {"issues": {}, "kisa": [], "count": Counter()}, report)
            return [x["id"] for x in report.failures()]
        self.assertEqual(failed(), [])
        self.assertEqual(failed(count=(1000, 998, 1)), ["입력 = 정규 + 격리 + 제외"])
        self.assertEqual([failed(count=(1000, 999, 1)), failed(count=(1000, 998, 2)), failed("kisa", (1000, 999, 1))], [[], ["격리 비율"], ["격리 비율"]])
        self.assertEqual([failed(epss=range(100)), failed(epss=range(101))], [[], ["cvelist에 없는 EPSS의 CVE"]])
        for tables, want in ((12, []), (11, ["KISA 최근 공지 30건 중 버전 표가 있는 공지"])):
            self.assertEqual(failed(notices=[["2026-12-01", n, n < tables, 1, 1] for n in range(30)]), want)

    def test_override_is_only_for_a_source_limit(self):
        report = kb.Report([{"source": "nvd", "check": "a"}, {"source": None, "check": "b"}])
        report.add("a", 1, 0, False, "nvd")
        report.add("a", 1, 0, False, "ghsa")
        report.add("b", 1, 0, False)
        report.add("a", 1, 0, False, "nvd", final=True)             # 건수가 맞지 않는 것은 허용할 수 없다
        self.assertEqual([x["status"] for x in report.checks], ["overridden", "fail", "fail", "fail"])

    def test_dead_worker_ends_the_build(self):
        with self.assertRaises(BrokenProcessPool), kb.Workers(1, kb.multiprocessing.get_context("spawn")) as pool:
            list(pool.map(os._exit, [1, 1]))

    def test_no_space(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(kb, "ROOT", Path(folder)), \
                mock.patch.object(kb.shutil, "disk_usage", return_value=SimpleNamespace(free=10**9)), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(kb.main([]), 2)
        self.assertIn("남은 공간이 부족함", err.getvalue())

    def test_fixed_conflict_in_notation_only(self):
        def found(kind, *versions):
            rows = [["v", "fixed_in", f"purl:pkg:{kind}", f"r{n}", "[]", f"w{n}", "verbatim", json.dumps({"version": x})] for n, x in enumerate(versions)]
            return [d["notation_only"] for _, _, d in kb.fixed_conflicts(list(enumerate(rows)))]
        self.assertEqual([found("golang/a", "v1.2.0", "1.2.0"), found("golang/a", "1.2.0", "1.2.1"), found("golang/a", "1.2.0", "1.2.0"),
                          found("pypi/a", "1.0", "1.0.0")], [[True], [False], [], [True]])


if __name__ == "__main__":
    unittest.main()
