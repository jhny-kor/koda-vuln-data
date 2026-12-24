"""knowledge.db를 읽는 명령과 함수. 조회식은 자료 명세서 9절, 요약과 표시는 설계서 10.5절, 명령은 10.8절.

    python3 knowledge_query.py <빌드 폴더> <CVE·GHSA·KISA 번호 | pkg:… | cpe:2.3:… | 제품 이름>… [--json]

이 명령과 Tracker가 같은 파일을 쓴다. 이 저장소에서 고치고 Tracker에 바이트가 같은 복사본을 둔다. 표준 라이브러리와 knowledge_versions.py만 쓴다.
"""
import argparse
import hashlib
import json
import re
import signal
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

try:
    from . import knowledge_versions as versions  # Tracker의 꾸러미 안에서
except ImportError:
    import knowledge_versions as versions

SCHEMA_MAJOR = "1"
VECTORS = Path(__file__).resolve().with_name("schema") / "version-vectors.json"
MAX_BUILD_DAYS, MAX_LENGTH, MAX_SECONDS, SHOW = 30, 64 << 20, 60, 20

BY_ID = """\
WITH v AS (SELECT entity AS n FROM identifier WHERE value = :id),
     s AS (SELECT n, 'self' AS via FROM v
           UNION ALL SELECT c.subject, min(c.predicate) FROM claim c JOIN v ON c.object = v.n
                 WHERE c.predicate IN ('describes', 'mentions') GROUP BY c.subject),  -- 둘 다 있으면 describes
     hit AS (SELECT c.n, s.via FROM s JOIN claim c ON c.subject = s.n
                 AND (s.via = 'self' OR c.predicate NOT IN ('describes', 'mentions') OR c.object IN (SELECT n FROM v))
           UNION SELECT c.n, 'self' FROM v JOIN claim h ON h.subject = v.n AND h.predicate = 'hasNotice'
                 JOIN claim c ON c.record = h.record)  -- 공지 번호로 찾으면 그 공지의 모든 주장
SELECT hit.via, c.* FROM hit JOIN claim_row c ON c.n = hit.n
ORDER BY hit.via, c.predicate, c.asserter, c.n;
"""
CONDITION = """\
SELECT k.content FROM condition k JOIN record r ON r.n = k.record
WHERE r.id = :record_id AND k.locator = :ref;
"""
IDS = """\
SELECT e.id, e.kind, e.label, d.value AS any_id
FROM identifier x JOIN entity e ON e.n = x.entity JOIN identifier d ON d.entity = e.n
WHERE x.value = :id ORDER BY d.value;
"""
ISSUES = """\
WITH v AS (SELECT entity AS n FROM identifier WHERE value = :id)
SELECT e.id AS subject, i.kind, i.predicate, i.detail FROM issue i JOIN entity e ON e.n = i.subject
WHERE i.subject IN (SELECT n FROM v
  UNION SELECT c.subject FROM claim c JOIN v ON c.object = v.n WHERE c.predicate IN ('describes', 'mentions')
  UNION SELECT c.object FROM claim c JOIN v ON c.subject = v.n WHERE c.predicate IN ('describes', 'mentions'))
ORDER BY i.n;
"""
BY_NAME = """\
SELECT x.key AS name, e.id AS entity_id, count(*) OVER () AS total
FROM name_index x JOIN entity e ON e.n = x.entity WHERE instr(x.key, :key) > 0
ORDER BY x.key <> :key, x.key, e.id LIMIT :limit;
"""
BY_NAMED = """\
SELECT name_key AS name, vendor_key AS vendor, count(*) AS records, count(*) OVER () AS total
FROM named_product WHERE instr(name_key, :key) > 0 GROUP BY name_key, vendor_key
ORDER BY name_key <> :key, name_key, vendor_key LIMIT :limit;
"""
NAMED_CLAIMS = """\
SELECT c.* FROM named_product u JOIN claim k ON k.record = u.record JOIN claim_row c ON c.n = k.n
WHERE u.name_key = :name AND u.vendor_key = :vendor
  AND k.predicate IN ('product_status', 'fixed_in', 'hasNotice') ORDER BY c.n;
"""
NOTICES = """\
SELECT c.*, k.record IN (SELECT record FROM named_product WHERE instr(replace(name_key, ' ', ''), replace(:key, ' ', '')) > 0) AS in_table
FROM entity e JOIN claim k ON k.subject = e.n AND k.predicate = 'hasNotice' JOIN claim_row c ON c.n = k.n
WHERE e.id GLOB 'adv:KISA-*' ORDER BY c.n;
"""
CELLS = """\
SELECT DISTINCT r.id AS record_id, x.value ->> 'header' AS header, x.value ->> 'text' AS text
FROM record r JOIN claim c ON c.record = r.n, json_each(c.value, '$.context') x
WHERE r.id GLOB 'kisa:*' AND c.predicate IN ('product_status', 'fixed_in');
"""
BY_PRODUCT = """\
WITH p AS (SELECT n FROM entity WHERE id = :product UNION SELECT entity FROM identifier WHERE value = :product),
     t AS (SELECT n FROM p UNION SELECT e.n FROM p JOIN identifier i ON i.entity = p.n JOIN entity e ON e.id = i.value)  -- 대응표 제품이면 그 CPE도
SELECT DISTINCT s.id AS subject FROM claim c JOIN entity s ON s.n = c.subject
WHERE c.object IN (SELECT n FROM t)
  AND c.predicate IN ('product_status', 'fixed_in', 'informational', 'affects', 'doesNotAffect', 'fixedIn', 'underInvestigationFor')
ORDER BY s.id;
"""
SPEC_QUERIES = (BY_ID, CONDITION, IDS, ISSUES, BY_NAME, BY_NAMED, NAMED_CLAIMS, NOTICES, CELLS, BY_PRODUCT)   # 명세서와 글자까지 같다(시험에서 확인)

ID_FORMS = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|GO-[0-9]{4}-[0-9]{4,}|RUSTSEC-[0-9]{4}-[0-9]{4}"
                      r"|DSA-[0-9]+-[0-9]+|KISA-B[0-9]{7}-[0-9]{1,12}|CWE-[0-9]+|CAPEC-[0-9]+")
PRODUCT_FORMS = re.compile(r"(product:[a-z0-9-]+|cpe:2\.3:[aho](?::(?:\\.|[^:\\])+){2})((?::(?:\\.|[^:\\])+)*)")
KNOWN = {"hasNotice", "describes", "mentions", "product_status", "fixed_in", "informational", "hasWeakness", "hasAttackPattern", "hasAssessment",
         "catalogEntry", "withdrawn", "replacedBy", "hasTag", "hasReference"}
WHO = {"nist-nvd": "NVD", "github": "GitHub", "kisa": "KISA", "cisa-kev": "CISA KEV", "first-epss": "FIRST EPSS", "mitre": "MITRE",
       "cve-program": "CVE Program", "go-security": "Go", "rustsec": "RustSec", "debian": "Debian", "alpine": "Alpine", "koda-curation": "KODA 대응표"}
ADP = {"134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA", "af854a3a-2127-422b-91ae-364da2661108": "CVE Program",      # CVE 레코드의 shortName
       "0b0ca135-0b70-47e7-9f44-1890c2a1c46c": "Red Hat", "0b142b55-0307-4c5a-b3c9-f314f3fb7c5e": "Siemens"}
ORDER = ["vendor:", "cna:", "github", "go-security", "rustsec", "debian", "alpine", "adp:", "nist-nvd", "kisa"]   # 표시 순서일 뿐이다
RESULT = {"affected": "영향", "unaffected": "영향 없음", "unknown": "알 수 없음", "not_evaluable": "판정 불가", None: "판정 없음"}
NAMING = {"항목", "구분", "대상", "도구", "서비스명", "제품ID", "제품명-모듈명"}    # KISA 표에서 역할은 없지만 제품을 적은 열
GONE = {"withdrawn": "철회됨", "rejected": "철회됨", "removed_at_source": "원문 삭제됨"}


class Refused(Exception):
    """열 수 없는 빌드이거나 잘못된 입력."""


class Build:
    """해시를 확인한 빌드 하나. 서명은 확인하지 않는다.

    hashed: 부르는 쪽이 서명과 해시를 이미 확인했으면 True(Tracker). 그때는 knowledge.db를 다시 읽어 해시하지 않는다.
    """

    def __init__(self, folder, now=None, *, hashed=False):
        folder = Path(folder)
        try:
            self.manifest = json.loads((folder / "build-manifest.json").read_text(encoding="utf-8"))
            wanted, path = self.manifest["files"]["knowledge.db"], (folder / "knowledge.db").resolve()
            self.now = now or datetime.now(UTC)
            self.age = self.now - moment(self.manifest["built_at"])
            self.old = self.age > timedelta(days=MAX_BUILD_DAYS)
            self.stale = [source["id"] for source in self.manifest["sources"] if self.now - moment(
                source["checked_at" if source["freshness"]["basis"] == "checkedAt" else "data_date"]) > timedelta(days=source["freshness"]["max_age_days"])]
            actual = wanted
            if not hashed:
                with open(path, "rb") as file:
                    actual = hashlib.file_digest(file, "sha256").hexdigest()
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise Refused(f"빌드를 읽지 못함: {error}") from None
        if actual != wanted:
            raise Refused("knowledge.db의 SHA-256이 매니페스트와 다름. 열지 않음")
        self.db = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.row_factory = sqlite3.Row
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_LENGTH)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100)
        self.db.set_progress_handler(lambda: time.monotonic() > self.deadline, 1_000_000)
        self.deadline, self.counted = time.monotonic() + MAX_SECONDS, {}
        meta = dict(self.db.execute("SELECT key, value FROM meta").fetchall())
        if any(self.manifest.get(key) != meta.get(key) for key in ("build_id", "logical_hash")):
            self.close()
            raise Refused("매니페스트와 knowledge.db가 서로 다른 빌드의 것임")
        if meta.get("schema_version", "").partition(".")[0] != SCHEMA_MAJOR:
            self.close()
            raise Refused(f"읽을 수 없는 스키마 버전: {meta.get('schema_version')}")
        self.same_comparator = (meta["comparator_version"], meta["comparator_vectors_sha256"]) == (
            versions.COMPARATOR_VERSION, hashlib.sha256(VECTORS.read_bytes()).hexdigest() if VECTORS.exists() else None)
        self.judges = self.same_comparator and not self.old             # 빌더가 미리 낸 판정(판정 충돌)을 보여 줘도 되는지

    def close(self):
        self.db.close()

    def run(self, sql, **arguments):
        self.deadline = time.monotonic() + MAX_SECONDS
        return [dict(row) for row in self.db.execute(sql, arguments)]

    def scan(self, sql, **arguments):
        """주장을 하나씩. 많은 주장을 훑을 때 쓴다(windows server 2019의 23만 행을 모두 모으면 1.6GB)."""
        self.deadline = time.monotonic() + MAX_SECONDS
        for row in self.db.execute(sql, arguments):
            yield dict(row) | {"value": row["value"] and json.loads(row["value"]), "locator": json.loads(row["locator"]),
                               "record_locator": json.loads(row["record_locator"])}

    def claims(self, sql, **arguments):
        return list(self.scan(sql, **arguments))

    def issues(self, ident):
        rows = [row | {"detail": json.loads(row["detail"])} for row in self.run(ISSUES, id=ident)]
        return [row if self.judges or row["kind"] != "conflict_verdict" else row | {"detail": row["detail"] | {"verdicts": []}} for row in rows]

    def condition(self, claim):
        """주장의 조건 원문. 조건이 없으면 None."""
        condition = claim["value"].get("condition")
        if condition and "ref" in condition:
            return json.loads(self.run(CONDITION, record_id=claim["record_id"], ref=condition["ref"])[0]["content"])
        return condition

    def described(self, advisory):
        """권고가 다루는 취약점의 엔터티 ID."""
        if advisory not in self.counted:
            self.counted[advisory] = [row["id"] for row in self.run(
                "SELECT DISTINCT o.id FROM claim c JOIN entity s ON s.n = c.subject JOIN entity o ON o.n = c.object "
                "WHERE s.id = :id AND c.predicate = 'describes' ORDER BY o.id", id=advisory)]
        return self.counted[advisory]


def moment(text):
    """시각이나 날짜. 날짜만 있으면 그날 0시(UTC)로 본다."""
    value = datetime.fromisoformat(text)
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# ── 요약 (설계서 10.5절) ──────────────────────────────

def loose(text):
    """이름이 같은 진술을 골라 보여 줄 때만 쓰는 느슨한 비교. 제품을 잇는 데 쓰지 않는다."""
    return re.sub(r"[\s_\-./:]+", "-", versions.name_key(text))


def product_names(product):
    """제품 ID(PURL이나 CPE)의 이름들. 대응표 제품의 이름은 자료에 따로 있다."""
    if product.startswith("product:"):
        return set()
    if product.startswith("cpe:"):
        return {re.sub(r"\\(.)", r"\1", re.split(r"(?<!\\):", product)[4])}
    kind, namespace, name, _, _ = versions.split_purl(product.partition(":")[2])
    whole = f"{namespace}/{name}" if namespace else name
    if kind == "golang" and namespace and re.fullmatch("v[0-9]+", name):                  # …/containerd/v2의 이름은 v2가 아니다
        name = namespace.rpartition("/")[2]
    return {name, whole}


def spoken_names(ident):
    """CPE의 제품을 이름으로 적을 때의 표기: 제품, 공급자와 제품. 레코드 수를 세고 공지를 찾는 데만 쓰고 제품을 잇는 데 쓰지 않는다."""
    vendor, product = (re.sub(r"\\(.)", r"\1", part).replace("_", " ") for part in re.split(r"(?<!\\):", ident)[3:5]) if ident.startswith("cpe:") else ("", "")
    return {product, f"{vendor} {product}"} if product else set()


def component_names(target):
    names = product_names(target.product)
    if target.type == "golang":
        short = re.sub(r"[/.]v[0-9]+$", "", max(names, key=len))
        names |= {short, short.rpartition("/")[2]}
    return {loose(name) for name in names}


def statement_names(claim):
    product = claim["value"]["product"] or {}
    names = {product[key] for key in ("name", "packageName") if product.get(key)}
    return {loose(name) for name in names | (product_names(claim["object"]) if claim["object"] else set())}


def product_key(claim):
    """진술을 셀 때 쓰는 제품: 연결된 제품 ID, 없으면 원문 제품 값 전체."""
    return claim["object"] or json.dumps(claim["value"]["product"], ensure_ascii=False, sort_keys=True)


def summarize(claims, issues, target, *, evaluate=True):
    """취약점(또는 CVE가 적히지 않은 권고) 하나에 대한 이 구성요소의 판정.

    claims: 9.1절 조회 결과. 언급만 한 공지(mentions)의 주장은 쓰지 않는다.
    """
    claims = [claim for claim in claims if claim["via"] != "mentions"]
    statements = [claim for claim in claims if claim["predicate"] == "product_status"]
    active = [claim for claim in statements if claim["state"] == "active"]
    quarantined = [issue for issue in issues if issue["kind"] == "quarantined"]
    units, used, unused = defaultdict(list), [], []
    for claim in active:
        judges = claim["object"] == target.product and "KISA-PRODUCT" not in claim["derivation"]
        (used if judges else unused).append(claim)
        if judges and evaluate:
            units[claim["asserter"], claim["record_id"], claim["value"]["unit"]].append((claim, versions.verdict(claim, target)))
    judged = []
    for (who, record, _), found in units.items():
        result, mixed = versions.combine([verdict.result for _, verdict in found])
        reasons = sorted({verdict.reason or ("수정 버전 없음(미해결 또는 검토 중)" if who == "debian" else "이 버전의 상태를 알 수 없음")
                          for _, verdict in found if verdict.result in ("not_evaluable", "unknown")})
        judged.append({"asserter": who, "record_id": record, "result": result, "mixed": sorted({v.result for _, v in found}) if mixed else None,
                       "conditional": any(v.conditional for _, v in found), "reasons": reasons, "claims": [claim for claim, _ in found],
                       "if_met": [claim for claim, verdict in found if verdict.conditional]})
    results = {unit["result"] for unit in judged}
    withdrawn = [claim for claim in statements if claim["state"] in GONE and claim["object"] == target.product]
    distro = [unit for unit in judged if unit["asserter"] in ("debian", "alpine")]
    fixed = [claim for claim in claims if claim["predicate"] == "fixed_in" and claim["asserter"] != "kisa" and claim["state"] == "active"
             and claim["object"] == target.product]
    strange = [claim for claim in claims if claim["predicate"] not in KNOWN and claim["state"] == "active"]
    only_if = None
    if distro and not quarantined and not strange and all(x["result"] == "not_evaluable" and any("패키지라면" in reason for reason in x["reasons"]) for x in distro):
        repaired = sorted({claim["value"]["version"] for claim in fixed if claim["asserter"] in ("debian", "alpine") and claim["value"]["version"]})
        only_if = distro[0]["reasons"][0] + (f"(수정 버전 {', '.join(repaired)})" if repaired else "")
    result = ("affected" if "affected" in results else None if not used or not evaluate else
              "unaffected" if results == {"unaffected"} and not quarantined and not strange else "unknown")
    names = component_names(target)
    return {"result": result, "units": judged, "only_if": only_if if result == "unknown" else None, "quarantined": len(quarantined), "strange": strange,
            "no_claims": not used, "withdrawn": withdrawn, "used": used, "fixed": fixed,
            "unused": sorted({(claim["asserter"], product_key(claim)) for claim in unused}),
            "same_name": [claim for claim in unused if names & statement_names(claim)],
            "kisa": [claim for claim in claims if claim["predicate"] == "fixed_in" and claim["asserter"] == "kisa"]}


def judge(build, ident, claims, issues, target, *, evaluate=True):
    """취약점 하나에 대한 판정과 그 옆에 함께 보여 줄 것. 자료가 오래됐으면 영향 없음이라는 말을 숨긴다."""
    summary = summarize(claims, issues, target, evaluate=evaluate)
    if build.old and summary["result"] == "unaffected":
        summary["result"], summary["hidden"] = None, "자료 오래됨"
    if summary["only_if"] and (build.old or {unit["asserter"] for unit in summary["units"]} & {"debian", "alpine"} & set(build.stale)):
        summary["only_if"], summary["hidden"] = None, "자료 오래됨"
    advisories = {claim["subject"] for unit in summary["units"] if unit["result"] == "affected" for claim in unit["claims"]
                  if claim["subject"].startswith("adv:")}
    for unit in summary["units"]:
        unit["conditions"] = [x for claim in unit.pop("if_met") for x in (
            build.condition(claim), {"platforms": claim["value"].get("platforms")}) if x and any(x.values())]
    return {"id": ident, **summary, "issues": issues, "old": build.old,
            "gone": [claim for claim in claims if claim["predicate"] == "withdrawn" and claim["via"] == "self"],
            "informational": [claim for claim in claims if claim["predicate"] == "informational" and claim["object"] == target.product],
            "shared": {advisory[4:]: len(build.described(advisory)) for advisory in sorted(advisories)},
            "notices": notices(claims)}


def headline(x):
    """judge의 결과를 한 줄로: 판정과 그 주체, 충돌."""
    by_result = defaultdict(list)
    for unit in x["units"]:
        by_result[unit["result"]].append(who(unit["asserter"]))
    if x["result"] in ("affected", "unaffected"):
        head = f"{RESULT[x['result']]}({', '.join(dict.fromkeys(by_result[x['result']]))})"
    elif x["result"] == "unknown":
        head = "알 수 없음: " + (x["only_if"] or x.get("hidden") or "; ".join(reasons_of(x)))
    elif x["no_claims"]:
        head = ("판정하지 못함" if x["strange"] else "철회된 주장만 있음" if x["withdrawn"] else "이 제품에 대한 주장 없음" if not x["informational"] else
                "알림만 있음" if any(claim["state"] == "active" for claim in x["informational"]) else "철회된 알림만 있음")
    else:
        head = x.get("hidden") or "판정하지 않음"
    if {"affected", "unaffected"} <= by_result.keys():
        head += " [판정이 서로 충돌]"
    return head + "".join(f"; {who(unit['asserter'])} 원소 간 불일치" + (f"({' / '.join(RESULT[r] for r in unit['mixed'])})" if not x["old"] else "")
                          for unit in x["units"] if unit["mixed"])


UNREAD = {"version_syntax": "버전 표기가 그 체계에 맞지 않음", "sentence": "버전 칸에 문장이 적힘", "wildcard": "버전에 뜻을 알 수 없는 *가 있음",
          "scheme_unknown": "버전 체계를 알 수 없음", "sort_failed": "범위의 앞뒤가 맞지 않음", "missing_version_type": "버전 체계가 적히지 않음",
          "custom_ranges": "따로 적힌 범위는 읽지 못함", "limit_event": "범위의 끝을 읽지 못함"}      # parseStatus(명세서 5.3절)


def reasons_of(summary):
    """unknown인 이유를 주체와 함께. 배포판의 "…패키지라면 영향 없음"은 only_if일 때만 쓸 수 있는 말이다."""
    out = [f"{who(unit['asserter'])}: {', '.join(', '.join(UNREAD.get(part, part) for part in reason.split(', ')) for reason in unit['reasons'])}".replace("의 패키지라면 영향 없음", "의 것인지 확인하지 못함") for unit in summary["units"] if unit["reasons"] and unit["result"] != "affected"]
    if summary["quarantined"]:
        out.append(f"격리된 레코드 있음({summary['quarantined']}건)")
    if summary["strange"]:
        out.append(strange_text(summary["strange"]))
    return list(dict.fromkeys(out))


# ── 찾기 ──────────────────────────────────────────────

def standard_id(text):
    """번호의 표준 표기: GHSA는 뒤가 소문자이고 나머지는 대문자다."""
    return "GHSA" + text[4:].lower() if text.upper().startswith("GHSA-") else text.upper()


def classify(build, text):
    """입력을 (종류, 찾을 값)으로. 종류는 id, package, product, name."""
    text = text.strip()
    if text[:4].lower() == "pkg:":
        text = "pkg:" + text[4:]
        if not versions.split_purl(text):
            raise Refused(f"PURL 문법에 맞지 않음: {text}")
        return "package", text
    if PRODUCT_FORMS.fullmatch(text.lower()):
        return "product", text.lower()
    if build.run("SELECT 1 FROM identifier i JOIN entity e ON e.n = i.entity WHERE value = :id AND kind <> 'product'", id=text):
        return "id", text
    if ID_FORMS.fullmatch(standard_id(text)):
        return "id", standard_id(text)
    if not versions.name_key(text).strip():
        raise Refused("빈 이름으로는 찾지 않음")
    return "name", text


def find(build, text):
    kind, value = classify(build, text)
    return {"input": text, "kind": kind} | {"id": by_id, "package": by_package, "product": by_product, "name": by_name}[kind](build, value)


def by_id(build, ident):
    ids = build.run(IDS, id=ident)
    if not ids:
        return {"id": ident, "found": False}
    return {"id": ident, "found": True, "entity": ids[0]["id"], "entity_kind": ids[0]["kind"], "label": ids[0]["label"],
            "ids": [row["any_id"] for row in ids], "claims": build.claims(BY_ID, id=ident), "issues": build.issues(ident)}


def subjects_of(build, product):
    """제품에 대한 주장이 있는 취약점의 ID. 권고는 다루는 취약점으로 바꾸고, 다루는 것이 없으면 권고 자신."""
    found = {}
    for row in build.run(BY_PRODUCT, product=product):
        subject = row["subject"]
        targets = build.described(subject) if subject.startswith("adv:") else [subject]
        for target in [x for x in targets if not x.startswith("vuln:KISA-")] or [subject]:
            found[target.partition(":")[2]] = target
    return sorted(found)


def label_of(build, ident):
    return next((row["label"] for row in build.run(IDS, id=ident)), None)


def by_package(build, text, *, pick=list):
    """pick: 번호 목록에서 읽을 것만 고르는 함수. 화면이 쪽을 나눌 때 쓴다(Debian linux는 2만 건). total은 고르기 전의 수다."""
    target = versions.component(text)
    evaluate = bool(target.version) and build.same_comparator
    out = {"product": target.product, "version": target.version, "note": target.note, "evaluated": evaluate,
           **left_out(build, product_names(target.product)), "total": len(idents := subjects_of(build, target.product)), "vulnerabilities": []}
    for ident in pick(idents):
        claims, issues = build.claims(BY_ID, id=ident), build.issues(ident)
        out["vulnerabilities"].append(judge(build, ident, claims, issues, target, evaluate=evaluate) | {"label": label_of(build, ident)})
    order = {"affected": 0, "unknown": 1, "unaffected": 2, None: 3}
    out["vulnerabilities"].sort(key=lambda x: (order[x["result"]], x["id"]))
    return out | {"found": bool(out["vulnerabilities"])}


def by_name(build, text, vendor=None, *, pick=list, limit=-1):
    """이름으로. vendor: 이름만 있는 제품 가운데 하나를 골랐을 때 그 공급자의 이름 키(없으면 빈 글자). pick은 by_package와 같다."""
    key = versions.name_key(text)
    linked, named = build.run(BY_NAME, key=key, limit=limit), build.run(BY_NAMED, key=key, limit=limit)
    exact = [row for row in linked if row["name"] == key]
    if vendor is not None:
        exact = [row for row in named if (row["name"], row["vendor"]) == (key, vendor)]
    elif len(table := [row for row in exact if row["entity_id"].startswith("product:")]) == 1:
        exact = table                                   # 대응표는 이름만 적힌 진술까지 이미 이었다
    else:
        exact += [row for row in named if row["name"] == key]
    about = written(spelled(build, key))
    out = {"key": key, "found": bool(linked or named or about), "linked": linked, "named": named, "notices": about, "subjects": None}
    if len(exact) == 1:
        row = exact[0]
        out["exact"] = row
        if "entity_id" in row:
            out |= about_product(build, row["entity_id"], pick)
            if "product" in out:
                out["notices"] = dict(sorted((about | naming(build, out["product"]["names"])).items()))
        else:
            kept, read, out["subjects"] = defaultdict(set), set(), []                     # 번호만 남기고, 고른 취약점만 9.1절로 읽는다
            for claim in build.scan(NAMED_CLAIMS, name=row["name"], vendor=row["vendor"]):
                product = claim["value"].get("product") or {}
                if claim["predicate"] == "hasNotice" or (versions.name_key(product.get("name") or ""), versions.name_key(
                        product.get("vendor") or "")) == (row["name"], row["vendor"]):
                    kept[claim["subject"].partition(":")[2]].add(claim["n"])
                    read |= with_versions([[claim]])
            out["total"] = len(kept)
            for ident in pick(sorted(kept)):
                rows = build.claims(BY_ID, id=ident)
                out["subjects"].append(subject_row(build, ident, [claim for claim in rows if claim["n"] in kept[ident]], notices(rows), read))
    return out


def with_versions(groups):
    """영향·해결 버전으로 읽은 칸이 있는 레코드. 대응표는 버전을 말하지 않는다."""
    return {claim["record_id"] for claims in groups for claim in claims if claim["predicate"] != "hasNotice" and claim["asserter"] != "koda-curation"}


def subject_row(build, ident, claims, found, read):
    """제품에서 찾은 취약점 하나. unread: 관련 공지가 있는데 읽은 버전 칸이 없어 원문에서 확인해야 함."""
    return {"id": ident, "claims": claims, "issues": build.issues(ident), "notices": found,
            "unread": bool(found) and read.isdisjoint(claim["record_id"] for claim in claims)}


def spelled(build, key):
    """제목이나 제품 표에 이 글자가 있는 KISA 공지의 주장. 공백은 보지 않는다. key가 비었으면 모든 공지."""
    has = lambda text: key.replace(" ", "") in versions.name_key(text).replace(" ", "")
    cells = {row["record_id"] for row in build.run(CELLS) if has(row["text"])}
    return [claim for claim in build.claims(NOTICES, key=key) if claim.pop("in_table") or claim["record_id"] in cells or has(claim["value"]["title"])]


def written(claims):
    """제목이나 제품 표의 글자로 찾은 KISA 공지. CVE도 제품 표도 없는 공지는 제목으로만 찾을 수 있다. 제목에서 제품을 정하지는 않는다(설계서 8.7절 7번)."""
    return {ident: {k: v for k, v in x.items() if k not in ("affected", "fixed")}                      # 칸은 읽지 않아 세지 않는다
            for ident, x in notices([claim | {"via": "self"} for claim in claims]).items()}


def naming(build, names):
    """제목이나 제품 표에 이 이름들 가운데 하나가 낱말로 있는 KISA 공지."""
    has = versions.name_finder(names)
    tables = {row["id"] for row in build.run("SELECT r.id, p.name_key FROM named_product p JOIN record r ON r.n = p.record WHERE r.id GLOB 'kisa:*'")
              if has(row["name_key"])}
    tables |= {row["record_id"] for row in build.run(CELLS) if row["header"] in NAMING and has(versions.name_key(row["text"]))}
    return written([claim for claim in spelled(build, "") if claim["record_id"] in tables or has(versions.name_key(claim["value"]["title"]))])


def left_out(build, names):
    """제품 ID로 찾을 때 나오지 않는 레코드의 수: 이름만 같은 것과 격리된 것(명세서 9.3절)."""
    count, = build.run("SELECT count(DISTINCT record) AS n FROM named_product WHERE name_key IN (SELECT value FROM json_each(:names))",
                       names=json.dumps(sorted(map(versions.name_key, names))))
    lost, = build.run("SELECT count(*) AS n FROM record WHERE state = 'quarantined'")
    return {"same_name_records": count["n"], "quarantined_records": lost["n"]}


def by_product(build, text, *, pick=list):
    """제품 ID로. 대응표에 든 CPE는 대응표의 제품으로 찾는다. CPE 이름 전체를 넣으면 제품까지만 쓴다."""
    ident, rest = PRODUCT_FORMS.fullmatch(text).groups()
    rows = build.run("SELECT e.id FROM identifier i JOIN entity e ON e.n = i.entity WHERE i.value = :id AND e.kind = 'product' "
                     "UNION ALL SELECT id FROM entity WHERE id = :id AND kind = 'product'", id=ident)
    out = {"product_id": ident, "version_ignored": bool(rest), "subjects": None} | (about_product(build, rows[0]["id"], pick) if rows else {})
    names = out["product"]["names"] if "product" in out else spoken_names(ident)
    out |= {"notices": naming(build, names)} | left_out(build, names)
    if "product" in out:
        del out["same_name_records"]                       # 대응표는 이름만 적힌 진술을 이미 이었다. 못 이은 것은 빌드 보고서에 있다
    return out | {"found": bool(out["subjects"])}          # 이름이 같은 공지가 있다고 이 제품을 찾은 것은 아니다


def about_product(build, product, pick=list):
    """제품 하나의 자료: 취약점마다 이 제품의 주장. 대응표가 번호로 이은 원문(about)은 어느 진술이 이 제품의 것인지 몰라 제품 진술을 모두 준다.

    pick은 by_package와 같다. 대응표 제품은 고르지 않고 모두 읽는다. 읽은 버전 칸이 있는지를 그 제품의 취약점 전체에서 보기 때문이다.
    """
    out = {"product": table_product(build, product)} if product.startswith("product:") else {}
    same, idents, found = {product, *out.get("product", {}).get("ids", ())}, subjects_of(build, product), {}
    for ident in idents if out else pick(idents):
        rows = build.claims(BY_ID, id=ident)
        whole = {claim["subject"] for claim in rows if claim["asserter"] == "koda-curation" and claim["object"] == product}
        found[ident] = notices(rows), [claim for claim in rows if claim["object"] in same or claim["predicate"] == "hasNotice"
                                       or claim["subject"] in whole and claim["predicate"] in ("product_status", "fixed_in")]
    read = with_versions(claims for _, claims in found.values())
    return out | {"total": len(idents), "subjects": [subject_row(build, ident, claims, about, read) for ident, (about, claims) in found.items()]}


def table_product(build, product):
    """대응표 항목의 이름, 사람이 검토했는지, 원문의 표기들, 같은 제품으로 본 CPE."""
    entry, = build.claims("SELECT c.* FROM claim_row c WHERE subject = :id AND predicate = 'catalogEntry'", id=product)
    return {"id": product, "name": entry["value"]["name"], "reviewed": entry["value"]["status"] == "reviewed", "record_id": entry["record_id"],
            "names": [row["key"] for row in build.run("SELECT key FROM name_index x JOIN entity e ON e.n = x.entity WHERE e.id = :id ORDER BY key", id=product)],
            "ids": [row["value"] for row in build.run("SELECT value FROM identifier i JOIN entity e ON e.n = i.entity WHERE e.id = :id ORDER BY value", id=product)]}


def notices(claims):
    """관련 KISA 공지: {공지 번호: {title, posted, url, …, via, state, affected, fixed}}.

    affected와 fixed는 공지가 어느 CVE의 것인지 적지 않은 영향 칸과 해결 칸의 수다.
    """
    cells = Counter((claim["subject"], claim["predicate"]) for claim in claims)
    return {claim["subject"][4:]: claim["value"] | {"via": claim["via"], "state": claim["state"], "affected": cells[claim["subject"], "product_status"],
                                                    "fixed": cells[claim["subject"], "fixed_in"]}
            for claim in claims if claim["predicate"] == "hasNotice"}


# ── 글자로 보이기 ─────────────────────────────────────

def safe(text):
    """출력할 수 없는 문자를 눈에 보이는 글자로, 공백 문자(줄바꿈 포함)는 빈칸으로. 원문이 터미널을 조작하지 못하게 한다."""
    return "".join(c if c.isprintable() else " " if c.isspace() else c.encode("unicode_escape").decode() for c in text)


def who(asserter):
    kind, _, ident = asserter.partition(":")
    return WHO.get(asserter) or {"cna": "CNA", "adp": f"ADP {ADP.get(ident, ident[:8])}", "vendor": f"공급자 {ident}"}.get(kind, asserter)


def rank(claim):
    return next((n for n, prefix in enumerate(ORDER) if claim["asserter"].startswith(prefix)), len(ORDER)), claim["asserter"], claim["n"]


def strange_text(claims):
    return f"이 버전에서 해석하지 못하는 자료 {len(claims)}건"


def mark(claim):
    return (f" [{GONE[claim['state']]}]" if claim["state"] in GONE else "") + (
        " [이름을 규칙으로 이음]" if "KISA-PRODUCT" in claim["derivation"] else " [이름을 대응표로 이음]" if "KODA-PRODUCT" in claim["derivation"] else "")


def product_label(claim):
    product = claim["value"].get("product")
    if claim["object"]:
        label = claim["object"].removeprefix("purl:")
        written = claim["asserter"] == "kisa" or label.startswith("product:")
        return f"{label} ({product['name']})" if written and product and product.get("name") else label
    if not product:
        return "원문에 제품 표기 없음"
    name = " / ".join(product[key] for key in ("vendor", "name", "packageName") if product.get(key))
    return f"{name or product.get('purl') or product.get('cpe')} (이름만 있음)"


def interval_text(x):
    status = {"affected": "영향", "unaffected": "영향 없음", "unknown": "알 수 없음"}[x["status"]]
    if x["parseStatus"] != "ok":
        raw = {key: value for key, value in x["raw"].items() if key != "status"} if isinstance(x["raw"], dict) else x["raw"]
        raw = raw["version"] if isinstance(raw, dict) and raw.keys() == {"version"} else raw
        raw = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False)
        return f"{status}(해석 못 함, 원문 {raw})"
    if x["kind"] == "all":
        return f"모든 버전 {status}"
    if x["kind"] == "exact":
        return f"{x['version']} {status}"
    low = f"{x['start']} {'이상' if x['startInclusive'] else '초과'}" if x["start"] is not None else ""
    high = f"{x['upper']} {'미만' if x['upperKind'] in ('fixed', 'lessThan') else '이하'}" if x["upper"] is not None else ""
    after = "".join(f", {c['at']}부터 {RESULT[c['status']]}" for c in x.get("changes", []))
    return f"{' '.join(filter(None, (low, high))) or '모든 버전'} {status}{after}"


def range_text(value, limit=SHOW):
    shown = [interval_text(x) for x in value["intervals"] if x["parseStatus"] != "skipped_git"]
    commits = Counter((x["status"], "(중간에 상태가 바뀜)" * bool(x.get("changes"))) for x in value["intervals"] if x["parseStatus"] == "skipped_git")
    parts = shown[:limit] + ([f"… 구간 {len(shown) - limit}개 줄임"] if limit and len(shown) > limit else []) + [
        f"커밋 범위 {n}개 {RESULT[status]}{note}" for (status, note), n in sorted(commits.items())]
    if value["closure"] != "unknown":
        parts.append(f"그 밖은 {RESULT[value['closure']]}" + ("" if value["closureAllowed"] else "(판정에 쓰지 않음)"))
    if value.get("condition") or value.get("platforms"):
        parts.append("조건부" + (f": {', '.join(value['platforms'])}" if value.get("platforms") else ""))
    return "; ".join(parts + beside(value)) or "버전 표기 없음"


def beside(value):
    """KISA 표에서 역할이 없는 열의 원문(구분, 동작환경 등)."""
    return [f"{x['header']}: {x['text']}" for x in value.get("context", [])]


def fixed_text(claim):
    value = claim["value"]
    if claim["asserter"] == "kisa":
        return f"{'; '.join([product_label(claim), *beside(value)])}: {value['raw']} (KISA){mark(claim)}"
    where = who(claim["asserter"])
    if claim["asserter"] in ("debian", "alpine") and claim["object"]:
        _, _, name, _, qualifiers = versions.split_purl(claim["object"].partition(":")[2])
        where = f"{where} {qualifiers['distro'].rpartition('-')[2]} {name}"
    if claim["subject"].startswith("adv:"):
        where += f", {claim['subject'][4:]}"
    return f"{value['version'] or value['raw']} ({where}){mark(claim)}"


def statement_text(claim):
    """제품에 대한 주장 한 줄."""
    if claim["predicate"] == "fixed_in":
        return fixed_text(claim)
    text = range_text(claim["value"]) if claim["predicate"] == "product_status" else claim["value"]["type"]
    return f"{product_label(claim)}: {text} — {who(claim['asserter'])}{mark(claim)}"


def unassigned(build, claim):
    """CVE를 여럿 다룬 KISA 공지가 나눠 적지 않은 값은 어느 한 CVE의 것이라고 하지 않는다."""
    if claim["asserter"] != "kisa" or not claim["subject"].startswith("adv:") or len(build.described(claim["subject"])) < 2:
        return ""
    return f" [{claim['subject'].partition(':')[2]} 공지에 어느 CVE의 것인지 적히지 않음]"


def cut(lines, limit=SHOW):
    lines = list(dict.fromkeys(lines))
    return lines if len(lines) <= limit else [*lines[:limit], f"… {len(lines) - limit}건 줄임(--json으로 모두 보기)"]


def cut_but_kisa(pairs, limit=SHOW):
    """[(주장, 줄)]. KISA가 적은 줄은 줄이지 않고 뒤에 모은다."""
    pairs = list(pairs)
    return [*cut((line for claim, line in pairs if claim["asserter"] != "kisa"), limit),
            *dict.fromkeys(line for claim, line in pairs if claim["asserter"] == "kisa")]


def issue_text(issue, ident):
    detail = {key: value for key, value in issue["detail"].items() if key != "claims"}
    owner = "" if issue["subject"].partition(":")[2] == ident else f"{issue['subject'].partition(':')[2]}: "
    if issue["kind"] == "quarantined":
        return f"{owner}해석 격리됨 {detail['record_id']} ({detail['reason']})"
    if issue["kind"] == "conflict_verdict":
        told = ", ".join(f"{who(x['asserter'])} {RESULT[x['result']]}" for x in detail["verdicts"]) or "자료가 오래됐거나 비교기가 달라 판정은 표시하지 않음"
        return f"{owner}판정 충돌 {detail['product'].removeprefix('purl:')} {detail['version']}: {told}"
    if issue["kind"] == "lint":
        return f"{owner}{'표를 해석하지 못함, 원문 확인: ' * (detail['rule'] == 'KISA-TABLE')}{detail['message']} ({detail['record_id']} {', '.join(detail['locator'])})"
    if issue["kind"] == "conflict_severity":
        return (f"{owner}CVSS {detail['version']} 점수가 " + ("출처마다 다름: " if "recomputed" not in detail else "벡터로 다시 계산한 값과 다름: ")
                + said(detail["values"]) + (f", 다시 계산하면 {detail['recomputed']}" if "recomputed" in detail else ""))
    if issue["kind"] == "conflict_fixed":
        return f"{owner}해결 버전{'의 표기가' if detail['notation_only'] else '이'} 출처마다 다름 {detail['product'].removeprefix('purl:')}: {said(detail['values'])}"
    if issue["kind"] == "conflict_identity":
        return f"{owner}같은 취약점의 패키지를 출처마다 다르게 적음: {said(detail['products'])}"
    if issue["kind"] == "alias_rejected":
        why = {"unknown_cve": "CVE 자료에 없는 번호", "rejected_cve": "철회된 CVE"}.get(detail["reason"], detail["reason"])
        return f"{owner}같은 취약점이라고 적었지만 잇지 않은 번호 {', '.join(detail['ids'])} ({why})"
    if issue["kind"] == "source_lag":
        present, missing = (", ".join({"cvelist": "CVE Program", "nvd": "NVD"}.get(name, name) for name in detail[key]) for key in ("present_in", "missing_in"))
        return f"{owner}{present}에만 있고 {missing}에는 없는 번호"
    if issue["kind"] == "dangling_id":
        return f"{owner}어느 출처에도 내용이 없는 번호 {detail['id']}" + (f" ({', '.join(detail['record_ids'])}에 적힘)" if detail.get("record_ids") else "")
    if issue["kind"] == "attachment_unavailable":
        return f"{owner}받지 못한 첨부나 이미지, 원문에서 확인: {detail['name']}"
    return f"{owner}{issue['kind']} {json.dumps(detail, ensure_ascii=False)}"


def said(found):
    """{주체: [값]} → "CNA 9.8, NVD 7.5"."""
    return ", ".join(f"{who(name)} {'·'.join(map(str, values))}" for name, values in found.items())


def issue_lines(issues, ident):
    """판정 충돌은 같은 내용이면 버전만 모아 한 줄로. 줄이지는 않는다."""
    lines, together = [], {}
    for issue in issues:
        detail = issue["detail"]
        if issue["kind"] == "conflict_verdict":
            key = (issue["subject"], detail["product"], json.dumps(detail["verdicts"]))
            if key in together:
                together[key]["detail"]["version"] += f", {detail['version']}"
                continue
            issue = together[key] = issue | {"detail": dict(detail)}
        lines.append(issue)
    return [issue_text(issue, ident) for issue in lines]


def section(title, lines):
    return [f"  {title}", *(f"    {line}" for line in lines)] if lines else []


def assessment_text(claim):
    return f"{assessment_value(claim)} — {who(claim['asserter'])}{mark(claim)}"


def assessment_value(claim):
    value, kind = claim["value"], claim["value"]["kind"]
    if kind == "cvss":
        return " ".join(filter(None, (f"CVSS {value['version']}", value.get("baseScore", "점수 없음"), value.get("baseSeverity"), value["vector"])))
    if kind == "epss":
        return f"EPSS {value['score']} (백분위 {value['percentile']}, 모델 {value['modelVersion']}, {value['scoreDate']})"
    content = value["content"]
    if kind == "exploit_catalog":
        return f"실제 악용 확인(KEV) 등재 {content['dateAdded']}, 랜섬웨어 사용 {content['knownRansomwareCampaignUse']}"
    if kind == "ssvc" and isinstance(content, dict) and isinstance(options := content.get("options"), list) and all(isinstance(x, dict) for x in options):
        return f"SSVC {', '.join(f'{key} {val}' for x in options for key, val in x.items())}" + (f" ({content['timestamp']})" if content.get("timestamp") else "")
    return f"{'SSVC' if kind == 'ssvc' else '자체 등급 ' + value['type']} {json.dumps(content, ensure_ascii=False)}"


def link_kinds(claim):
    """링크를 묶는 종류: help(패치·권고), exploit(공격 코드·정보로 표시됨). 둘 다일 수 있다."""
    tags = {tag.lower().replace(" ", "-") for tag in claim["value"].get("tags", [])}
    return {kind for kind, wanted in (("help", {"patch", "vendor-advisory", "mitigation", "fix"}), ("exploit", {"exploit"})) if wanted & tags}


def link_notes(claim):
    return [text for tag, text in (("URL Repurposed", "주소가 다른 용도로 바뀜"), ("Broken Link", "끊어진 링크")) if tag in claim["value"].get("tags", [])]


def reference_text(claim):
    value = claim["value"]
    tags = value.get("tags", [])
    note = "".join(f" [{text}]" for text in link_notes(claim))
    return f"{value['url']} ({', '.join(tags)}) — {who(claim['asserter'])}{note}{mark(claim)}"


def retracts_id(claim):
    """그 번호 자체의 철회인지. 한 CVE에 GitHub 권고가 여럿일 수 있고, 그중 하나의 철회는 CVE의 철회가 아니다."""
    return claim["record_id"].partition(":")[2] == claim["subject"].partition(":")[2]


def withdrawn_text(claim):
    ident, why = claim["subject"].partition(":")[2], f"{claim['value']['at'] or '시각 없음'}, 이유 {claim['value']['reason'] or '적히지 않음'}"
    if retracts_id(claim):
        return f"철회됨 {ident}: {why} — {who(claim['asserter'])} {claim['record_id']}"
    return f"{who(claim['asserter'])}의 {claim['record_id'].partition(':')[2]} 기록만 철회됨({ident}의 철회는 아님): {why}"


def notice_notes(x):
    """KISA 공지 옆에 적는 것: 받지 못한 첨부와 이미지, 언급만 했는지, 읽지 않은 칸, 삭제됨."""
    notes = [f"첨부 {len(x['attachments'])}개 있음, 원문에서 확인"] if any(a["status"] == "unavailable" for a in x["attachments"]) else []
    notes += [f"이미지 {n}개를 받지 못함, 원문에서 확인"] if (n := sum(image["status"] == "unavailable" for image in x["images"])) else []
    if x["via"] == "mentions":
        cells = "·".join(f"{word} 버전 {x[key]}건" for word, key in (("영향", "affected"), ("해결", "fixed")) if x[key])
        notes += ["KISA 공지에서 언급"] + [f"어느 CVE의 것인지 적히지 않은 {cells}은 공지 번호로 조회"] * bool(cells)
    return notes + ([GONE[x["state"]]] if x["state"] in GONE else [])


def newest(found):
    """KISA 공지를 새것부터: (공지 번호, 내용)."""
    return sorted(found.items(), key=lambda item: (item[1]["posted"], item[0]), reverse=True)


def notice_lines(found):
    for ident, x in newest(found):
        notes = notice_notes(x)
        yield f"{x['posted']} {ident} {x['title']} {x['url']}" + (f" [{', '.join(notes)}]" if notes else "")


def show_id(build, found):
    ident = found["id"]
    if not found["found"]:
        yield f"{ident} — ID로 찾음: 이 자료에 없음(영향 없음이라는 뜻이 아님)"
        return
    claims = found["claims"]
    pick = defaultdict(list)
    for claim in sorted(claims, key=rank):
        pick[claim["predicate"]].append(claim)
    yield f"{ident} — ID로 찾음"
    about = notices(claims)
    if title := found["label"] or about.get(ident, {}).get("title"):
        yield f"  제목: {title}"
    if others := [x for x in found["ids"] if x != ident]:
        yield f"  다른 ID: {', '.join(others)}"
    if any(issue["kind"] == "quarantined" and issue["subject"] == found["entity"] for issue in found["issues"]):
        yield "  해석 격리됨: 이 ID의 자료 가운데 읽지 못한 것이 있음(아래 이슈)"
    for claim in pick["withdrawn"]:
        yield f"  {withdrawn_text(claim)}"
    for predicate, title in (("replacedBy", "대신 쓸 ID"), ("hasTag", "태그")):
        if pick[predicate]:
            yield f"  {title}: " + ", ".join(f"{(claim['object'] or '').partition(':')[2] or claim['value']['tag']}({who(claim['asserter'])})" for claim in pick[predicate])
    for claim in pick["catalogEntry"]:
        yield f"  {json.dumps(claim['value'], ensure_ascii=False)} — {who(claim['asserter'])}"
    own = found["entity"]
    yield from section("평가", cut(assessment_text(claim) for claim in pick["hasAssessment"]))
    for predicate, title in (("hasWeakness", "약점"), ("hasAttackPattern", "공격 패턴")):
        linked = defaultdict(list)
        for claim in pick[predicate]:
            linked[claim["object"].partition(":")[2]].append(who(claim["asserter"]) + mark(claim))
        yield from section(title, cut(f"{key} — {', '.join(dict.fromkeys(names))}" for key, names in linked.items()))
    for predicate, title in (("describes", "다루는 취약점"), ("mentions", "언급한 취약점")):
        if own.startswith("adv:"):
            targets = list(dict.fromkeys(claim["object"] for claim in pick[predicate] if claim["subject"] == own))
            named = [target.partition(":")[2] if not target.startswith("vuln:KISA-") else "번호가 적히지 않은 취약점들" for target in targets]
            yield from section(f"{title} {len(targets)}개", cut(named))
    stated = {claim["n"]: claim for claim in pick["product_status"] if claim["via"] != "mentions"}
    status = {n: f"{product_label(claim)}: {range_text(claim['value'])} — {who(claim['asserter'])}{owner(build, claim, own)}{mark(claim)}" for n, claim in stated.items()}
    fixed = {claim["n"]: f"{product_label(claim)}: {fixed_text(claim)}" for claim in pick["fixed_in"]
             if claim["via"] != "mentions" and claim["asserter"] != "kisa"}
    kisa = [fixed_text(claim) + owner(build, claim, own) for claim in pick["fixed_in"] if claim["via"] != "mentions" and claim["asserter"] == "kisa"]
    gone = {claim["n"] for claim in claims if claim["state"] in GONE}
    yield from section(f"제품별 상태 {len(status.keys() - gone)}건", cut_but_kisa((stated[n], line) for n, line in status.items() if n not in gone))
    lines = [n for n, claim in stated.items() if n not in gone and claim["asserter"] != "koda-curation"]      # 대응표는 영향이나 해결을 말하지 않는다
    if own.startswith("vuln:") and not lines:
        yield "  철회되지 않은 자료에서 이 취약점의 제품 상태를 찾지 못함(영향 없음이라는 뜻이 아님)"
    yield from section("해결 버전", cut(line for n, line in fixed.items() if n not in gone)
                       or (["해결 버전으로 읽은 값이 없음, KISA 공지 원문에서 확인" if about else "해결 버전을 적은 출처 없음"] if lines and not kisa and not fixed and not any(x["fixed"] for x in about.values()) else []))
    yield from section("KISA 제안 버전", list(dict.fromkeys(kisa)))
    yield from section("철회되거나 삭제된 레코드가 적은 제품과 해결 버전", cut_but_kisa(
        (stated.get(n, {"asserter": None}), line) for n, line in (status | fixed).items() if n in gone))
    yield from section("유지 관리 등 알림", cut(f"{claim['value']['type']} {product_label(claim)} — {who(claim['asserter'])}{mark(claim)}" for claim in pick["informational"]))
    for title, kind in (("링크", "help"), ("공격 코드·정보로 표시된 링크", "exploit")):      # 둘 다인 링크는 양쪽에 나온다
        yield from section(title, cut(reference_text(claim) for claim in pick["hasReference"] if kind in link_kinds(claim)))
    yield from section("관련 KISA 공지" if not ident.startswith("KISA-") else "공지", list(notice_lines(about)))
    yield from section("이슈", issue_lines(found["issues"], own.partition(":")[2]))
    if strange := [claim for claim in claims if claim["predicate"] not in KNOWN]:
        yield f"  {strange_text(strange)}"


def owner(build, claim, own):
    """찾은 것과 다른 주어의 값이면 누구의 것인지."""
    return "" if claim["subject"] == own else unassigned(build, claim) or f", {claim['subject'].partition(':')[2]}"


def show_package(build, found):
    yield f"{found['input']} — 패키지로 찾음: {found['product'].removeprefix('purl:')}, 버전 {found['version'] or '없음'}"
    if found["note"]:
        yield f"  {found['note']}"
    if not found["evaluated"]:
        yield "  " + ("버전이 없어 판정하지 않고 원문 범위만 표시" if not found["version"] else "비교기가 빌드와 달라 판정하지 않고 원문 범위만 표시")
    if not found["found"]:
        yield "  이 제품에 대한 주장 없음(영향 없음이라는 뜻이 아님)"
    yield from left_out_lines(found)
    yield f"  이름만 같은 제품이 나오는 레코드 {found['same_name_records']}건"
    for x in found["vulnerabilities"]:
        yield from vulnerability_lines(build, x, found)


def left_out_lines(found):
    if found["quarantined_records"]:
        yield f"  해석 격리된 레코드 {found['quarantined_records']}건은 제품을 알 수 없어 여기에 없음"


def vulnerability_lines(build, x, found):
    head = headline(x)
    if x["unused"]:
        head += f". 판정에 쓰지 않은 제품 진술 {len(x['unused'])}개({', '.join(dict.fromkeys(who(name) for name, _ in x['unused']))})"
    if x["fixed"]:
        head += f". 해결 버전 {', '.join(cut((fixed_text(claim) for claim in x['fixed']), 5))}"
    note = " [CVE가 적히지 않은 권고]" if x["id"].startswith("DSA-") else ""
    yield f"  {x['id']}{note} {head}"
    if note:
        yield f"      제목: {x['label']}"
    if x["only_if"]:
        yield "      구성요소가 그 저장소의 것인지는 확인하지 못함"
    for unit in x["units"]:
        if len({r["result"] for r in x["units"]}) > 1:
            result = "자료 오래됨" if x["old"] and unit["result"] == "unaffected" else RESULT[unit["result"]]
            yield f"      {who(unit['asserter'])} {result}: " + "; ".join(range_text(claim["value"]) for claim in unit["claims"])
        if unit["conditional"]:
            yield f"      {condition_text(unit)}"
    if not found["evaluated"]:
        yield from (f"      {who(claim['asserter'])}: {range_text(claim['value'])}" for claim in x["used"])
    yield from (f"      이름이 같은 진술: {line}" for line in cut_but_kisa(((claim, same_name_text(build, claim)) for claim in sorted(x["same_name"], key=rank)), 5))
    yield from dict.fromkeys(f"      {GONE.get(claim['state'], '철회됨')}: {who(claim['asserter'])} {claim['record_id']}" for claim in x["gone"] + x["withdrawn"])
    if x["strange"] and x["result"] != "unknown":
        yield f"      {strange_text(x['strange'])}"
    for advisory, count in x["shared"].items():
        if count > 1:
            yield f"      권고 {advisory}가 취약점 {count}개를 함께 다룸"
    for claim in x["informational"]:
        yield f"      알림: {claim['value']['type']} — {who(claim['asserter'])} {claim['record_id']}{mark(claim)}"
    yield from (f"      KISA 제안 버전 {line}" for line in dict.fromkeys(fixed_text(claim) + unassigned(build, claim) for claim in x["kisa"]))
    yield from (f"      KISA 공지 {line}" for line in notice_lines(x["notices"]))
    yield from (f"      이슈: {line}" for line in issue_lines(x["issues"], x["id"]))


def same_name_text(build, claim):
    return f"{who(claim['asserter'])} {product_label(claim)} {range_text(claim['value'])}{unassigned(build, claim)}"


def condition_text(unit):
    return f"조건에 해당하면 영향({who(unit['asserter'])}): " + ", ".join(
        dict.fromkeys(json.dumps(condition, ensure_ascii=False) for condition in unit["conditions"]))


def show_name(build, found):
    yield f"{found['input']} — 이름으로 찾음" + (
        "(번호의 형식이 아님)" if re.match(r"(GHSA|KISA|(CVE|GO|RUSTSEC|DSA|CWE|CAPEC)(?=-\d))-", found["input"].strip(), re.IGNORECASE) else "")
    if not found["found"]:
        yield "  이 자료에 없음(영향 없음이라는 뜻이 아님)"
        return
    table = defaultdict(list)
    for row in found["linked"]:
        if row["entity_id"].startswith("product:"):
            table[row["entity_id"]].append(row["name"])
    yield from section(f"대응표에 있는 제품 {len(table)}개", [f"{product} ← {', '.join(cut(names, 5))}" for product, names in sorted(table.items())])
    linked = [row for row in found["linked"] if row["entity_id"] not in table]
    yield from section(f"식별자가 있는 제품 {len(linked)}개", cut(f"{row['name']} → {row['entity_id'].removeprefix('purl:')}" for row in linked))
    yield from section(f"이름만 있음 {len(found['named'])}개", cut(
        f"{row['name']}{' / ' + row['vendor'] if row['vendor'] else ''} (레코드 {row['records']}건)" for row in found["named"]))
    yield from written_lines(found)
    yield from product_lines(found)


def written_lines(found):
    return section(f"제목이나 제품 표에 {'이 글자가' if 'key' in found and 'product' not in found else '이 제품의 이름이'} 있는 KISA 공지 "
                   f"{len(found['notices'])}건", list(notice_lines(found["notices"])))


def show_product(build, found):
    yield f"{found['input']} — 제품으로 찾음: {found['product_id']}" + (", 버전은 보지 않음" if found["version_ignored"] else "")
    if found["subjects"] is None:
        yield "  이 제품 ID는 이 자료에 없음(영향 없음이라는 뜻이 아님)"
    yield from left_out_lines(found)
    if "product" not in found:
        yield f"  이름만 같은 제품이 나오는 레코드 {found['same_name_records']}건. 아래 취약점에 들어 있지 않을 수 있어 이름으로도 찾아야 함"
    yield from written_lines(found)
    yield from product_lines(found)
    if found["subjects"] == [] and "product" not in found:
        yield "  이 제품에 대한 주장 없음(영향 없음이라는 뜻이 아님)"


def product_lines(found):
    """찾은 제품의 취약점과 공지."""
    if product := found.get("product"):
        yield (f"  {product['name']}({product['id']})의 자료: KODA 대응표로 모음, {'사람이 검토함' if product['reviewed'] else '사람이 검토하기 전'}"
               + (f". 같은 제품으로 본 식별자 {', '.join(product['ids'])}" if product["ids"] else ""))
        if not found["subjects"]:
            yield "  이 제품에 대한 주장 없음(영향 없음이라는 뜻이 아님)"
    for subject in found["subjects"] or ():
        yield f"  {subject['id']}"
        rows = [claim for claim in subject["claims"] if claim["predicate"] != "hasNotice"]
        yield from (f"    {line}" for line in cut_but_kisa((claim, statement_text(claim)) for claim in sorted(rows, key=rank)))
        yield from (f"    공지 {line}" for line in notice_lines(subject["notices"]))
        if subject["unread"]:
            yield "    이 이름에 영향·해결 버전으로 읽은 칸이 없음(영향 없음이라는 뜻이 아님), 원문에서 확인"
        elif not rows:
            yield "    이 공지에서 읽은 버전은 CVE 줄에 있음"
        yield from (f"    이슈: {line}" for line in issue_lines(subject["issues"], subject["id"]))


def header(build):
    meta = build.manifest
    yield f"빌드 {meta['build_id']}, {meta['built_at']}, 해시 확인됨, 서명은 확인하지 않음"
    if build.age < timedelta(0):
        yield "주의: 시계 이상(지금 시각이 빌드 시각보다 이름)"
    if build.old:
        yield f"주의: 자료 오래됨(빌드한 지 {build.age.days}일). 영향 없음 판정을 숨김"
    if build.stale:
        yield f"주의: 오래된 출처 {', '.join(build.stale)}"


def main(arguments):
    parser = argparse.ArgumentParser(description="knowledge.db 조회")
    parser.add_argument("build", help="빌드 폴더")
    parser.add_argument("inputs", nargs="+", help="CVE·GHSA·KISA 번호, pkg:…, cpe:2.3:…, product:…, 제품 이름")
    parser.add_argument("--json", action="store_true", help="원문 위치까지 모두 JSON으로")
    options = parser.parse_args(arguments)
    try:
        build = Build(options.build)
    except (Refused, sqlite3.Error) as error:
        print(safe(f"열지 못함: {error}"), file=sys.stderr)
        return 2
    with closing(build):
        return answer(build, options)


def answer(build, options):
    code, results = 0, []
    if not options.json:
        print(*map(safe, header(build)), sep="\n")
    for text in options.inputs:
        try:
            found = find(build, text)
        except (Refused, sqlite3.Error) as error:
            print(safe(f"잘못된 입력이거나 찾지 못함: {error}"), file=sys.stderr)
            code = 2
            continue
        code = max(code, 0 if found["found"] else 1)
        if options.json:
            results.append(found)
        else:
            show = {"id": show_id, "package": show_package, "product": show_product, "name": show_name}[found["kind"]]
            print("", *map(safe, show(build, found)), sep="\n")
    if options.json:
        meta = {key: build.manifest[key] for key in ("build_id", "built_at", "logical_hash")}
        print(json.dumps({"build": meta | {"signature_checked": False, "stale_sources": build.stale, "old": build.old}, "results": results}))
    return code


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)       # `| head`로 끊기면 조용히 끝난다
    sys.stdout.reconfigure(errors="backslashreplace")   # 터미널이 못 쓰는 글자는 풀어서 적는다
    sys.exit(main(sys.argv[1:]))
