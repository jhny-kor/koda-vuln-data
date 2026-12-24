"""입력 스냅숏에서 build/<build_id>/knowledge.db를 만든다(설계서 9.2~10.7절, 표와 정렬은 자료 명세서).

    python3 knowledge_build.py                      최신 수집 자료로 빌드
    python3 knowledge_build.py --rebuild <빌드>     같은 입력으로 조건을 바꿔 다시 만들고 논리 해시를 비교

순서: 스냅숏 → 정규화(L1, 작업 여러 개) → 별칭 병합 → 주어 묶음별 합치기 → SQLite → 검사 → 매니페스트.
표준 라이브러리만 쓴다.
"""
import argparse
import contextlib
import io
import itertools
import json
import multiprocessing
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from datetime import UTC, date, datetime
from math import ceil
from pathlib import Path

import collect
import knowledge_normalize as normalize
import knowledge_versions as versions
from collect import Fail, need

ROOT = Path(__file__).resolve().parent
SCHEMA_VERSION = "1.0"
CODE = ("collect.py", "knowledge_build.py", "knowledge_normalize.py", "knowledge_versions.py", "schema", "sources.json")
SNAPSHOT = ("build_id", "build_sequence", "builder", "curation", "inputs")
NEED_BYTES = 8 * 10**9      # ponytail: 빌드 하나의 사용량(약 6GB)에 여유를 더한 값. 자료가 크게 늘면 고친다
WORKERS = max(1, (os.cpu_count() or 2) - 1)
QUARANTINE_LIMIT, LAG_LIMIT = 0.001, 0.005
MAX_ALIASES, MAX_GROUP = 5, 16
RANK = {name: n for n, name in enumerate(("CVE", "GHSA", "GO", "RUSTSEC"))}
KINDS = {"vuln": "vulnerability", "adv": "advisory", "purl": "product", "cpe": "product", "product": "product", "cwe": "weakness",
         "capec": "attack_pattern"}
# 논리 해시에 넣는 표와 열. 기본 키나 명세서 6절의 순서로 읽는다
TABLES = {
    "meta": ("key", "value"), "source": ("id", "publisher", "authority", "license", "attribution", "data_date", "upstream_version"),
    "source_file": ("n", "sha256", "source_id", "logical_path", "size"),
    "record": ("n", "id", "source_id", "file", "locator", "content_hash", "state", "published", "updated", "license"),
    "entity": ("n", "id", "kind", "granularity", "label"), "identifier": ("value", "entity"),
    "alias_assertion": ("a", "b", "relation", "record"), "condition": ("record", "locator", "content"),
    "claim": ("n", "subject", "predicate", "object", "record", "locator", "asserter", "derivation", "value"),
    "issue": ("n", "subject", "kind", "predicate", "detail"), "named_product": ("name_key", "vendor_key", "record"),
    "name_index": ("key", "entity")}
SORTED = {"source_file": ("sha256",), "record": ("id",), "entity": ("id",), "claim": TABLES["claim"][1:], "issue": TABLES["issue"][1:]}
CHUNK = 500_000


# ── 입력 스냅숏 ───────────────────────────────────────

def need_committed(root):
    changed = collect.git(root, "status", "--porcelain", "--", *CODE, "curation").decode().strip()     # 지운 것도 변경이다
    need(not changed, f"커밋하지 않은 코드나 설정으로는 빌드하지 않음:\n{changed}")


def file_hashes(root, names):
    """저장소에 넣은 파일만 본다. .DS_Store 같은 파일이 해시를 바꾸지 않게 한다."""
    listed = collect.git(root, "ls-files", "-z", "--", *names).decode().split("\0")
    return {name: collect.file_sha(root / name) for name in listed if name}


def environment():
    return {"python": platform.python_version(), "unidata": unicodedata.unidata_version, "sqlite": sqlite3.sqlite_version}


def take_snapshot(root, now):
    """출처별 최신 실행을 입력으로 고정한다. 필수 출처가 오래됐거나 커밋하지 않은 코드면 빌드하지 않는다(설계서 6.6절)."""
    need_committed(root)
    commit, tree = collect.git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().split()
    collect.load_curation(root)
    load_products(root)
    store, inputs = collect.Store(root), {}
    runs = store.runs()
    for name, source in load_sources(root).items():
        need(name in runs, f"한 번도 받지 못한 출처: {name}")
        run, fresh = runs[name]["runs"][-1], source["freshness"]
        days = collect.age(collect.utc(run[fresh["basis"]]), now).total_seconds() / 86400
        need(days <= fresh["maxAgeDays"] or not source["required"], f"{name}: 자료가 오래됨({days:.1f}일, 한도 {fresh['maxAgeDays']}일)")
        inputs[name] = {key: run[key] for key in ("checkedAt", "dataDate", "counts", "files", "git", "warnings") if run.get(key)} | {
            "freshness": fresh, "stale": days > fresh["maxAgeDays"]}
    return {"build_id": f"{now:%Y%m%dT%H%M%SZ}-{commit[:7]}", "build_sequence": int(f"{now:%Y%m%d%H%M%S}"), "inputs": inputs,
            "builder": {"commit": commit, "tree": tree, "files": file_hashes(root, CODE), "environment": environment()},
            "curation": file_hashes(root, ["curation"])}


def load_sources(root):
    return {source["id"]: source for source in json.loads((root / "sources.json").read_text(encoding="utf-8"))["sources"]}


def load_deny(root):
    """병합을 막은 별칭 쌍(설계서 10.3절): [{"ids": [둘], "reason", "url", "by", "date"}]."""
    path = root / "curation/alias-deny.json"
    items = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    need(isinstance(items, list), "alias-deny.json이 목록이 아님")
    for item in items:
        need(isinstance(item, dict) and all(item.get(field) for field in ("reason", "url", "by", "date")) and isinstance(item.get("ids"), list)
             and len(item["ids"]) == 2 and all(isinstance(x, str) for x in item["ids"]), f"alias-deny.json 항목이 틀림: {item}")
    return {frozenset(item["ids"]) for item in items}


# ── 제품 대응표 (설계서 10.4절) ───────────────────────

PRODUCT_FIELDS = {"id", "name", "names", "vendors", "cpe", "about", "evidence", "reviewedBy", "reviewed"}
ORIGINAL = re.compile(r"KISA-B[0-9]{7}-[0-9]{1,12}|CVE-[0-9]{4}-[0-9]{4,19}")
MAKER = ("제조사", "제조사명")                            # 공급자를 적은 KISA 표의 머리글


def is_date(text):
    try:
        return str(date.fromisoformat(text)) == text
    except (TypeError, ValueError):
        return False


def load_products(root):
    """대응표 curation/products.json. 모양이 틀리거나 이름·CPE가 두 제품에 겹치면 빌드하지 않는다. 파일이 없으면 빈 표."""
    path = root / "curation/products.json"
    if not path.exists():
        return {"date": None, "products": []}
    table = json.loads(path.read_text(encoding="utf-8"))
    need(isinstance(table, dict) and table.keys() == {"version", "date", "products"} and table["version"] == 1
         and is_date(table["date"]) and isinstance(table["products"], list), "products.json의 모양이 틀림")
    texts = lambda value: isinstance(value, list) and all(isinstance(x, str) and versions.name_key(x) for x in value)
    owners = {}
    for item in table["products"]:
        need(isinstance(item, dict) and PRODUCT_FIELDS <= item.keys() <= PRODUCT_FIELDS | {"note"}, f"products.json 항목의 칸이 틀림: {item}")
        need(isinstance(item["id"], str) and re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", item["id"]) and texts([item["name"]])
             and all(texts(item[field]) for field in ("names", "vendors", "cpe", "about")) and all(ORIGINAL.fullmatch(x) for x in item["about"])
             and len(set(item["about"])) == len(item["about"]) and isinstance(item.get("note", ""), str)
             and all(x == x.lower() and len(parts := normalize.split_cpe(x)) == 5 and parts[:2] == ["cpe", "2.3"] and parts[2] in ("a", "h", "o")
                     for x in item["cpe"])
             and isinstance(item["evidence"], list) and item["evidence"] and all(
                 isinstance(x, dict) and x.keys() == {"id", "sha256"} and all(isinstance(v, str) for v in x.values()) and x["id"].startswith("KISA-")
                 and ORIGINAL.fullmatch(x["id"]) and re.fullmatch("[0-9a-f]{64}", x["sha256"]) for x in item["evidence"])
             and (item["reviewedBy"] is None and item["reviewed"] is None
                  or isinstance(item["reviewedBy"], str) and re.search(r"\w", item["reviewedBy"]) and is_date(item["reviewed"])), f"products.json 항목이 틀림: {item}")
        for key in {item["id"], *item["cpe"], *(("이름", versions.name_key(x)) for x in (item["name"], *item["names"]))}:
            need(owners.setdefault(key, item) is item, f"products.json의 두 제품에 겹침: {key}")
    return table


def original(ident):
    """공지·CVE 번호를 레코드 ID로."""
    return f"kisa:{ident[5:].replace('-', '/')}" if ident.startswith("KISA-") else f"cvelist:{ident}"


def product_claims(record, _, item):
    """대응표 항목 하나. about은 이 제품을 다루지만 이름을 읽지 못한 원문이고, 버전은 말하지 않는다."""
    product = f"product:{item['id']}"
    record.subject, record.label, record.content = product, item["name"], item
    record.claim("catalogEntry", None, {"type": "product", "status": "reviewed" if item["reviewed"] else "unreviewed", "name": item["name"]},
                 "koda-curation", "/name")
    for n, ident in enumerate(item["about"]):
        record.claim("product_status", product, normalize.status_value(item["name"], {"name": item["name"]}, "unknown", "unknown", []),
                     "koda-curation", f"/about/{n}", subject=("adv:" if ident.startswith("KISA-") else "vuln:") + ident)
    return True


def read_products(root, table, sha, work):
    """대응표를 정규화 결과 하나로."""
    out = normalize.Output(work / "products.l1", normalize.claim_check())
    normalize.source_file(out, sha, "curation", "curation/products.json", (root / "curation/products.json").stat().st_size)
    for n, item in enumerate(table["products"]):
        need(out.add("curation", item["id"], sha, [f"/products/{n}"], b"", product_claims, item), f"대응표 항목을 읽지 못함: {item['id']}")
    return out.close()


def name_table(table):
    """{이름 키: (제품, 공급자 이름 키, CPE)}. 작업 프로세스에 넘긴다."""
    return {versions.name_key(name): (f"product:{item['id']}", frozenset(map(versions.name_key, item["vendors"])), frozenset(item["cpe"]))
            for item in table["products"] for name in item["names"]}


def table_owner(name, vendor, asserter):
    """이름이 대응표에 있으면 그 항목. 공급자가 적혔으면 공급자도 맞아야 하고, 공급자 칸이 없어도 되는 것은 KISA뿐이다."""
    found = PRODUCTS.get(versions.name_key(name or ""))
    vendor = versions.name_key(vendor or "")
    return found if found and (vendor in found[1] if vendor else asserter == "kisa") else None


def link_products(rows):
    """이름만 적힌 진술을 대응표의 제품에 잇는다. 출처가 적은 식별자는 바꾸지 않는다. 준 것: 규칙 KISA-PRODUCT와 결과가 다른 [(행, 규칙이 이은 CPE)]."""
    differ = []
    for row in rows:
        ruled = row[DERIVATION].endswith("+KISA-PRODUCT")
        if row[PREDICATE] not in ("product_status", "fixed_in") or row[OBJECT] and not ruled:
            continue
        value = json.loads(row[VALUE])
        product = value["product"] or {}
        vendor = product.get("vendor") or next((x["text"] for x in value.get("context", ()) if x["header"] in MAKER), None)
        if found := table_owner(product.get("name"), vendor, row[ASSERTER]):
            if ruled and row[OBJECT] not in found[2]:
                differ.append((row, row[OBJECT]))
            before = row[DERIVATION].removesuffix("+KISA-PRODUCT")
            row[OBJECT], row[DERIVATION] = found[0], "parsed:KODA-PRODUCT" if before == "verbatim" else before + "+KODA-PRODUCT"
    return differ


def check_originals(table, records):
    """대응표가 가리키는 공지와 CVE가 자료에 있는지."""
    for item in table["products"]:
        for ident in (*item["about"], *(x["id"] for x in item["evidence"])):
            need(original(ident) in records, f"대응표 {item['id']}: 자료에 없는 원문 {ident}")


def spot(table):
    """이름 키에 대응표의 이름이나 공급자가 있는지 보는 함수."""
    return versions.name_finder(x for item in table["products"] for x in (item["name"], *item["names"], *item["vendors"]))


def search_cves(path, part, parts, table):
    """(제목이나 설명에 대응표의 이름이나 공급자가 있는 CVE, 읽지 못한 CVE). 제품 칸이 n/a인 CVE는 여기서만 찾을 수 있다."""
    named, found, broken = spot(table), [], []
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist())[part::parts]:
            ident = name.rpartition("/")[2].removesuffix(".json")
            if not ORIGINAL.fullmatch(ident):
                continue
            try:                                        # 격리할 레코드 때문에 여기서 빌드를 멈추지 않는다
                boxes = json.loads(archive.read(name))["containers"]
                text = [x for box in (boxes["cna"], *boxes.get("adp", ())) for x in (box.get("title") or "", *(x["value"] for x in box.get("descriptions", ())))]
                if named(versions.name_key("\n".join(text))):
                    found.append(ident)
            except normalize.BROKEN:
                broken.append(ident)
    return found, broken


def check_products(path, table, report, cves, broken):
    """대응표에서 사람이 다시 볼 것(설계서 10.4절). 빌드를 막지 않는다. cves, broken: search_cves의 결과."""
    with contextlib.closing(read_only(path)) as db:
        linked = dict(db.execute("SELECT o.id, count(DISTINCT c.subject) FROM claim c JOIN entity o ON o.n = c.object WHERE o.id LIKE 'product:%' GROUP BY o.id"))
        report.add("대응표 제품을 직접 가리키는 취약점과 공지", linked, None, None, "curation")
        waiting = [item["id"] for item in table["products"] if not item["reviewed"]]
        report.add("사람이 검토하지 않은 대응표 항목", len(waiting), None, None, "curation", waiting)
        have = {ident: (sha, state) for ident, sha, state in db.execute(
            "SELECT r.id, f.sha256, r.state FROM record r JOIN source_file f ON f.n = r.file WHERE r.id IN (SELECT value FROM json_each(?))",
            (json.dumps([original(x) for item in table["products"] for x in (*item["about"], *(e["id"] for e in item["evidence"]))]),))}
        changed = [[item["id"], x["id"]] for item in table["products"] for x in item["evidence"] if have[original(x["id"])][0] != x["sha256"]]
        report.add("대응표를 만든 뒤 바뀐 근거 공지", len(changed), None, None, "curation", changed)
        gone = [[item["id"], x] for item in table["products"] for x in item["about"] if have[original(x)][1] != "active"]
        report.add("철회되거나 삭제된 원문을 가리키는 대응표 항목", len(gone), None, None, "curation", gone)
        lost = [cpe for item in table["products"] for cpe in item["cpe"] if not db.execute("SELECT 1 FROM entity WHERE id = ?", (cpe,)).fetchone()]
        report.add("자료에 없는 대응표의 CPE", len(lost), None, None, "curation", lost)
        # 새 원문이 다른 표기를 쓰면 이어지지 않는다. 이름이나 공급자가 보이는데 잇지 못한 것을 후보로 적는다
        named, known = spot(table), name_table(table)
        linked = {ident for ident, in db.execute("""
            WITH t AS (SELECT n FROM entity WHERE id LIKE 'product:%' UNION SELECT c.n FROM identifier i JOIN entity c ON c.id = i.value WHERE i.value LIKE 'cpe:%'),
                 s AS (SELECT DISTINCT subject AS n FROM claim WHERE object IN (SELECT n FROM t)),
                 d AS (SELECT n FROM s UNION SELECT subject FROM claim WHERE predicate IN ('describes', 'mentions') AND object IN (SELECT n FROM s))
            SELECT id FROM entity WHERE n IN (SELECT n FROM d)""")}

        def missed(name, vendor):
            """이 표기로 적은 진술 가운데 이어지지 않은 것이 있는지. 버전 칸이 없어 진술이 없는 공지는 CVE 등으로 이 제품에 닿으면 됐다."""
            for record, in db.execute("SELECT record FROM named_product WHERE name_key = ? AND vendor_key = ?", (name, vendor)).fetchall():
                rows = db.execute("""SELECT s.id, o.id, c.value ->> '$.product.name', c.value ->> '$.product.vendor' FROM claim c
                    JOIN entity s ON s.n = c.subject LEFT JOIN entity o ON o.n = c.object WHERE c.record = ?""", (record,)).fetchall()
                stated = [target for _, target, *product in rows if [versions.name_key(x or "") for x in product] == [name, vendor]]
                if None in stated or not stated and not any(subject in linked for subject, *_ in rows):
                    return True
            return False

        loose = [[name, vendor] for name, vendor in db.execute("SELECT DISTINCT name_key, vendor_key FROM named_product ORDER BY 1, 2").fetchall()
                 if named(f"{name} {vendor}") and (name not in known or missed(name, vendor))]
        report.add("대응표 후보: 표의 이름이나 공급자가 있지만 이어지지 않은 제품 이름", len(loose), None, None, "curation", loose)
        notices = [[ident[4:], title] for ident, title in db.execute("""
            SELECT e.id, h.value ->> 'title' FROM entity e JOIN claim h ON h.subject = e.n AND h.predicate = 'hasNotice' WHERE e.id GLOB 'adv:KISA-*' ORDER BY e.id""")
                   if ident not in linked and named(versions.name_key(title))]
        report.add("대응표 후보: 제목에 표의 이름이나 공급자가 있지만 이어지지 않은 KISA 공지", len(notices), None, None, "curation", notices)
        cves = [ident for ident in cves if f"vuln:{ident}" not in linked]
        report.add("대응표 후보: 제목이나 설명에 표의 이름이나 공급자가 있지만 이어지지 않은 CVE", len(cves), None, None, "curation", cves)
        report.add("제목이나 설명을 읽지 못해 대응표와 맞춰 보지 못한 CVE", len(broken), None, None, "curation", broken)


def input_hash(entry):
    """출처 하나의 입력을 가리키는 해시. 빌드 검사의 허용 기록(설계서 9.5절)이 이 값에 묶인다."""
    return normalize.digest([sorted(file["sha256"] for file in entry.get("files", ())), entry.get("git", {}).get("commit")])


def check_git(folder, commit, tree):
    """보관한 Git 저장소가 온전하고 고정한 커밋의 트리가 기록과 같은지(설계서 6.7절)."""
    collect.git(folder, "fsck", "--no-dangling", "--no-progress")
    need(collect.git(folder, "rev-parse", f"{commit}^{{tree}}").decode().strip() == tree, f"{folder.name}: 커밋의 트리가 기록과 다름")


# ── 별칭 병합 (설계서 10.3절) ─────────────────────────

def merge_aliases(rows, states, advisories, deny=frozenset()):
    """rows: (a, b, relation, record). 준 것: ({ID: 대표 ID}, 버린 이유 [([ID들], 이유)], 건수)."""
    parent, rejected, count = {}, set(), Counter()
    per_record = Counter(record for _, _, relation, record in rows if relation == "alias")

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = x = parent[parent[x]]
        return x

    for a, b, relation, record in sorted(rows):
        if relation != "alias":
            continue
        cves = [states.get(f"cvelist:{x}") for x in (a, b) if x.startswith("CVE-")]
        reason = ("철회된 레코드" if states[record] != "active" else "권고 자신의 별칭" if record.partition(":")[2] in advisories
                  else "advisory" if {a, b} & advisories else "unknown_cve" if not all(cves) else "rejected_cve" if set(cves) - {"active", "quarantined"}
                  else "too_many_aliases" if per_record[record] > MAX_ALIASES else "denied" if frozenset((a, b)) in deny else None)
        if not reason:
            parent[find(a)] = find(b)
            continue
        count[reason] += 1
        if reason.isascii():                            # 앞의 둘은 잘못이 아니라 규칙이다
            rejected.add(((a, b), reason))
    groups, representative = defaultdict(list), {}
    for x in parent:
        groups[find(x)].append(x)
    for group in groups.values():
        cves = sum(x.startswith("CVE-") for x in group)
        if cves > 1 or len(group) > MAX_GROUP:
            reason = "multi_cve" if cves > 1 else "too_many_members"
            rejected.add((tuple(sorted(group)), reason))
            count[f"묶음 {reason}"] += 1
            continue
        first = min(group, key=lambda x: (RANK.get(x.partition("-")[0], 99), x))
        representative |= dict.fromkeys(group, first)
        count["병합한 묶음"] += 1
    return representative, sorted(rejected), dict(count)


# ── 주어 묶음 하나 합치기 (작업 프로세스) ─────────────

FIELDS = ("subject", "predicate", "object", "record", "locator", "asserter", "derivation", "value")
SUBJECT, PREDICATE, OBJECT, RECORD, LOCATOR, ASSERTER, DERIVATION, VALUE = range(8)
INACTIVE = frozenset()                                  # 철회·거부·삭제된 레코드. start_worker가 채운다
PRODUCTS = {}                                           # 대응표의 이름(name_table). start_worker가 채운다


def start_worker(inactive, products=None):
    global INACTIVE, PRODUCTS                           # 작업마다 넘기기에는 크다
    INACTIVE, PRODUCTS = inactive, products or {}


def words(text):
    return frozenset(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", text).lower()))


def unescape(text):
    return re.sub(r"\\(.)", r"\1", text)


def link_kisa(rows):
    """규칙 KISA-PRODUCT(설계서 10.4절): 같은 CVE에 다른 출처가 적은 CPE 가운데 이름의 낱말이 맞는 것이 하나일 때만 잇는다."""
    products = {row[OBJECT] for row in rows if row[OBJECT].startswith("cpe:") and row[ASSERTER] != "kisa" and row[RECORD] not in INACTIVE}
    parts = {target: [words(unescape(x)) for x in normalize.split_cpe(target)[3:5]] for target in products}
    outcomes = []
    for row in rows:
        if row[ASSERTER] == "kisa" and row[PREDICATE] in ("product_status", "fixed_in") and not row[OBJECT]:
            name = (json.loads(row[VALUE])["product"] or {}).get("name")
            if not name:
                continue
            found = words(name)
            fit = sorted(target for target, (vendor, product) in parts.items() if product and product <= found <= product | vendor)
            if len(fit) == 1:
                row[OBJECT], row[DERIVATION] = fit[0], row[DERIVATION] + "+KISA-PRODUCT"
            reason = ("이음" if len(fit) == 1 else "CVE 칸이 없음" if not row[SUBJECT].startswith("vuln:CVE-") else "그 CVE에 CPE가 없음"
                      if not parts else "맞는 제품이 여럿" if fit else "맞는 이름이 없음")
            outcomes.append((name, reason, row[SUBJECT], next(iter(products)) if len(products) == 1 else None))
    return outcomes


def same_version(kind, a, b):
    scheme = versions.LOOKUP.get(kind, (None,))[0]
    return a == b or scheme is not None and versions.compare(scheme, a, b) == 0


def purl_kind(target):
    return target[9:].partition("/")[0] if target.startswith("purl:pkg:") else None


def fixed_conflicts(rows):
    """같은 제품의 해결 버전이 출처마다 다름."""
    groups = defaultdict(lambda: defaultdict(set))
    claims = defaultdict(list)
    for n, row in rows:
        if row[PREDICATE] == "fixed_in" and row[OBJECT] and (version := json.loads(row[VALUE])["version"]) is not None:
            groups[row[OBJECT]][row[ASSERTER]].add(version)
            claims[row[OBJECT]].append(n)
    for target, values in groups.items():
        if len({frozenset(x) for x in values.values()}) > 1:
            kind, sets = purl_kind(target), list(values.values())
            notation = all(any(same_version(kind, a, b) for b in other) for mine in sets for other in sets for a in mine)
            yield "conflict_fixed", "fixed_in", {"claims": claims[target], "product": target, "notation_only": notation,
                                                 "values": {who: sorted(x) for who, x in values.items()}}


def severity_conflicts(rows):
    """같은 CVSS 버전의 점수가 주체마다 다름, 또는 벡터로 다시 계산한 점수와 다름."""
    groups, claims = defaultdict(lambda: defaultdict(set)), defaultdict(list)
    for n, row in rows:
        if row[PREDICATE] != "hasAssessment" or '"kind":"cvss"' not in row[VALUE]:
            continue
        value = json.loads(row[VALUE])
        if "baseScore" not in value:
            continue
        groups[value["version"]][row[ASSERTER]].add(value["baseScore"])
        claims[value["version"]].append(n)
        score = cvss3(value["vector"]) if value["version"].startswith("3.") else None
        if score is not None and score != float(value["baseScore"]):
            yield "conflict_severity", "hasAssessment", {"claims": [n], "version": value["version"], "recomputed": f"{score:.1f}",
                                                         "values": {row[ASSERTER]: [value["baseScore"]]}}
    for version, values in groups.items():
        if len({frozenset(map(float, x)) for x in values.values()}) > 1:
            yield "conflict_severity", "hasAssessment", {"claims": claims[version], "version": version,
                                                         "values": {who: sorted(x, key=float) for who, x in values.items()}}


_CVSS = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
         "PR": {"N": .85, "L": .62, "H": .27}, "PR/C": {"N": .85, "L": .68, "H": .5}, "CIA": {"H": .56, "L": .22, "N": 0}}


def cvss3(vector):
    """CVSS 3.0·3.1 기본 점수. 벡터가 규격에 맞지 않으면 None. 두 버전은 올림 방식만 다르다."""
    version, *parts = vector.split("/")
    metric = dict(part.partition(":")[::2] for part in parts)
    try:
        changed = {"U": False, "C": True}[metric["S"]]
        losses = 1.0
        for name in "CIA":
            losses *= 1 - _CVSS["CIA"][metric[name]]
        base = 8.22
        for name in ("AV", "AC", "UI"):
            base *= _CVSS[name][metric[name]]
        base *= _CVSS["PR/C" if changed else "PR"][metric["PR"]]
    except KeyError:
        return None
    impact = 7.52 * (1 - losses - .029) - 3.25 * (1 - losses - .02) ** 15 if changed else 6.42 * (1 - losses)
    if impact <= 0:
        return 0.0
    score = min((1.08 if changed else 1) * (impact + base), 10)
    return ceil(score * 10) / 10 if version == "CVSS:3.0" else ceil(round(score * 100_000) / 10_000) / 10


def product_conflicts(rows, others):
    """conflict_verdict와 conflict_identity. others: 이 취약점을 다루는 권고의 주장(GHSA, Go, RustSec)."""
    claims = [(n, dict(zip(FIELDS, row)) | {"value": json.loads(row[VALUE])}) for n, row in [*rows, *((None, row) for row in others)]
              if row[PREDICATE] == "product_status" and purl_kind(row[OBJECT]) not in (None, "deb", "apk")]
    products, names = defaultdict(list), defaultdict(lambda: defaultdict(set))
    for n, claim in claims:
        products[claim["object"]].append((n, claim))
        names[purl_kind(claim["object"])][claim["asserter"]].add(claim["object"][5:])
    for sets in names.values():
        if any(not a & b for a, b in itertools.combinations(sets.values(), 2)):
            found = {f"purl:{x}" for group in sets.values() for x in group}
            yield "conflict_identity", "product_status", {"claims": [n for n, c in claims if n is not None and c["object"] in found],
                                                          "products": {who: sorted(x) for who, x in sets.items()}}
    for target, group in products.items():
        if len({(c["record"], c["value"]["unit"]) for _, c in group}) > 1:
            yield from verdict_conflicts(target, group)


def verdict_conflicts(target, group):
    """모든 경계 버전에서 단위마다 판정해, 한쪽은 영향이고 한쪽은 영향 없음인 버전을 찾는다."""
    kind, edges = purl_kind(target), set()
    for _, claim in group:
        for x in claim["value"]["intervals"]:
            if x["parseStatus"] == "ok":
                edges.update(v for v in (x.get("start"), x.get("upper"), x.get("version"), *(c["at"] for c in x.get("changes", []))) if v)
    for version in sorted(edges):
        units = defaultdict(list)
        for n, claim in group:
            found = versions.verdict(claim, versions.Component(target, version, kind, None))
            units[claim["asserter"], claim["record"], claim["value"]["unit"]].append((n, found.result))
        results = {unit: versions.combine([result for _, result in found])[0] for unit, found in units.items()}
        if {"affected", "unaffected"} <= set(results.values()):
            told = {unit: result for unit, result in results.items() if result in ("affected", "unaffected")}
            yield "conflict_verdict", "product_status", {
                "claims": sorted(n for unit in told for n, _ in units[unit] if n is not None), "product": target, "version": version,
                "verdicts": [{"asserter": who, "record_id": record, "result": result} for (who, record, _), result in sorted(told.items())]}


def merge_bucket(job):
    """주어의 글자가 같은 앞부분으로 시작하는 주장을 모두 모아 정렬하고 이슈를 찾는다.

    이슈의 claims에는 이 묶음 안의 순서(0부터)를 적고, 넣을 때 전체 번호로 바꾼다.
    """
    blocks, extra, advisories, lints = job
    lines = list(extra)
    for path, index in blocks:
        lines += normalize.read_blocks({"path": path, "index": {"x": index}}, "x")
    total, lines = len(lines), sorted(set(lines))
    text, issues, names, outcomes = [], [], set(), []
    waiting = defaultdict(list)
    for lint in lints:
        waiting[lint[0]].append(lint[1:])
    for subject, group in itertools.groupby((line.split("\t") for line in lines), key=lambda row: row[SUBJECT]):
        rows, start = list(group), len(text)
        outcomes += link_kisa(rows)
        differ = link_products(rows)
        rows.sort()
        text += ["\t".join(row) for row in rows]
        active = [(n, row) for n, row in enumerate(rows, start) if row[RECORD] not in INACTIVE]
        found = [*fixed_conflicts(active), *severity_conflicts(active), *product_conflicts(active, advisories.get(subject, ()))]
        for kind, predicate, record, at, detail in waiting.pop(subject, ()):
            claims = [n for n, row in enumerate(rows, start) if row[RECORD] == record and set(at) & set(json.loads(row[LOCATOR]))]
            found.append((kind, predicate, detail | {"claims": claims}))
        for row, target in differ:                      # 정렬한 뒤의 번호
            found.append(("lint", "product_status", {"claims": [start + next(n for n, x in enumerate(rows) if x is row)], "record_id": row[RECORD],
                          "rule": "KODA-PRODUCT", "locator": json.loads(row[LOCATOR]), "message": f"대응표는 {row[OBJECT]}, 규칙 KISA-PRODUCT는 {target}"}))
        issues += [(subject, *issue) for issue in found]
        for row in rows:
            if row[OBJECT] and row[PREDICATE] in ("product_status", "fixed_in") and row[ASSERTER][:4] in ("cna:", "adp:", "kisa"):
                name = (json.loads(row[VALUE])["product"] or {}).get("name")
                if name:
                    names.add((versions.name_key(name), row[OBJECT]))
    need(not waiting, f"주장이 없는 주어의 이슈: {sorted(waiting)[:3]}")
    return {"text": "\n".join(text), "count": len(text), "duplicates": total - len(text), "issues": issues, "names": sorted(names),
            "kisa": outcomes}


# ── 전체 합치기 ───────────────────────────────────────

def rows_of(results, table):
    for result in results:
        for line in normalize.read_blocks(result, table):
            yield json.loads(line)


def product_names(target):
    """식별자가 있는 제품을 이름으로 찾기 위한 글자(명세서 3절 name_index)."""
    if target.startswith("cpe:"):
        name = unescape(normalize.split_cpe(target)[4])
        return {name, name.replace("_", " ")}
    if target.startswith("purl:"):
        _, namespace, name, _, _ = versions.split_purl(target[5:])
        return {name, f"{namespace}/{name}" if namespace else name}
    return set()


class Merge:
    """정규화 결과 전체를 번호 붙이기 직전의 모양으로 만든다."""

    def __init__(self, results, deny, products=()):
        self.results = results
        self.records = {row[0]: row[1:] for row in rows_of(results, "record")}
        need(len(self.records) == sum(1 for _ in rows_of(results, "record")), "레코드 ID가 겹침")
        self.states = {ident: row[4] for ident, row in self.records.items()}
        self.quarantine = sorted(rows_of(results, "quarantine"))
        self.aliases = sorted({tuple(row) for row in rows_of(results, "alias")})
        raw = {row[0] for row in rows_of(results, "entity")}
        advisories = {entity[4:] for entity in raw if entity.startswith("adv:")}
        self.representative, self.rejected, self.alias_count = merge_aliases(self.aliases, self.states, advisories, deny)
        self.entities = {self.canonical(entity) for entity in raw}
        # 병합하지 않은 별칭과 격리된 레코드의 ID도 찾을 수 있어야 한다
        aliases = [(x, record) for a, b, relation, record in self.aliases if relation == "alias" for x in (a, b)]
        for ident in {x for x, _ in aliases} | {x for row in self.quarantine for x in row[4]}:
            if ident not in advisories and normalize.OWN_ID.fullmatch(ident):
                self.entities.add(self.canonical(f"vuln:{ident}") if not ident.startswith("DSA-") else f"adv:{ident}")
        self.identifiers = {}
        for entity in self.entities:
            prefix, _, ident = entity.partition(":")
            if KINDS[prefix] != "product" and not entity.startswith("vuln:KISA-"):
                need(self.identifiers.setdefault(ident, entity) == entity, f"ID 하나가 엔터티 둘에 이어짐: {ident}")
        for ident, first in self.representative.items():
            need(self.identifiers.setdefault(ident, f"vuln:{first}") == f"vuln:{first}", f"ID 하나가 엔터티 둘에 이어짐: {ident}")
        # 권고가 자신의 별칭으로 적은, 우리가 받지 않는 출처의 ID(TROVE 등)
        # ponytail: 두 권고가 같은 ID를 적으면 앞의 권고로만 찾는다. 지금 자료에는 없다
        for ident, record in aliases:
            if record.partition(":")[2] in advisories:
                self.identifiers.setdefault(ident, f"adv:{record.partition(':')[2]}")
        self.identifiers |= {cpe: f"product:{item['id']}" for item in products for cpe in item["cpe"]}      # 대응표가 같은 제품으로 본 CPE
        self.lost_aliases = sorted({x for x, _ in aliases} - self.identifiers.keys())
        self.useless_deny = sorted(sorted(pair) for pair in deny if len({self.identifiers.get(x) for x in pair}) < 2
                                   or not any(pair == {a, b} for a, b, relation, _ in self.aliases if relation == "alias"))

    def canonical(self, entity):
        prefix, _, ident = entity.partition(":")
        return f"vuln:{self.representative.get(ident, ident)}" if prefix == "vuln" else entity

    def labels(self):
        found = {}
        for ident, (*_, subject, label) in sorted(self.records.items()):        # 출처 이름의 글자 순서: cvelist, ghsa, go, rustsec
            if subject and label:
                found.setdefault(self.canonical(subject), label)
        return found

    def jobs(self):
        """묶음마다 (이름, merge_bucket의 인자). 이름의 글자 순서가 주장의 정렬 순서다."""
        blocks, extra, lints = defaultdict(list), defaultdict(list), defaultdict(list)
        about, statements = defaultdict(set), defaultdict(list)
        for result in self.results:
            for table, index in result["index"].items():
                if not table.startswith("claim/"):
                    continue
                name = table[6:]
                if name.startswith("vuln:") and not name.startswith("vuln:CVE-"):       # 병합되면 다른 묶음으로 간다
                    for line in normalize.read_blocks(result, table):
                        subject, _, rest = line.partition("\t")
                        line = f"{self.canonical(subject)}\t{rest}"
                        extra[normalize.bucket(line)].append(line)
                else:
                    blocks[name].append((result["path"], index))
                    if name in ("adv:GHSA", "adv:GO", "adv:RUSTSEC"):
                        for line in normalize.read_blocks(result, table):
                            row = line.split("\t")
                            if self.states[row[RECORD]] == "active":
                                if row[PREDICATE] == "describes":
                                    about[row[SUBJECT]].add(row[OBJECT])
                                elif row[PREDICATE] == "product_status":
                                    statements[row[SUBJECT]].append(row)
        for subject, *lint in rows_of(self.results, "issue"):
            line = self.canonical(subject)
            lints[normalize.bucket(line + "\t")].append([line, *lint])
        others = defaultdict(lambda: defaultdict(list))
        for advisory, targets in about.items():
            for target in targets:
                others[normalize.bucket(target + "\t")][target] += statements[advisory]
        for name in sorted(blocks.keys() | extra.keys() | lints.keys()):
            yield name, (blocks[name], extra[name], dict(others[name]), lints[name])

    def issues(self, catalogued):
        """레코드와 ID에서 나오는 이슈. 주장에서 나오는 것은 merge_bucket이 찾는다."""
        for ids, reason in self.rejected:
            for entity in {self.identifiers[x] for x in ids if x in self.identifiers}:
                yield entity, "alias_rejected", "alias", {"ids": list(ids), "reason": reason}
        for ident, reason, _, _, related in self.quarantine:
            for entity in {self.identifiers[x] for x in related}:
                yield entity, "quarantined", "", {"record_id": ident, "reason": reason}
        named = defaultdict(list)               # 철회된 레코드만 적은 별칭에는 주장이 없어, 어느 레코드가 적었는지 여기에 남긴다
        for a, b, relation, record in self.aliases:
            if relation == "alias":
                named[a].append(record)
                named[b].append(record)
        own = {ident.partition(":")[2] for ident, row in self.records.items() if row[0] in ("ghsa", "go", "rustsec")}
        for entity in self.entities:
            prefix, _, ident = entity.partition(":")
            if prefix in ("cwe", "capec") and entity not in catalogued:
                yield entity, "dangling_id", "", {"id": ident}
            elif prefix == "vuln" and not ident.startswith("KISA-"):
                here = [name for name in ("cvelist", "nvd") if f"{name}:{ident}" in self.states]
                if not here and ident not in own:
                    yield entity, "dangling_id", "", {"id": ident} | ({"record_ids": sorted(set(named[ident]))} if ident in named else {})
                elif len(here) == 1:
                    yield entity, "source_lag", "", {"present_in": here, "missing_in": sorted({"cvelist", "nvd"} - set(here))}


# ── SQLite ────────────────────────────────────────────

def write_database(path, *args):
    with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as db:
        return fill_database(db, *args)


def fill_database(db, merge, buckets, snapshot, sources, table):
    """표를 명세서 6절 순서로 채우고 건수와 이슈를 준다."""
    ddl = (normalize.SCHEMA.with_name("knowledge.sql")).read_text(encoding="utf-8")
    indexes = re.findall(r"^CREATE INDEX.*?;$", ddl, re.MULTILINE)
    db.executescript("PRAGMA page_size=8192; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-4000000;"
                     "PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=OFF;" + re.sub(r"^CREATE INDEX.*?;$", "", ddl, flags=re.MULTILINE))

    def fill(table, rows):
        db.execute("BEGIN")
        db.executemany(f"INSERT INTO {table}({','.join(TABLES[table])}) VALUES({','.join('?' * len(TABLES[table]))})", rows)
        db.execute("COMMIT")

    upstream = dict(rows_of(merge.results, "upstream"))
    fill("source", sorted((name, x["publisher"], x["authority"], x["terms"]["license"], f"{x['terms']['notice']} ({x['terms']['url']})",
                           snapshot["inputs"][name]["dataDate"], upstream.get(name) or snapshot["inputs"][name].get("git", {}).get("commit")
                           or snapshot["inputs"][name]["dataDate"]) for name, x in sources.items())
         + [("curation", "KODA", "제품 이름과 식별자의 대응", "KODA 내부 자료", "KODA 제품 대응표", table["date"], table["date"])] * bool(table["products"]))
    files = {}
    for sha, *rest in sorted(rows_of(merge.results, "file")):
        files.setdefault(sha, rest)
    file_n = {sha: n for n, sha in enumerate(files, 1)}
    fill("source_file", ((file_n[sha], sha, *rest) for sha, rest in files.items()))
    record_n = {ident: n for n, ident in enumerate(sorted(merge.records), 1)}
    fill("record", ((n, ident, row[0], file_n[row[1]], *row[2:8]) for ident, n in record_n.items() for row in [merge.records[ident]]))
    entity_n = {entity: n for n, entity in enumerate(sorted(merge.entities), 1)}
    labels = merge.labels()
    fill("entity", ((n, entity, KINDS[entity.partition(":")[0]], None if not entity.startswith("vuln:") else "advisory_set"
                     if entity.startswith("vuln:KISA-") else "single", labels.get(entity)) for entity, n in entity_n.items()))
    fill("identifier", sorted((ident, entity_n[entity]) for ident, entity in merge.identifiers.items()))
    fill("alias_assertion", sorted((a, b, relation, record_n[record]) for a, b, relation, record in merge.aliases))
    for result in merge.results:
        fill("condition", sorted((record_n[record], ref, content) for record, ref, content in rows_of([result], "condition")))
    fill("named_product", sorted({(name, vendor, record_n[record]) for name, vendor, record in rows_of(merge.results, "name")}))

    names, issues, catalogued, kisa, count, n = set(), [], set(), [], Counter(), 0
    for part in buckets:
        def numbered(part=part, start=n):
            for at, line in enumerate(part["text"].split("\n"), start + 1):
                row = line.split("\t")
                if row[PREDICATE] == "catalogEntry":
                    catalogued.add(row[SUBJECT])
                yield (at, entity_n[row[SUBJECT]], row[PREDICATE], entity_n[row[OBJECT]] if row[OBJECT] else None, record_n[row[RECORD]],
                       row[LOCATOR], row[ASSERTER], row[DERIVATION], row[VALUE] or None)
        fill("claim", numbered())
        issues += [(subject, kind, predicate, detail | {"claims": [x + n + 1 for x in detail["claims"]]})
                   for subject, kind, predicate, detail in part["issues"]]
        names.update(part["names"])
        kisa += part["kisa"]
        count["겹친 주장"] += part["duplicates"]
        n += part["count"]
    issues += [(entity, kind, predicate, {"claims": []} | detail) for entity, kind, predicate, detail in merge.issues(catalogued)]
    rows = sorted({(entity_n[entity], kind, predicate, normalize.dumps(detail)) for entity, kind, predicate, detail in issues})
    fill("issue", ((n, *row) for n, row in enumerate(rows, 1)))
    names.update((versions.name_key(name), entity) for entity in merge.entities for name in product_names(entity))
    names.update((versions.name_key(name), f"product:{item['id']}") for item in table["products"] for name in (item["name"], *item["names"]))
    # 대응표에 든 CPE의 이름은 대응표 제품을 가리킨다
    fill("name_index", sorted({(key, entity_n[merge.identifiers.get(entity, entity)]) for key, entity in names if key}))
    db.execute("INSERT INTO name_fts SELECT key, entity FROM name_index ORDER BY key, entity")
    for index in indexes:
        db.execute(index)
    db.execute("ANALYZE")
    schema = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
    vectors = collect.file_sha(normalize.SCHEMA.with_name("version-vectors.json"))
    fill("meta", sorted({"schema_version": SCHEMA_VERSION, "comparator_version": versions.COMPARATOR_VERSION,
                         "comparator_vectors_sha256": vectors, "schema_hash": normalize.digest(schema), "build_id": snapshot["build_id"],
                         "build_sequence": str(snapshot["build_sequence"]), "builder_commit": snapshot["builder"]["commit"]}.items()))
    tables = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in TABLES}
    return {"tables": tables, "schema_hash": normalize.digest(schema), "issues": Counter(kind for _, kind, _, _ in rows), "kisa": kisa,
            "count": count}


def read_only(path):
    db = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro&immutable=1", uri=True, check_same_thread=False)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def hash_rows(job):
    """표 하나의 일부를 읽어 해시를 내면서 번호와 정렬을 확인한다. 준 것: (해시, 첫 행의 정렬 값, 끝 행의 정렬 값, 조건 참조)."""
    path, table, low, high = job
    columns, sha, refs = TABLES[table], normalize.hashlib.sha256(), set()
    order = [columns.index(name) for name in SORTED.get(table, ())]
    where = f"WHERE n > {low} AND n <= {high} ORDER BY n" if order else f"ORDER BY {','.join(columns if table != 'condition' else columns[:2])}"
    if table == "meta":
        where = "WHERE key <> 'logical_hash' " + where
    first = last = None
    with contextlib.closing(read_only(path)) as db:
        for n, row in enumerate(db.execute(f"SELECT {','.join(columns)} FROM {table} {where}"), low + 1):
            sha.update(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
            if order:
                key = [("" if columns[i] != "object" else 0) if row[i] is None else row[i] for i in order]
                need(row[0] == n and (last is None or last < key), f"{table}: 번호나 순서가 틀림: {row[:4]}")
                first, last = first or key, key
            if table == "claim" and '"condition":{"ref":' in (row[8] or ""):
                refs.add((row[4], json.loads(row[8])["condition"]["ref"]))
    return sha.hexdigest(), first, last, refs


def logical_hash(path, tables, mapper):
    """허용 목록 표의 모든 행의 해시(설계서 10.6절). 큰 표는 50만 행씩 나눠 계산하고, 조각의 해시를 순서대로 다시 해시한다."""
    jobs = [(path, table, low, min(low + CHUNK, tables[table])) for table in TABLES
            for low in (range(0, tables[table], CHUNK) if table in SORTED else [0])]
    hashes, last, refs = defaultdict(list), {}, set()
    for (_, table, _, _), (sha, first, end, found) in zip(jobs, mapper(hash_rows, jobs)):
        need(first is None or table not in last or last[table] < first, f"{table}: 조각 사이의 순서가 틀림")
        hashes[table].append(sha)
        last[table] = end
        refs |= found
    return normalize.digest(hashes), refs


# ── 검사 (설계서 9.2·9.3절) ───────────────────────────

class Report:
    def __init__(self, overrides):
        self.checks, self.overrides, self.used = [], overrides, []

    def add(self, ident, observed, limit=None, ok=True, source=None, items=(), final=False):
        """ok가 None이면 보고만 한다. 허용 기록은 source가 있는 기준 초과에만 쓰고, final이면 쓰지 못한다."""
        status = "report" if ok is None else "pass" if ok else "fail"
        if status == "fail" and source and not final and (used := [x for x in self.overrides if x["source"] == source and x["check"] == ident]):
            status, self.used = "overridden", self.used + used
        self.checks.append({"id": ident, "source": source, "status": status, "observed": observed, "limit": limit, "items": list(items)[:200]})

    def failures(self):
        return [check for check in self.checks if check["status"] == "fail"]


INVARIANTS = {
    "외래 키": "SELECT * FROM pragma_foreign_key_check",
    "파일 구조": "SELECT * FROM pragma_integrity_check WHERE integrity_check <> 'ok'",
    "KISA 번호는 권고": "SELECT value FROM identifier JOIN entity ON n = entity WHERE value LIKE 'KISA-%' AND kind <> 'advisory'",
    "공지 묶음에는 ID가 없음": "SELECT id FROM entity JOIN identifier ON entity = n WHERE granularity = 'advisory_set'",
    "제품이 아닌 엔터티는 ID로 찾음": """SELECT id FROM entity WHERE kind <> 'product' AND granularity IS NOT 'advisory_set'
        AND NOT EXISTS (SELECT 1 FROM identifier WHERE entity = n AND value = substr(id, instr(id, ':') + 1))""",
    "한 엔터티에 CVE 하나": "SELECT entity FROM identifier WHERE value LIKE 'CVE-%' GROUP BY entity HAVING count(*) > 1",
    "등록된 규칙": None, "병합 근거": None, "이슈의 주장 번호": None, "조건 원문": None, "격리된 레코드": None,
    "모든 CVE 레코드": """SELECT id FROM record WHERE source_id = 'cvelist' AND substr(id, 9) NOT IN (SELECT value FROM identifier)""",
    "공지마다 hasNotice 하나": """SELECT r.id FROM record r WHERE source_id = 'kisa' AND (SELECT count(*) FROM claim c JOIN entity e
        ON e.n = c.subject WHERE c.record = r.n AND c.predicate = 'hasNotice' AND e.id = 'adv:KISA-' || replace(substr(r.id, 6), '/', '-')) <> 1""",
}


def check_database(path, merge, refs, report):
    """불변식. 하나라도 어기면 빌드를 버리고, 허용 기록으로도 넘길 수 없다."""
    def run(sql):
        with contextlib.closing(read_only(path)) as db:
            return db.execute(sql).fetchmany(20)

    with ThreadPoolExecutor(6) as pool:
        found = dict(zip(INVARIANTS, pool.map(lambda sql: run(sql) if sql else [], INVARIANTS.values())))
    with contextlib.closing(read_only(path)) as db:
        rules = {rule for (text,) in db.execute("SELECT DISTINCT derivation FROM claim WHERE derivation <> 'verbatim'") for rule in text[7:].split("+")}
        found["등록된 규칙"] = sorted(rules - normalize.RULES)
        have = {tuple(row) for row in db.execute("SELECT record, locator FROM condition")}
        found["조건 원문"] = sorted(refs ^ have)[:20]
        found["이슈의 주장 번호"] = [n for n, subject, detail in db.execute("SELECT n, subject, detail FROM issue").fetchall()
                               for claim in json.loads(detail)["claims"]
                               if db.execute("SELECT subject FROM claim WHERE n = ?", (claim,)).fetchone() != (subject,)][:20]
        ids = dict(db.execute("SELECT i.value, e.id FROM identifier i JOIN entity e ON e.n = i.entity"))
        links = defaultdict(set)
        for a, b, record in db.execute("SELECT a, b, r.id FROM alias_assertion JOIN record r ON r.n = record WHERE relation = 'alias' AND state = 'active'"):
            links[a].add(b)
            links[b].add(a)
        states = dict(db.execute("SELECT id, state FROM record WHERE source_id = 'cvelist'"))
        found["병합 근거"] = [value for value, entity in ids.items() if entity != f"vuln:{value}" and entity.startswith("vuln:")
                          and not (any(ids.get(other) == entity for other in links[value])
                                   and (not entity.startswith("vuln:CVE-") or states.get(f"cvelist:{entity[5:]}") in ("active", "quarantined")))][:20]
        noted = {(entity, json.loads(detail)["record_id"]) for entity, detail in db.execute(
            "SELECT e.id, detail FROM issue i JOIN entity e ON e.n = i.subject WHERE i.kind = 'quarantined'")}
        kept = {ident for (ident,) in db.execute("SELECT id FROM record WHERE state = 'quarantined'")}
        found["격리된 레코드"] = sorted(kept ^ {row[0] for row in merge.quarantine})[:20] + [
            [row[0], ident] for row in merge.quarantine for ident in row[4] if (ids.get(ident), row[0]) not in noted][:20]
    for ident, rows in found.items():
        report.add(ident, len(rows), 0, not rows, items=rows)


def check_counts(count, snapshot, merge, database, report):
    """건수 대사, 출처끼리 맞춰 보기, 보고용 건수."""
    for name, entry in snapshot["inputs"].items():
        expected = entry["counts"]["records"] + sum(entry["counts"].get(x, 0) for x in (
            "categories", "views", "missing", "unlisted", "deleted"))       # CWE, KISA는 records에 이것들이 빠져 있다
        got = count[f"항목 {name}"] if name == "alpine" else count[f"입력 {name}"]
        kept, bad = count[f"정규 {name}"], count[f"격리 {name}"]
        left = sum(n for key, n in count.items() if key.startswith(f"제외레코드 {name} "))
        report.add("수집한 건수와 읽은 건수", got, expected, got == expected, name, final=True)
        report.add("입력 = 정규 + 격리 + 제외", [count[f"입력 {name}"], kept, bad, left], 0, count[f"입력 {name}"] == kept + bad + left, name, final=True)
        limit = 0 if name == "kisa" else QUARANTINE_LIMIT
        report.add("격리 비율", bad, limit, bad <= limit * count[f"입력 {name}"], name, [row[:2] for row in merge.quarantine if row[0].startswith(f"{name}:")])
        if entry["stale"]:
            report.add("오래된 자료", entry["dataDate"], entry["freshness"]["maxAgeDays"], None, name)
        if entry.get("warnings"):
            report.add("수집할 때의 주의", len(entry["warnings"]), None, None, name, entry["warnings"])
    gone = sorted(ident for ident, state in merge.states.items() if state == "removed_at_source")
    report.add("원문이 삭제된 KISA 공지", len(gone), None, None, "kisa", gone)
    notices = sorted(rows_of(merge.results, "notice"), reverse=True)[:30]
    tables = [row for row in notices if row[2]]
    cells, read = sum(row[3] for row in tables), sum(row[4] for row in tables)
    if len(notices) == 30:                              # 글이 모자라면(시험용 자료) 비율에 뜻이 없다
        report.add("KISA 최근 공지 30건 중 버전 표가 있는 공지", len(tables), 12, len(tables) >= 12, "kisa")
    report.add("KISA 최근 공지의 버전 칸 해석", [read, cells], None, None, "kisa")

    cve = {name: {ident.partition(":")[2]: state for ident, state in merge.states.items() if ident.startswith(f"{name}:")}
           for name in ("cvelist", "nvd", "kev", "epss")}
    lag = cve["cvelist"].keys() ^ cve["nvd"].keys()
    report.add("cvelist와 NVD 중 한쪽에만 있는 CVE", len(lag), LAG_LIMIT, len(lag) <= LAG_LIMIT * len(cve["cvelist"]), "nvd", sorted(lag))
    lost = cve["epss"].keys() - cve["cvelist"].keys()
    report.add("cvelist에 없는 EPSS의 CVE", len(lost), LAG_LIMIT, len(lost) <= LAG_LIMIT * len(cve["epss"]), "epss", sorted(lost))
    apart = {x for x in cve["cvelist"].keys() & cve["nvd"].keys() if (cve["cvelist"][x] == "rejected") != (cve["nvd"][x] == "rejected")}
    report.add("cvelist와 NVD 중 한쪽만 거부한 CVE", len(apart), None, None, items=sorted(apart))
    odd = {x for x in cve["kev"] if cve["cvelist"].get(x) != "active"}
    report.add("공개된 CVE가 아닌 KEV 항목", len(odd), None, None, "kev", sorted(odd))
    report.add("별칭", merge.alias_count, None, None)
    report.add("쓰이지 않거나 다른 길로 이어진 alias-deny.json 항목", len(merge.useless_deny), 0, not merge.useless_deny, items=merge.useless_deny)
    report.add("찾을 수 없는 별칭", len(merge.lost_aliases), None, None, items=merge.lost_aliases)
    linked = Counter(f"{row[0]} {'CVE' if merge.canonical(row[8]).startswith('vuln:CVE-') else row[8].partition(':')[0]}"
                     for row in merge.records.values() if row[8])
    report.add("레코드가 이어진 엔터티", dict(sorted(linked.items())), None, None)
    for prefix in ("규칙", "구간", "제외", "제외레코드", "주장"):
        report.add(prefix, {key[len(prefix) + 1:]: n for key, n in sorted(count.items()) if key.startswith(prefix + " ") and n}, None, None)
    report.add("식별자에 이어지지 않은 제품 진술(KISA-PRODUCT 전)", count["식별자에 이어지지 않은 제품 진술"], None, None)
    report.add("이슈", dict(sorted(database["issues"].items())), None, None)
    report.add("겹쳐서 하나만 둔 주장", database["count"]["겹친 주장"], None, None)
    kisa_names(database["kisa"], report)
    for ident in ("마지막 반입 빌드와 비교", "Grype DB ID 대조", "탐지 자료(nvd.json) 별칭 대조"):
        report.add(ident, "하지 않음: 반입한 빌드나 탐지 자료가 필요한 4단계의 검사", None, None)


def kisa_names(outcomes, report):
    """KISA 이름 연결의 결과와, 대응표를 만들 때 먼저 볼 이름(설계서 10.4절)."""
    report.add("KISA 이름을 CPE에 이은 결과", dict(sorted(Counter(reason for _, reason, _, _ in outcomes).items())), None, None, "kisa")
    linked, waiting, single = set(), Counter(), defaultdict(lambda: defaultdict(set))
    for name, reason, subject, only in outcomes:
        key = versions.name_key(name)
        if reason == "이음":
            linked.add(key)
        elif reason in ("CVE 칸이 없음", "그 CVE에 CPE가 없음"):
            waiting[key] += 1
        elif reason == "맞는 이름이 없음" and only:
            single[key][only].add(subject)
    items = [[name, n] for name, n in sorted(waiting.items()) if name in linked]
    report.add("대응표 후보: 다른 행만 이어진 이름", len(items), None, None, "kisa", items)
    items = [[name, target, len(cves)] for name, found in sorted(single.items()) for target, cves in found.items()
             if len(found) == 1 and len(cves) >= 3]
    report.add("대응표 후보: 여러 CVE에서 제품 하나로 모이는 이름", len(items), None, None, "kisa", items)


# ── 빌드 ──────────────────────────────────────────────

def unpack_cves(inputs):
    """cvelist의 바깥 zip을 확인하고 안쪽 zip을 작업 폴더에 푼다."""
    outer = io.BytesIO(inputs.read(inputs.files("cvelist")[0]["sha256"]))
    with zipfile.ZipFile(outer) as archive, archive.open("cves.zip") as source, open(inputs.work / "cves.zip", "wb") as target:
        shutil.copyfileobj(source, target, 1 << 22)


def first_stage(job):
    kind, args = job
    return {"git": check_git, "l1": normalize.run, "cves": search_cves}[kind](*args)


def compute(root, snapshot, folder, work, report, *, workers=WORKERS, backwards=False):
    """스냅숏의 입력만 읽어 folder/knowledge.db를 만들고 검사한다. 시각과 환경에 기대지 않는다."""
    sources = load_sources(root)
    need(file_hashes(root, ["curation"]) == snapshot["curation"], "curation/ 파일이 스냅숏과 다름")
    table = load_products(root)
    inputs = normalize.Inputs(root, snapshot, sources, work)
    unpack_cves(inputs)
    jobs = [("git", (inputs.store.raw / "git" / name, entry["git"]["commit"], entry["git"]["tree"]))
            for name, entry in snapshot["inputs"].items() if entry.get("git")]
    jobs += [("l1", (job, root, snapshot, sources, work)) for job in normalize.jobs(snapshot)]
    context = multiprocessing.get_context("spawn")
    pool = (lambda *args: Workers(workers, context, *args)) if workers else InProcess
    with pool() as first:
        parts = first.map(first_stage, [("cves", (work / "cves.zip", n, WORKERS, table)) for n in range(WORKERS)] if table["products"] else [])
        results = [x for x in first.map(first_stage, jobs[::-1] if backwards else jobs) if x]
        cves, broken = (sorted(sum(x, [])) for x in zip(*parts)) if table["products"] else ([], [])
    (work / "cves.zip").unlink()
    if table["products"]:
        results.append(read_products(root, table, snapshot["curation"]["curation/products.json"], work))
    merge = Merge(results, load_deny(root), table["products"])
    check_originals(table, merge.records)
    inactive = frozenset(ident for ident, state in merge.states.items() if state != "active")
    path = folder / "knowledge.db"
    with pool(start_worker, (inactive, name_table(table))) as second:
        database = write_database(path, merge, second.map(merge_bucket, [job for _, job in merge.jobs()]), snapshot, sources, table)
        logical, refs = logical_hash(path, database["tables"], second.map)
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO meta VALUES('logical_hash', ?)", (logical,))
    count = Counter()
    for result in results:
        count.update(result["count"])
    check_database(path, merge, refs, report)
    check_counts(count, snapshot, merge, database, report)
    if table["products"]:
        check_products(path, table, report, cves, broken)
    lost = [{"record_id": row[0], "reason": row[1], "file": row[2], "locator": row[3], "related_ids": row[4]} for row in merge.quarantine]
    counts = {name: {"input": count[f"입력 {name}"], "normalized": count[f"정규 {name}"], "quarantined": count[f"격리 {name}"],
                     "excluded": sum(n for key, n in count.items() if key.startswith(f"제외레코드 {name} "))} for name in snapshot["inputs"]}
    return {"logical_hash": logical, "schema_hash": database["schema_hash"], "tables": database["tables"], "sources": counts, "quarantined": lost}


class Workers(ProcessPoolExecutor):
    """작업 프로세스가 죽으면 기다리지 않고 BrokenProcessPool이 난다. 실패하면 남은 작업을 버린다."""

    def __exit__(self, *error):
        self.shutdown(cancel_futures=True)


class InProcess:
    """작은 자료(시험)는 프로세스를 띄우지 않고 차례로 돌린다."""

    def __init__(self, initializer=None, arguments=()):
        if initializer:
            initializer(*arguments)

    __enter__ = lambda self: self
    __exit__ = lambda self, *error: None
    map = staticmethod(map)


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=1) + "\n", encoding="utf-8")


@contextlib.contextmanager
def workspace(root):
    """build/ 안의 작업 폴더. 끝나면 지운다."""
    (root / "build").mkdir(exist_ok=True)
    for old in (root / "build").glob(".work-*"):        # 중단된 빌드가 남긴 것. 잠금을 잡았으므로 쓰는 프로세스가 없다
        shutil.rmtree(old)
    folder = Path(tempfile.mkdtemp(prefix=".work-", dir=root / "build"))
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def build(root, snapshot, *, workers=WORKERS):
    """빌드 하나를 만들어 build/<build_id>로 옮긴다. 검사에 하나라도 걸리면 자료를 남기지 않고 보고서만 남긴다."""
    need(not (root / "shipped.json").exists(), "반입한 빌드와 비교하는 검사(설계서 9.3절)가 아직 없어 빌드하지 않음")
    target = root / "build" / snapshot["build_id"]
    need(not target.exists(), f"이미 있는 빌드: {target.name}")
    overrides = root / "curation/overrides.json"
    overrides = json.loads(overrides.read_text(encoding="utf-8")) if overrides.exists() else []
    report = Report([x for x in overrides if x.get("input") and x["input"] == input_hash(snapshot["inputs"][x["source"]])])
    with workspace(root) as work:
        done = work / "done"
        done.mkdir()
        result = compute(root, snapshot, done, work, report, workers=workers)
        for name, entry in snapshot["inputs"].items():
            report.add("입력 해시(허용 기록의 input)", input_hash(entry), None, None, name)
        write_json(done / "validation-report.json", {"checks": report.checks})
        if report.failures():
            shutil.copy(done / "validation-report.json", root / "build" / f"failed-{target.name}.json")
            raise Fail("검사 실패: " + "; ".join(f"{x['id']} {x['source'] or ''} {x['observed']} {x['items'][:3]}" for x in report.failures()))
        write_json(done / "quarantined-ids.json", result["quarantined"])
        scrub = collect.Store(root).read("scrub")
        write_json(done / "build-manifest.json", {
            "manifest_version": 1, **{key: snapshot[key] for key in SNAPSHOT}, "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "previous_logical_hash": None, "schema_version": SCHEMA_VERSION, "comparator_version": versions.COMPARATOR_VERSION,
            "comparator_vectors_sha256": snapshot["builder"]["files"]["schema/version-vectors.json"],
            "counts": {"sources": result["sources"], "tables": result["tables"]}, "logical_hash": result["logical_hash"],
            "schema_hash": result["schema_hash"], "overrides": report.used, "last_scrub": scrub,
            "files": {name: collect.file_sha(done / name) for name in ("knowledge.db", "quarantined-ids.json", "validation-report.json")},
            "sources": [{"id": name, "data_date": x["dataDate"], "checked_at": x["checkedAt"], "freshness": {
                "basis": x["freshness"]["basis"], "max_age_days": x["freshness"]["maxAgeDays"]}} for name, x in snapshot["inputs"].items()],
            "rebuilds": []})
        done.rename(target)
    return target


# ── 다시 만들어 비교 (설계서 10.6절) ──────────────────

CONDITIONS = {"PYTHONHASHSEED": "20261224", "TZ": "Pacific/Kiritimati", "LC_ALL": "C"}


def rebuild(root, target):
    """새 프로세스, 다른 폴더, 다른 해시 시드·시간대·로캘, 거꾸로 읽는 순서, 네트워크 차단으로 다시 만든다."""
    path = target / "build-manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for name, sha in manifest["files"].items():
        need(collect.file_sha(target / name) == sha, f"{name}이 매니페스트와 다름")
    with tempfile.TemporaryDirectory() as folder:
        code = [sys.executable, str(root / "knowledge_build.py"), "--again", str(path)]
        done = subprocess.run(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", *code], cwd=folder,
                              env=os.environ | CONDITIONS | {"TMPDIR": folder}, capture_output=True, text=True, check=False)
    need(done.returncode == 0, f"다시 만들지 못함: {done.stderr[-500:]}")
    logical = json.loads(done.stdout.splitlines()[-1])["logical_hash"]
    need(logical == manifest["logical_hash"], f"논리 해시가 다름: {manifest['logical_hash']} / {logical}")
    manifest["rebuilds"].append({"at": datetime.now(UTC).isoformat(timespec="seconds"), "logical_hash": logical, "platform": platform.platform(),
                                 "conditions": CONDITIONS | {"order": "reversed", "network": "blocked", "folder": "temporary"}})
    write_json(path, manifest)


def again(root, path):
    """rebuild가 띄운 프로세스에서 돈다."""
    snapshot = {key: value for key, value in json.loads(Path(path).read_text(encoding="utf-8")).items() if key in SNAPSHOT}
    need(snapshot["builder"]["environment"] == environment(), f"빌드 환경이 다름: {environment()}")
    need(snapshot["builder"]["files"] == file_hashes(root, CODE), "빌더 코드가 그 빌드와 다름")
    need_committed(root)
    with tempfile.TemporaryDirectory() as folder:
        report = Report([])
        result = compute(root, snapshot, Path(folder), Path(folder), report, backwards=True)
    print(json.dumps({"logical_hash": result["logical_hash"]}))


def main(arguments):
    parser = argparse.ArgumentParser(description="knowledge.db 빌더")
    parser.add_argument("--rebuild", metavar="빌드", help="이 빌드를 조건을 바꿔 다시 만들어 비교")
    parser.add_argument("--again", help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    try:
        if options.again:
            again(ROOT, options.again)
            return 0
        with collect.Store(ROOT).lock():
            free = shutil.disk_usage(ROOT).free
            need(free >= NEED_BYTES, f"남은 공간이 부족함: {free / 10**9:.1f}GB")
            if options.rebuild:
                rebuild(ROOT, ROOT / "build" / Path(options.rebuild).name)
                print("논리 해시가 같음")
            else:
                print(build(ROOT, take_snapshot(ROOT, datetime.now(UTC))))
        return 0
    except (Fail, OSError, ValueError, BrokenProcessPool) as error:
        print(f"빌드하지 못함: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
