"""수집한 원본 레코드를 주장으로 바꾼다(L1). 규칙은 설계서 7·8절, 결과의 뜻은 자료 명세서.

변환 함수는 원본 레코드 하나를 받아 Record에 주장을 적는다. 읽는 함수(read_*)는 원본 파일을 열어 레코드를 하나씩 넘긴다.
표준 라이브러리만 쓴다.
"""
import bz2
import gzip
import hashlib
import io
import json
import re
import tomllib
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter, defaultdict
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from itertools import pairwise
from pathlib import Path

import collect
from knowledge_versions import distro_purl, make_purl, name_key, parse, product_purl

RULES = {"CVE-0", "CVE-STAR", "CVE-WILD", "RUSTSEC-REQ", "DEBIAN-OVAL", "ALPINE-SECFIXES", "KISA-GRID", "KISA-CVE-TEXT",
         "KISA-ADVISORY-SET", "KISA-PRODUCT", "KODA-PRODUCT", "K1", "K2", "K5", "K6", "K7", "K8"}
CVE = r"CVE-[0-9]{4}-[0-9]{4,19}"
GHSA = r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}"
SCHEMA = Path(__file__).with_name("schema") / "claim-value.schema.json"
OWN_ID = re.compile(rf"{CVE}|{GHSA}|GO-[0-9]{{4}}-[0-9]{{4,}}|RUSTSEC-[0-9]{{4}}-[0-9]{{4}}|DSA-[0-9]+-[0-9]+")
MENTIONED = re.compile(rf"(?<![0-9A-Za-z-])(?:{CVE}|{GHSA})(?![0-9A-Za-z])")
BROKEN = (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError, ET.ParseError, collect.Fail)


# ── JSON ──────────────────────────────────────────────

class Whole(int):
    """`5.0`처럼 정수와 같은 소수. 정규 JSON에서는 5이고, 원문 글자는 text에 있다."""


class Decimal(float):
    pass


def _number(text):
    value = float(text)
    value = Whole(value) if value.is_integer() else Decimal(value)
    value.text = text
    return value


def loads(raw):
    return json.loads(raw, parse_float=_number)


def dumps(value):
    """정규 JSON(RFC 8785)."""
    # ponytail: 지수 표기 숫자(1e-07)와 BMP 밖 글자가 든 키의 순서는 규격과 다르다. 출처 12개에는 없다
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def number_text(value):
    """점수의 원문 글자(`5.0`)."""
    return getattr(value, "text", None) or str(value)


def digest(data):
    return hashlib.sha256(data if isinstance(data, bytes) else dumps(data).encode()).hexdigest()


def moment(text):
    """UTC ISO 8601(`Z`). 시간대가 없으면 UTC로 읽고, 날짜만 있으면 날짜 그대로."""
    if not text:
        return None
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        return date.fromisoformat(text).isoformat()
    value = datetime.fromisoformat(text)
    value = value if value.tzinfo else value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


# ── 주장 스키마 검사 ──────────────────────────────────

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None), "integer": int}


def compile_schema(node, root):
    """JSON Schema를 검사 함수로 바꾼다. 함수는 맞으면 None, 틀리면 이유를 준다. 모르는 키워드가 있으면 실패한다."""
    if isinstance(node, bool):
        return (lambda v: None) if node else (lambda v: "있으면 안 됨")
    checks, node = [], dict(node)
    for name in ("$schema", "$id", "$defs", "title"):
        node.pop(name, None)
    sub = lambda key: compile_schema(node.pop(key), root)
    if "$ref" in node:
        target = root
        for part in node.pop("$ref").removeprefix("#/").split("/"):
            target = target[part]
        checks.append(compile_schema(target, root))
    if "const" in node:
        const = node.pop("const")
        checks.append(lambda v: None if v == const and type(v) is type(const) else f"{const!r}이 아님")
    if "enum" in node:
        options = node.pop("enum")
        checks.append(lambda v: None if v in options else f"허용하지 않는 값 {v!r}")
    if "type" in node:
        kinds = node.pop("type")
        kinds = tuple(_TYPES[k] for k in ([kinds] if isinstance(kinds, str) else kinds))
        checks.append(lambda v: None if isinstance(v, kinds) and (bool in kinds or v is not True and v is not False)
                      else f"유형이 다름: {type(v).__name__}")
    if "pattern" in node:
        search = re.compile(node.pop("pattern")).search
        checks.append(lambda v: None if not isinstance(v, str) or search(v) else f"형식이 다름: {v[:80]!r}")
    if "minLength" in node:
        shortest = node.pop("minLength")
        checks.append(lambda v: "빈 글자" if isinstance(v, str) and len(v) < shortest else None)
    if "minimum" in node:
        least = node.pop("minimum")
        checks.append(lambda v: "너무 작음" if isinstance(v, int) and v < least else None)
    if "minItems" in node:
        fewest = node.pop("minItems")
        checks.append(lambda v: "항목이 모자람" if isinstance(v, list) and len(v) < fewest else None)
    if node.pop("uniqueItems", False):
        checks.append(lambda v: "항목이 겹침" if isinstance(v, list) and len({dumps(x) for x in v}) < len(v) else None)
    if "minProperties" in node:
        least_keys = node.pop("minProperties")
        checks.append(lambda v: "비어 있음" if isinstance(v, dict) and len(v) < least_keys else None)
    if "required" in node:
        required = node.pop("required")
        checks.append(lambda v: next((f"{k} 없음" for k in required if k not in v), None) if isinstance(v, dict) else None)
    known = {k: compile_schema(x, root) for k, x in node.pop("properties", {}).items()}
    if node.pop("additionalProperties", True) is False:
        checks.append(lambda v: next((f"모르는 필드 {k}" for k in v if k not in known), None) if isinstance(v, dict) else None)
    if known:
        def properties(v):
            if isinstance(v, dict):
                for key, check in known.items():
                    if key in v and (error := check(v[key])):
                        return f"{key}: {error}"
        checks.append(properties)
    if "items" in node:
        item = sub("items")
        checks.append(lambda v: next((e for x in v if (e := item(x))), None) if isinstance(v, list) else None)
    if "not" in node:
        banned = sub("not")
        checks.append(lambda v: None if banned(v) else "함께 있으면 안 됨")
    if "if" in node:
        when, then, other = sub("if"), sub("then"), compile_schema(node.pop("else", True), root)
        checks.append(lambda v: other(v) if when(v) else then(v))
    for name, wrong in (("allOf", None), ("anyOf", lambda n: n == 0), ("oneOf", lambda n: n != 1)):
        if name in node:
            parts = [compile_schema(x, root) for x in node.pop(name)]
            if wrong is None:
                checks += parts
            else:
                def some(v, parts=parts, wrong=wrong):
                    errors = [part(v) for part in parts]
                    if wrong(errors.count(None)):
                        # 술어가 다른 갈래의 이유는 뒤로 보낸다
                        return min((e for e in errors if e), key=lambda e: e.startswith("predicate"), default="여러 형식에 맞음")
                checks.append(some)
    if node:
        raise ValueError(f"모르는 스키마 키워드: {sorted(node)}")
    if len(checks) == 1:
        return checks[0]

    def run(v):
        for check in checks:
            if error := check(v):
                return error
    return run


def claim_check():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    return compile_schema(schema, schema)


# ── 레코드 하나 ───────────────────────────────────────

class Record:
    """원본 레코드 하나에서 나온 것. 변환 함수가 채운다."""

    def __init__(self, source, ident):
        self.source, self.id = source, f"{source}:{ident}"
        self.subject = self.label = self.published = self.updated = self.license = None
        self.state, self.content = "active", None       # content: 해시를 낼 내용(수정 시각은 뺌)
        self.claims, self.lints, self.aliases, self.conditions = [], [], [], {}
        self.names, self.excluded = set(), Counter()
        self.lenient = False                            # KISA: 틀린 주장만 빼고 나머지는 남긴다

    def claim(self, predicate, target, value, asserter, locator, rules=(), subject=None):
        self.claims.append({"subject": subject or self.subject, "predicate": predicate, "object": target, "value": value,
                            "asserter": asserter, "derivation": "parsed:" + "+".join(rules) if rules else "verbatim",
                            "record_id": self.id, "locator": [locator] if isinstance(locator, str) else locator})

    def issue(self, kind, predicate, at, detail):
        """합칠 때 이 레코드의 주장 가운데 at의 위치가 든 것의 번호가 detail.claims가 된다."""
        self.lints.append([self.subject, kind, predicate, self.id, at, detail])

    def lint(self, rule, message, locator):
        locator = [locator] if isinstance(locator, str) else locator
        self.issue("lint", "product_status", locator, {"rule": rule, "message": message, "locator": locator, "record_id": self.id})

    def name(self, product):
        """이름으로만 적혔거나 식별자로 정할 수 없는 제품."""
        if product and product.get("name") and (key := name_key(product["name"])):
            self.names.add((key, name_key(product.get("vendor") or "")))


class Output:
    """정규화 작업 하나의 출력 파일. 표마다 압축한 덩어리로 쓰고, 덩어리의 위치를 index에 적는다.

    주장은 한 줄이 (subject, predicate, object, record, locator, asserter, derivation, value)를 탭으로 이은 것이다.
    명세서 6절의 정렬 순서와 같아서 줄을 그대로 정렬하면 번호 순서가 된다. 나머지 표는 한 줄이 JSON 배열이다.
    """

    BLOCK = 4 << 20

    def __init__(self, path, check):
        self.path, self.check = path, check
        self.file, self.hash, self.index = open(path, "wb"), hashlib.sha256(), {}       # noqa: SIM115 close()가 닫는다
        self.lines, self.sizes = defaultdict(list), Counter()
        self.entities, self.count = set(), Counter()

    def write(self, table, line):
        if "\n" in line:
            raise ValueError("줄바꿈이 든 값")
        self.lines[table].append(line)
        self.sizes[table] += len(line)
        if self.sizes[table] > self.BLOCK:
            self.flush(table)

    def row(self, table, *values):
        self.write(table, json.dumps(values, ensure_ascii=False, separators=(",", ":")))

    def flush(self, table):
        raw = "\n".join(self.lines.pop(table)).encode()
        self.sizes.pop(table)
        self.hash.update(f"{table} {len(raw)}\n".encode() + raw)
        data = zlib.compress(raw, 1)
        self.index.setdefault(table, []).append((self.file.tell(), len(data)))
        self.file.write(data)

    def add(self, source, ident, file, locator, raw, convert, *args):
        """레코드 하나를 바꾸고 변환 함수의 결과를 준다. 규칙에 맞지 않으면 통째로 격리한다(설계서 9.2절)."""
        record = Record(source, ident)
        try:
            result = convert(record, raw, *args)
            lines = self.claim_lines(record)
            tail = json.dumps([*record.lints, *record.aliases, *map(list, record.names), record.label, record.id], ensure_ascii=False)
            tail.encode()                       # 짝이 없는 서러게이트는 UTF-8로 쓸 수 없다
        except BROKEN as error:
            self.quarantine(record.id, file, locator, raw, f"{type(error).__name__}: {error}")
            return None
        for line in lines:
            self.write("claim/" + bucket(line), line)
        for claim in record.claims:
            self.entities.add(claim["subject"])
            if claim["object"]:
                self.entities.add(claim["object"])
            self.count[f"주장 {claim['asserter'].partition(':')[0]} {claim['predicate']}"] += 1
            self.count[f"규칙 {claim['derivation']}"] += claim["derivation"] != "verbatim"
            if claim["predicate"] == "product_status":
                self.count["식별자에 이어지지 않은 제품 진술"] += claim["object"] is None
                self.count.update(f"구간 {x['parseStatus']}" for x in claim["value"]["intervals"])
        if record.subject:                              # Alpine 레코드는 패키지 하나라서 주어가 없다
            self.entities.add(record.subject)
        self.row("record", record.id, source, file, dumps(locator), digest(record.content), record.state, record.published,
                 record.updated, record.license, record.subject, record.label)
        for lint in record.lints:
            self.row("issue", *lint)
        for a, b, relation in dict.fromkeys(record.aliases):
            self.row("alias", a, b, relation, record.id)
        for key in sorted(record.names):
            self.row("name", *key, record.id)
        for ref, content in record.conditions.items():
            self.row("condition", record.id, ref, dumps(content))
        for reason, n in record.excluded.items():
            self.count[f"제외 {source} {reason}"] += n
        self.count[f"정규 {source}"] += 1
        return result

    def claim_lines(self, record):
        lines, good = [], []
        for claim in record.claims:
            error = self.check(claim)
            if not error and not {"verbatim"} >= {claim["derivation"]} and not RULES.issuperset(claim["derivation"][7:].split("+")):
                error = f"등록되지 않은 규칙 {claim['derivation']}"
            value = "" if claim["value"] is None else dumps(claim["value"])
            line = "\t".join((claim["subject"], claim["predicate"], claim["object"] or "", claim["record_id"], dumps(claim["locator"]),
                              claim["asserter"], claim["derivation"], value))
            if not error and (line.count("\t") != 7 or re.search("[\0-\x08\n-\x1f]", line)):
                error = "제어문자가 든 값"
            if error and not record.lenient:
                raise ValueError(f"{claim['predicate']} {claim['locator'][0]}: {error}")
            if error:
                record.lint("CLAIM-SCHEMA", f"{claim['predicate']}: {error}", claim["locator"])
            else:
                line.encode()
                lines.append(line)
                good.append(claim)
        record.claims = good
        return lines

    def quarantine(self, ident, file, locator, raw, reason):
        source, _, own = ident.partition(":")
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else ET.tostring(raw[0], "unicode") if isinstance(raw, list) \
            else json.dumps(raw, ensure_ascii=False)
        related = set(MENTIONED.findall(text)) | {part for part in own.split("/") if OWN_ID.fullmatch(part)}
        self.row("quarantine", ident, reason.encode("utf-8", "backslashreplace").decode(), file, locator, sorted(related))
        self.row("record", ident, source, file, dumps(locator), hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest(),
                 "quarantined", None, None, None, None, None)
        self.count[f"격리 {source}"] += 1

    def close(self):
        for entity in sorted(self.entities):
            self.row("entity", entity)
        for table in sorted(self.lines):
            self.flush(table)
        self.file.close()
        return {"path": str(self.path), "index": self.index, "sha256": self.hash.hexdigest(), "count": dict(self.count)}


def bucket(line):
    """합치기 단위. 글자 순서가 주장의 정렬 순서와 같아야 한다: CVE는 연도와 번호 첫 자리, 나머지는 ID의 종류."""
    return line[:15] if line.startswith("vuln:CVE-") else "product" if line.startswith("product:") else line[:line.index("-")]


def read_blocks(result, table):
    """작업 하나의 출력에서 표 하나의 줄."""
    with open(result["path"], "rb") as file:
        for offset, size in result["index"].get(table, []):
            file.seek(offset)
            yield from zlib.decompress(file.read(size)).decode().split("\n")


# ── 버전 구간 ─────────────────────────────────────────

NOWHERE = {"start": None, "startInclusive": None, "upper": None, "upperKind": "none"}


def grade(x):
    """체계를 아는 구간의 parseStatus. 해석되면 changes를 버전 순서로 정렬한다."""
    scheme, changes = x["scheme"], x.get("changes", [])
    values = [v for v in (x.get("start"), x.get("upper"), x.get("version")) if v is not None] + [c["at"] for c in changes]
    if any("*" in v for v in values):
        return "wildcard"
    if any(parse(scheme, v) is None for v in values):
        return "version_syntax"
    changes.sort(key=lambda c: parse(scheme, c["at"]))
    if x.get("start") is not None and x.get("upper") is not None:
        low, high = parse(scheme, x["start"]), parse(scheme, x["upper"])
        closed = x["startInclusive"] and x["upperKind"] in ("last_affected", "lessThanOrEqual")
        if high < low or high == low and not closed:
            return "sort_failed"                # 어떤 버전도 담지 못하는 구간
    return "ok"


def closure_allowed(intervals, closure, conditional=False):
    """범위 밖의 상태를 써도 되는지(설계서 8.1절)."""
    git = [x for x in intervals if x["parseStatus"] == "skipped_git"]
    rest = [x for x in intervals if x["parseStatus"] != "skipped_git"]
    return (not conditional and bool(rest) and all(x["parseStatus"] == "ok" for x in rest)
            and all({x["status"], *(c["status"] for c in x.get("changes", []))} == {closure} for x in git))


def status_value(unit, product, scheme, closure, intervals, **more):
    value = {"unit": unit, "product": product, "scheme": scheme, "closure": closure, "intervals": intervals,
             "closureAllowed": closure_allowed(intervals, closure, bool(more.get("condition") or more.get("platforms")))}
    if any(x["kind"] == "all" for x in intervals):
        value["unbounded"] = True
    return value | {k: v for k, v in more.items() if v}


# ── CPE와 링크 (NVD, CVE 공통) ────────────────────────

_CPE_PART = re.compile(r"((?:[^:\\]|\\.)*)(?::|$)", re.DOTALL)
_CPE_REST = ("update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other")
LINK_TAGS = {"patch", "vendor-advisory", "exploit", "mitigation", "Patch", "Vendor Advisory", "Exploit", "Mitigation", "FIX"}


def split_cpe(text):
    """CPE 2.3 이름의 칸. 백슬래시는 바로 뒤 한 글자를 묶는다."""
    parts = _CPE_PART.findall(text)[:-1]
    return parts if ":".join(parts) == text else [text]


def cpe_product(parts):
    """제품 ID. 어느 제품인지 알 수 없으면 None."""
    return ":".join(parts[:5]).lower() if len(parts) == 13 and parts[2] in ("a", "h", "o") and parts[4] != "*" else None


def cpe_claims(record, configurations, base, unit, asserter):
    """NVD configurations와 CVE cpeApplicability(설계서 8.4절)."""
    for n, config in enumerate(configurations):
        nodes, ref, used = config["nodes"], f"{base}/{n}", False
        conditional = any(x.get("operator") == "AND" or x.get("negate") or x.get("negated") for x in [config, *nodes])
        vulnerable = any(match["vulnerable"] for node in nodes for match in node["cpeMatch"])
        for i, node in enumerate(nodes):
            for j, match in enumerate(node["cpeMatch"]):
                if conditional and vulnerable and not match["vulnerable"]:
                    record.excluded["실행 환경 CPE(조건 원문에 있음)"] += 1
                    continue
                at, parts = f"{ref}/nodes/{i}/cpeMatch/{j}", split_cpe(match["criteria"])
                product = cpe_product(parts)
                if not product:
                    record.lint("CPE-FORM", match["criteria"], at)
                x = {"status": "affected" if match["vulnerable"] else "unknown", "scheme": "unknown", "from": at, "raw": match}
                bounds = [k for k in match if k.startswith("version")]
                if len(parts) != 13 or bounds and parts[5] != "*":
                    x |= {"kind": "range", "parseStatus": "version_syntax"}
                elif bounds:
                    start = next((k for k in ("versionStartIncluding", "versionStartExcluding") if k in match), None)
                    end = next((k for k in ("versionEndExcluding", "versionEndIncluding") if k in match), None)
                    x |= {"kind": "range", "parseStatus": "wildcard" if any(match[k] == "*" for k in bounds) else "ok",
                          "start": match[start] if start else None, "startInclusive": start == "versionStartIncluding" if start else None,
                          "upper": match[end] if end else None,
                          "upperKind": {"versionEndExcluding": "lessThan", "versionEndIncluding": "lessThanOrEqual"}.get(end, "none")}
                elif parts[5] == "*":
                    x |= {"kind": "all", "parseStatus": "ok"}
                else:
                    x |= {"kind": "exact", "parseStatus": "ok",
                          "version": parts[5] if parts[6] in ("*", "-") else f"{parts[5]}:{parts[6]}"}
                narrowed = [f"{name}={part}" for name, part in zip(_CPE_REST, parts[6:]) if part not in ("*", "-")
                            and not (name == "update" and x["kind"] == "exact")] if len(parts) == 13 else []
                used |= bool(conditional)
                record.claim("product_status", product, status_value(
                    unit + (product or match["criteria"]), {"cpe": product or match["criteria"]}, "unknown", "unknown", [x],
                    platforms=narrowed, condition={"ref": ref} if conditional else None) | {"closureAllowed": False}, asserter, at)
        if used:
            record.conditions[ref] = config


def link_claims(record, references, base, asserter, copied=frozenset()):
    """표시가 붙은 링크(설계서 8.9절). copied: 다른 컨테이너에 있는 (주소, 표시)."""
    found = {}
    for n, item in enumerate(references):
        tags = set(item.get("tags") or ([item["type"]] if item.get("type") else []))
        if any((item["url"], tag) not in copied for tag in tags & LINK_TAGS):
            found.setdefault((item["url"], tuple(sorted(tags))), []).append(f"{base}/{n}")
        elif tags & LINK_TAGS:
            record.excluded["다른 컨테이너 링크의 사본"] += 1
        else:
            record.excluded["패치·권고·공격 코드·완화 표시가 없는 링크"] += 1
            record.excluded.update(f"링크 표시 {tag}" for tag in tags if not tag.startswith("x_"))
    for (url, tags), at in found.items():
        record.claim("hasReference", None, {"url": url, "tags": list(tags)}, asserter, at)


# ── CVE 레코드 ────────────────────────────────────────

CVE_SCHEMES = {"semver": "semver", "git": "git", "rpm": "rpm", "maven": "maven", "python": "pypi", "dpkg": "deb"}
CVE_PRODUCT = {"vendor": "vendor", "product": "name", "packageURL": "purl", "collectionURL": "collectionURL", "packageName": "packageName"}


def cve_interval(item, at):
    """versions[] 항목 하나 → (구간, 쓴 규칙). 규칙은 설계서 8.2절."""
    kind, rules = item.get("versionType"), []
    scheme = CVE_SCHEMES.get(kind, "unknown")
    x = {"status": item["status"], "scheme": scheme, "from": at, "raw": item}
    bounds = [k for k in ("lessThan", "lessThanOrEqual") if k in item]
    collect.need(len(bounds) < 2, "상한이 둘")
    if bounds:
        low, high, bound = item["version"], item[bounds[0]], bounds[0]
        if low == "0":
            low, rules = None, ["CVE-0"]
        if high == "*":
            high, bound = None, "none"
            rules.append("CVE-STAR")
        elif scheme == "semver" and bound == "lessThanOrEqual" and (wild := re.fullmatch(r"([0-9]+)\.([0-9]+)\.\*", high)):
            high, bound = f"{wild[1]}.{int(wild[2]) + 1}.0-0", "lessThan"
            rules.append("CVE-WILD")
        x |= {"kind": "range", "start": low, "startInclusive": None if low is None else True, "upper": high, "upperKind": bound}
    else:
        x |= {"kind": "exact", "version": item["version"]}
    if item.get("changes"):
        x["changes"] = [{"at": c["at"], "status": c["status"]} for c in item["changes"]]
    x["parseStatus"] = ("missing_version_type" if not kind else "skipped_git" if scheme == "git"
                        else "scheme_unknown" if scheme == "unknown" else grade(x))
    return x, rules


def cve_affected(record, item, path, at, asserter):
    product = {new: item[old] for old, new in CVE_PRODUCT.items() if item.get(old)}
    purl = product_purl(item["packageURL"]) if item.get("packageURL") else None
    if not purl and product.pop("purl", None):
        record.lint("PURL-FORM", item["packageURL"], at)
    intervals, rules = [], []
    for n, version in enumerate(item.get("versions", [])):
        x, used = cve_interval(version, f"{at}/versions/{n}")
        intervals.append(x)
        rules += used
    closure = item.get("defaultStatus", "unknown")
    if not intervals and closure == "affected":         # 버전 없이 "기본값이 영향" = 모든 버전
        intervals.append({"status": "affected", "kind": "all", "scheme": "unknown", "parseStatus": "ok",
                          "from": f"{at}/defaultStatus", "raw": closure})
    schemes = [x["scheme"] for x in intervals if x["scheme"] != "unknown"]
    unit = f"{record.id}|{path}|" + dumps([item.get(k) for k in CVE_PRODUCT])
    value = status_value(unit, product or None, next((s for s in schemes if s != "git"), schemes[0] if schemes else "unknown"),
                         closure, intervals, platforms=item.get("platforms"),
                         extra={k: item[k] for k in ("modules", "programFiles", "programRoutines", "cpes") if item.get(k)})
    target = purl and f"purl:{purl}"
    if not target:                                      # CPE의 제품이 하나로 모일 때만 잇는다(설계서 10.4절)
        names = [split_cpe(text) for text in item.get("cpes", []) if text.startswith("cpe:2.3:")]
        found = {cpe_product(parts) for parts in names}
        target = found.pop() if len(found) == 1 else None
    if not target:
        record.name(product)
    record.claim("product_status", target, value, asserter, at, sorted(set(rules)))


def cve(record, raw):
    data = loads(raw)
    meta, boxes = data["cveMetadata"], data["containers"]
    collect.need(record.id == f"cvelist:{meta['cveId']}", "파일 이름과 cveId가 다름")
    record.subject, record.label = f"vuln:{meta['cveId']}", boxes["cna"].get("title")
    record.published, record.updated = moment(meta.get("datePublished")), moment(meta.get("dateUpdated"))
    if meta["state"] == "REJECTED":
        record.state = "rejected"
        reasons = [x["value"] for x in boxes["cna"].get("rejectedReasons", [])]
        record.claim("withdrawn", None, {"at": moment(meta.get("dateRejected")), "reason": "\n".join(reasons) or None},
                     "cve-program", "/containers/cna/rejectedReasons")
        for n, other in enumerate(boxes["cna"].get("replacedBy", [])):
            record.claim("replacedBy", f"vuln:{other}", None, "cve-program", f"/containers/cna/replacedBy/{n}")
    else:
        collect.need(meta["state"] == "PUBLISHED", f"모르는 상태 {meta['state']}")
        cve_containers(record, [("/containers/cna", "cna", boxes["cna"])]
                       + [(f"/containers/adp/{n}", "adp", box) for n, box in enumerate(boxes.get("adp", []))])
    meta.pop("dateUpdated", None)
    for box in [boxes["cna"], *boxes.get("adp", [])]:
        box["providerMetadata"].pop("dateUpdated", None)
    record.content = data


def cve_containers(record, boxes):
    program = [box["providerMetadata"].get("shortName") == "CVE" for _, _, box in boxes]
    own = {(link["url"], tag) for (_, _, box), copy in zip(boxes, program) if not copy
           for link in box.get("references", []) for tag in link.get("tags", [])}
    for (path, kind, box), copy in zip(boxes, program):
        asserter = f"{kind}:{box['providerMetadata']['orgId']}"
        for n, item in enumerate(box.get("affected", [])):
            cve_affected(record, item, path, f"{path}/affected/{n}", asserter)
        cpe_claims(record, box.get("cpeApplicability", []), f"{path}/cpeApplicability", f"{record.id}|{path}|cpeApplicability|", asserter)
        link_claims(record, box.get("references", []), f"{path}/references", asserter, own if copy else frozenset())
        for n, metric in enumerate(box.get("metrics", [])):
            for key, value in metric.items():
                at = f"{path}/metrics/{n}/{key}"
                if key.startswith("cvss"):
                    record.claim("hasAssessment", None, cvss(value), asserter, at)
                elif key == "other" and value["type"] == "kev":
                    record.excluded["KEV 사본"] += 1
                elif key == "other" and value["type"] == "ssvc":
                    record.claim("hasAssessment", None, {"kind": "ssvc", "content": value["content"]}, asserter, at)
                elif key == "other":
                    record.claim("hasAssessment", None, {"kind": "vendor_rating", "type": value["type"], "content": value["content"]},
                                 asserter, at)
        for n, problem in enumerate(box.get("problemTypes", [])):
            for i, item in enumerate(problem["descriptions"]):
                if item.get("cweId"):
                    record.claim("hasWeakness", f"cwe:{item['cweId']}", None, asserter, f"{path}/problemTypes/{n}/descriptions/{i}")
        for n, impact in enumerate(box.get("impacts", [])):
            if impact.get("capecId"):
                record.claim("hasAttackPattern", f"capec:{impact['capecId']}", None, asserter, f"{path}/impacts/{n}")
        for n, tag in enumerate(box.get("tags", [])):
            record.claim("hasTag", None, {"tag": tag}, asserter, f"{path}/tags/{n}")


def cvss(data, severity=None):
    value = {"kind": "cvss", "version": data["version"], "vector": data["vectorString"]}
    if "baseScore" in data:
        value["baseScore"] = number_text(data["baseScore"])
    if severity := data.get("baseSeverity", severity):
        value["baseSeverity"] = severity
    return value


# ── NVD ───────────────────────────────────────────────

def nvd(record, item):
    """NIST가 스스로 적은 것만 쓴다. type은 Primary여도 CNA의 값일 수 있어 source로 고른다(설계서 5.1절)."""
    record.subject = f"vuln:{item['id']}"
    record.published, record.updated = moment(item["published"]), moment(item["lastModified"])
    if item["vulnStatus"] == "Rejected":
        record.state = "rejected"
    else:
        cpe_claims(record, item.get("configurations", []), "/configurations", f"{record.id}|", "nist-nvd")
        link_claims(record, item.get("references", []), "/references", "nist-nvd")
        for key, metrics in item.get("metrics", {}).items():
            for n, metric in enumerate(metrics):
                if metric.get("source") == "nvd@nist.gov" and "cvssData" in metric:
                    record.claim("hasAssessment", None, cvss(metric["cvssData"], metric.get("baseSeverity")), "nist-nvd",
                                 f"/metrics/{key}/{n}")
                else:
                    record.excluded["NIST의 것이 아닌 점수"] += 1
        for n, weakness in enumerate(item.get("weaknesses", [])):
            for i, text in enumerate(weakness["description"]):
                if weakness["source"] != "nvd@nist.gov":
                    record.excluded["NIST의 것이 아닌 약점"] += 1
                elif text["value"].startswith("NVD-CWE-"):
                    record.excluded[f"약점 {text['value']}"] += 1
                else:
                    record.claim("hasWeakness", f"cwe:{text['value']}", None, "nist-nvd", f"/weaknesses/{n}/description/{i}")
    record.content = {k: v for k, v in item.items() if k != "lastModified"}


# ── OSV 형식 (GHSA, Go) ───────────────────────────────

ECOSYSTEMS = {"npm": "npm", "PyPI": "pypi", "Maven": "maven", "Go": "golang", "NuGet": "nuget", "RubyGems": "gem",
              "Packagist": "composer", "crates.io": "cargo"}
OSV_SCHEMES = {"gem": "rubygems"}


def osv_product(ecosystem, name):
    """(제품 ID, value.product, 비교 체계)."""
    kind = ECOSYSTEMS.get(ecosystem)
    if not kind:
        return None, {"name": name}, "unknown"
    space, _, last = name.replace(":", "/", 1).rpartition("/") if kind == "maven" else name.rpartition("/")
    purl = make_purl(kind, space, last)
    shown = purl.rpartition("/")[0] + "/" + last if kind == "nuget" else purl       # NuGet은 원문의 대소문자를 보인다
    return f"purl:{purl}", {"purl": shown}, OSV_SCHEMES.get(kind, kind)


def osv_intervals(item, scheme, at):
    """ranges[] 항목 하나의 events를 규격의 순서대로 구간으로 바꾼다(설계서 8.3절)."""
    base = {"status": "affected", "kind": "range", "scheme": scheme, "from": at, "raw": item}
    collect.need(all(len(event) == 1 for event in item["events"]), "키가 하나가 아닌 이벤트")
    events = [next(iter(event.items())) for event in item["events"]]
    first = lambda kind, version: kind == "introduced" and version == "0"      # 모든 버전보다 앞이라는 표시
    if item["type"] == "GIT":
        return [base | NOWHERE | {"scheme": "git", "parseStatus": "skipped_git"}]
    if any(kind == "limit" for kind, _ in events):
        return [base | NOWHERE | {"parseStatus": "limit_event"}]
    status = ("scheme_unknown" if scheme == "unknown" else "ok" if all(first(*e) or parse(scheme, e[1]) is not None for e in events)
              else "version_syntax")
    if status == "ok":
        events.sort(key=lambda e: (False, 0) if first(*e) else (True, parse(scheme, e[1])))
    found, start = [], None
    for kind, version in events:
        if kind == "introduced":
            start = start or version
        elif start is None:                             # 시작보다 끝이 앞섬
            return [base | NOWHERE | {"parseStatus": "sort_failed" if status == "ok" else status}]
        else:
            collect.need(kind in ("fixed", "last_affected"), f"모르는 이벤트 {kind}")
            found.append((start, version, kind))
            start = None
    if start is not None:
        found.append((start, None, "none"))
    intervals = [base | {"start": None if low == "0" else low, "startInclusive": None if low == "0" else True,
                         "upper": high, "upperKind": kind, "parseStatus": status} for low, high, kind in found]
    for x in intervals if status == "ok" else []:
        x["parseStatus"] = grade(x)
    return intervals


def osv(record, raw, asserter):
    data = loads(raw)
    ident, aliases = data["id"], data.get("aliases", [])
    collect.need(record.id == f"{record.source}:{ident}", "파일 이름과 id가 다름")
    cves = [a for a in aliases if re.fullmatch(CVE, a)]
    record.subject = ("adv:" if len(cves) > 1 else "vuln:") + ident         # CVE가 둘 이상이면 권고(설계서 7.4절)
    record.label, record.published, record.updated = data.get("summary"), moment(data.get("published")), moment(data.get("modified"))
    record.aliases += [(ident, a, "alias") for a in aliases] + [(ident, a, "related") for a in data.get("related", [])]
    record.aliases += [(ident, a, "upstream") for a in data.get("upstream", [])]
    if len(cves) > 1:
        for n, a in enumerate(aliases):
            if a in cves:
                record.claim("describes", f"vuln:{a}", None, asserter, f"/aliases/{n}")
    if data.get("withdrawn"):
        record.state = "withdrawn"
        record.claim("withdrawn", None, {"at": moment(data["withdrawn"]), "reason": None}, asserter, "/withdrawn")
    groups = defaultdict(list)
    for n, item in enumerate(data.get("affected", [])):
        groups[item["package"]["ecosystem"], item["package"]["name"]].append((f"/affected/{n}", item))
    for (ecosystem, name), items in groups.items():
        osv_package(record, ecosystem, name, items, asserter)
    for n, item in enumerate(data.get("severity", [])):
        version = item["score"].split("/")[0].removeprefix("CVSS:") if item["score"].startswith("CVSS:") else "2.0"
        collect.need(item["type"].startswith("CVSS_V"), f"모르는 심각도 {item['type']}")
        record.claim("hasAssessment", None, {"kind": "cvss", "version": version, "vector": item["score"]}, asserter, f"/severity/{n}")
    more = data.get("database_specific", {})
    if record.source == "ghsa" and more.get("severity"):
        record.claim("hasAssessment", None, {"kind": "vendor_rating", "type": "GitHub severity", "content": more["severity"]},
                     asserter, "/database_specific/severity")
    for n, weakness in enumerate(more.get("cwe_ids", [])):
        record.claim("hasWeakness", f"cwe:{weakness}", None, asserter, f"/database_specific/cwe_ids/{n}")
    if record.source == "go":
        link_claims(record, data.get("references", []), "/references", asserter)
    data.pop("modified", None)
    record.content = data


def osv_package(record, ecosystem, name, items, asserter):
    target, product, scheme = osv_product(ecosystem, name)
    unit, intervals, fixed, known = f"{record.id}|{ecosystem}|{name}", [], [], []
    for at, item in items:
        for n, ranged in enumerate(item.get("ranges", [])):
            intervals += osv_intervals(ranged, scheme, f"{at}/ranges/{n}")
            fixed += [(event["fixed"], f"{at}/ranges/{n}") for event in ranged["events"] if "fixed" in event and ranged["type"] != "GIT"]
        for n, version in enumerate(item.get("versions", [])):
            x = {"status": "affected", "kind": "exact", "scheme": scheme, "version": version, "from": f"{at}/versions/{n}", "raw": version}
            intervals.append(x | {"parseStatus": "scheme_unknown" if scheme == "unknown" else grade(x)})
        custom = item.get("ecosystem_specific", {}).get("custom_ranges")
        if custom:                                      # SEMVER로 적지 못한 구간이 더 있다는 뜻
            intervals.append({"status": "affected", "kind": "range", "scheme": "unknown", "parseStatus": "custom_ranges",
                              "from": f"{at}/ecosystem_specific/custom_ranges", "raw": custom} | NOWHERE)
        ends = {kind for ranged in item.get("ranges", []) for event in ranged["events"] for kind in event}
        if (last := item.get("database_specific", {}).get("last_known_affected_version_range")) and ends <= {"introduced"}:
            known.append(last)
    extra = {"last_known_affected_version_range": sorted(set(known))} if known else None
    record.claim("product_status", target, status_value(unit, product, scheme, "unaffected", intervals, extra=extra), asserter,
                 [at for at, _ in items])
    for version, at in fixed:
        record.claim("fixed_in", target, {"unit": unit, "product": product, "version": version, "raw": version}, asserter, at)
    if not target:
        record.name(product)


# ── RustSec ───────────────────────────────────────────

def cargo_range(text):
    """Cargo 버전 요구 → 구간의 끝. 모르는 모양이면 None(설계서 8.6절 RUSTSEC-REQ)."""
    x = dict(NOWHERE)
    for part in text.split(","):
        m = re.fullmatch(r"\s*(>=|<=|>|<|=|\^)?\s*([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+)([-+][0-9A-Za-z.+-]+)?)?\s*", part)
        if not m or m[4] is None and m[1] not in (">=", "<"):   # ">1.2"와 "=1.2"는 뜻이 달라 받지 않는다
            return None
        numbers = [int(n or 0) for n in m.group(2, 3, 4)]
        version = ".".join(map(str, numbers)) + (m[5] or "")
        low, high = m[1] in (">=", ">", "=", "^", None), m[1] in ("<", "<=", "=", "^", None)
        if low and x["start"] is not None or high and x["upper"] is not None:
            return None
        if low:
            x |= {"start": version, "startInclusive": m[1] != ">"}
        if m[1] in ("^", None):                         # 0이 아닌 첫 자리까지 같다
            keep = next((n for n, number in enumerate(numbers) if number), 2)
            version = ".".join(map(str, [*numbers[:keep], numbers[keep] + 1, 0, 0][:3]))
        if high:
            x |= {"upper": version, "upperKind": "lessThanOrEqual" if m[1] in ("<=", "=") else "lessThan"}
    return x


def rustsec(record, raw):
    text = raw.decode()
    front = tomllib.loads(re.match(r"\s*```toml\s*\n(.*?)\n```", text, re.DOTALL)[1])
    advisory, versions, affected = front["advisory"], front.get("versions", {}), front.get("affected", {})
    ident, aliases, name, who = advisory["id"], advisory.get("aliases", []), advisory["package"], "rustsec"
    collect.need(record.id == f"rustsec:{ident}", "파일 이름과 id가 다름")
    cves = {a for a in [ident, *aliases] if re.fullmatch(CVE, a)}
    record.subject = ("adv:" if len(cves) > 1 else "vuln:") + ident
    title = re.search(r"^# (.+)$", text, re.MULTILINE)
    record.label, record.published, record.content = title and title[1].strip(), moment(str(advisory["date"])), raw
    record.license = advisory["license"] if advisory.get("license", "CC0-1.0") != "CC0-1.0" else None
    record.aliases += [(ident, a, "alias") for a in aliases] + [(ident, a, "related") for a in advisory.get("related", [])]
    if len(cves) > 1:
        for a in sorted(cves):
            record.claim("describes", f"vuln:{a}", None, who, "toml:advisory.aliases")
    if advisory.get("withdrawn"):
        record.state = "withdrawn"
        record.claim("withdrawn", None, {"at": moment(str(advisory["withdrawn"])), "reason": None}, who, "toml:advisory.withdrawn")
    product = {"purl": make_purl("cargo", "", name)}
    target, unit = f"purl:{product['purl']}", f"{record.id}|{name}"
    if advisory.get("cvss"):
        vector = advisory["cvss"]
        record.claim("hasAssessment", None, {"kind": "cvss", "version": vector.split("/")[0].removeprefix("CVSS:"), "vector": vector},
                     who, "toml:advisory.cvss")
    if advisory.get("informational"):
        record.claim("informational", target, {"type": advisory["informational"], "product": product}, who, "toml:advisory.informational")
        return
    intervals = []
    for kind in ("patched", "unaffected"):
        for n, text in enumerate(versions.get(kind, [])):
            at, ends = f"toml:versions.{kind}[{n}]", cargo_range(text)
            x = {"status": "unaffected", "kind": "range", "scheme": "cargo", "from": at, "raw": text} | (ends or NOWHERE)
            intervals.append(x | {"parseStatus": grade(x) if ends else "version_syntax"})
            if kind == "patched":                       # ">1.2.3"의 1.2.3은 고친 버전이 아니다
                version = ends["start"] if ends and ends["startInclusive"] else None
                record.claim("fixed_in", target, {"unit": unit, "product": product, "version": version, "raw": text}, who, at,
                             ["RUSTSEC-REQ"])
    if not intervals:
        intervals = [{"status": "affected", "kind": "all", "scheme": "cargo", "parseStatus": "ok", "from": "toml:versions",
                      "raw": versions}]
    record.claim("product_status", target, status_value(
        unit, product, "cargo", "affected", intervals, condition={k: affected[k] for k in ("os", "arch") if affected.get(k)},
        extra={"functions": affected["functions"]} if affected.get("functions") else None), who, "toml:versions", ["RUSTSEC-REQ"])


# ── 배포판 (Debian, Alpine) ───────────────────────────

def debian(record, definitions, number):
    """OVAL 정의 하나. 생성기가 같은 권고를 두 번 적은 것은 수집기가 내용이 같은지 확인했다."""
    item = definitions[0]
    title, cves = item.findtext("{*}metadata/{*}title"), [x.get("ref_id") for x in item.iterfind("{*}metadata/{*}reference")]
    tests = [x.get("comment") for x in item.iterfind(".//{*}criterion") if " DPKG is earlier than " in x.get("comment", "")]
    collect.need(len(tests) == 1, "검사 문장이 하나가 아님")
    name, _, version = tests[0].partition(" DPKG is earlier than ")
    ident, _, package = title.partition(" ")
    advisory = item.get("class") == "patch"
    record.subject = ("adv:" if advisory else "vuln:") + ident
    if advisory:
        record.published = moment(item.findtext(".//{*}date"))
        record.label = f"{title} ({item.findtext('{*}metadata/{*}description').strip()})"
        for x in dict.fromkeys(cves):
            record.claim("describes", f"vuln:{x}", None, "debian", f"metadata/reference[@ref_id='{x}']")
    if name != package:
        record.lint("OVAL-TITLE", tests[0], "criteria")
    purl = distro_purl("deb", name, number)
    target, product, x = f"purl:{purl}", {"purl": purl}, {"scheme": "deb", "from": "criteria", "raw": tests[0]}
    if version == "0":                                  # 아직 고친 버전이 없음(설계서 8.10절)
        x |= {"kind": "all", "status": "unknown", "parseStatus": "ok"}
    else:
        x |= {"kind": "range", "status": "affected"} | NOWHERE | {"upper": version, "upperKind": "lessThan"}
        x["parseStatus"] = grade(x)
        record.claim("fixed_in", target, {"unit": record.id, "product": product, "version": version, "raw": tests[0]}, "debian",
                     "criteria", ["DEBIAN-OVAL"])
    closure = "unaffected" if x["parseStatus"] == "ok" and version != "0" else "unknown"
    value = status_value(record.id, product, "deb", closure, [x])
    record.claim("product_status", target, value | {"closureAllowed": closure == "unaffected"}, "debian", "criteria", ["DEBIAN-OVAL"])
    record.content = ET.canonicalize(ET.tostring(item, "unicode")).encode()


def alpine(record, item, release):
    package, found = item["pkg"], defaultdict(lambda: defaultdict(list))
    for version, entries in package["secfixes"].items():
        for n, entry in enumerate(entries):
            cves = re.findall(rf"(?<![0-9A-Za-z-]){CVE}(?![0-9])", entry)
            record.excluded["CVE 번호가 없는 항목"] += not cves
            for x in cves:
                at = f"/pkg/secfixes/{version.replace('~', '~0').replace('/', '~1')}/{n}"
                found[x][version].append((at, entry))
    purl = distro_purl("apk", package["name"], release)
    target, product = f"purl:{purl}", {"purl": purl}
    for ident, versions in found.items():
        good = sorted((v for v in versions if v != "0" and parse("apk", v) is not None), key=lambda v: (parse("apk", v), v))
        bad = [v for v in versions if v != "0" and v not in good]
        base = {v: {"scheme": "apk", "kind": "range", "parseStatus": "ok", "from": entries[0][0], "raw": entries[0][1]} | NOWHERE
                for v, entries in versions.items()}
        intervals = [base[v] | {"status": "affected", "parseStatus": "version_syntax"} for v in bad]
        if good:                                        # 0과 다른 버전이 함께 있으면 어느 쪽인지 알 수 없다
            intervals.append(base[good[0]] | {"status": "unknown" if "0" in versions else "affected", "upper": good[0],
                                              "upperKind": "lessThan"})
        for low, high in pairwise(good):                # 여러 버전 사이는 고침을 보탠 것인지 원문에 없다
            intervals.append(base[high] | {"status": "unknown", "start": low, "startInclusive": True, "upper": high,
                                           "upperKind": "lessThan"})
        if not good and "0" in versions:                # 영향받은 적 없음
            intervals.append({"scheme": "apk", "kind": "all", "status": "unknown" if bad else "unaffected", "parseStatus": "ok",
                              "from": versions["0"][0][0], "raw": versions["0"][0][1]})
        closure, subject, unit = "unaffected" if good and not bad else "unknown", f"vuln:{ident}", f"{record.id}|{ident}"
        value = status_value(unit, product, "apk", closure, intervals)
        record.claim("product_status", target, value | {"closureAllowed": closure == "unaffected"}, "alpine",
                     [at for entries in versions.values() for at, _ in entries], ["ALPINE-SECFIXES"], subject)
        for version, entries in versions.items():
            if version != "0":
                record.claim("fixed_in", target, {"unit": unit, "product": product, "version": version, "raw": entries[0][1]}, "alpine",
                             [at for at, _ in entries], ["ALPINE-SECFIXES"], subject)
    record.content = item


# ── KEV, EPSS, CWE, CAPEC ─────────────────────────────

def kev(record, item):
    record.subject, record.content = f"vuln:{item['cveID']}", item
    record.claim("hasAssessment", None, {"kind": "exploit_catalog", "catalog": "kev", "content": item}, "cisa-kev", "")


def epss(record, line, header):
    ident, score, percentile = line.split(",")
    record.subject, record.content = f"vuln:{ident}", line.encode()
    record.claim("hasAssessment", None, {"kind": "epss", "score": score, "percentile": percentile, "modelVersion": header["model_version"],
                                         "scoreDate": moment(header["score_date"])}, "first-epss", "")


def catalog(record, elements, kind):
    element, prefix = elements[0], record.source
    record.subject, record.label = f"{prefix}:{prefix.upper()}-{element.get('ID')}", element.attrib["Name"]
    record.claim("catalogEntry", None, {"type": kind, "status": element.get("Status", ""), "name": record.label}, "mitre", "")
    record.content = ET.canonicalize(ET.tostring(element, "unicode")).encode()


# ── KISA 표 (설계서 8.7절) ────────────────────────────

ROLES = {head: role for role, heads in {
    "영향": "영향받는버전 영향을받는버전 영향버전 취약한버전 취약버전",
    "해결": "해결버전 해결된버전 취약점이해결된버전 최신버전 최신버전(해결된버전) 최신버전(해결버전) 최신패치버전 패치버전 보안패치버전 업데이트버전",
    "제품": "제품명 제품 소프트웨어명 제품군 세부제품 영향받는제품 프로그램",
    "CVE": "CVEID CVE-ID 취약점(CVE-ID) 취약점ID CVE CVE번호 취약점"}.items() for head in heads.split()}
_V = r"([vV]?[0-9](?:[0-9A-Za-z._+-]*[0-9A-Za-z])?)"
CELLS = {"영향": {"K1": rf"{_V} ?(?:이하|및 이전)", "K2": rf"{_V} ?미만", "K5": rf"{_V} ?~ ?{_V}", "K8": rf"{_V} ?이상 ?{_V} ?(?:미만|이하)"},
         "해결": {"K6": _V, "K7": rf"{_V} ?이상"}}


class Tables(HTMLParser):
    """본문의 표. 표마다 줄이 있고, 줄마다 [글자, rowspan, colspan]이 있다. 번호는 <table>이 나온 순서다."""

    def __init__(self, html):
        super().__init__()
        self.tables, self.stack = [], []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attributes):
        if tag == "table":
            for outer in self.stack:
                outer["outer"] = True                   # 안에 표가 있으면 배치용
            table = {"rows": [], "outer": False, "open": False}
            self.tables.append(table)
            self.stack.append(table)
        elif self.stack:
            table, values = self.stack[-1], dict(attributes)
            if tag == "tr":
                table["rows"].append([])
                table["open"] = False
            elif tag in ("td", "th"):
                def span(name, most):
                    m = re.match(r"\s*([0-9]+)", values.get(name) or "")
                    return min(most, int(m[1])) if m else 1
                table["rows"] = table["rows"] or [[]]
                table["rows"][-1].append(["", span("rowspan", 65534), max(1, span("colspan", 1000))])
                table["open"] = True
            elif tag in ("br", "p", "div", "li"):
                self.handle_data(" ")

    def handle_endtag(self, tag):
        if self.stack and tag == "table":
            self.stack.pop()
        elif self.stack and tag in ("td", "th", "tr"):
            self.stack[-1]["open"] = False

    def handle_data(self, data):
        if self.stack and self.stack[-1]["open"]:
            self.stack[-1]["rows"][-1][-1][0] += data


def spread(rows):
    """병합 칸을 HTML 규칙대로 펼친다: (줄마다 [(글자, (줄, 칸), 병합으로 채워졌는지)], 겹침이 있는지)."""
    grid, clash = {}, False
    for y, row in enumerate(rows):
        x = 0
        for n, (text, down, across) in enumerate(row):
            while (y, x) in grid:
                x += 1
            for dy in range(min(down or len(rows) - y, len(rows) - y)):
                for dx in range(across):
                    clash |= (y + dy, x + dx) in grid
                    grid[y + dy, x + dx] = (text, (y, n), bool(dy or dx))
            x += across
    width = max((x for _, x in grid), default=-1) + 1
    return [[grid.get((y, x)) for x in range(width)] for y in range(len(rows))], clash


def head_key(text):
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", text))


def cell_text(text):
    text = re.sub("[~\u301c\u223c]", "~", unicodedata.normalize("NFKC", text)).replace("버전", " ")
    return " ".join(text.split())


def read_cell(role, text):
    """칸 전체에 맞는 규칙: (규칙 ID, 버전들). 없으면 (None, 이유)."""
    text = cell_text(text)
    for rule, pattern in CELLS[role].items():
        if m := re.fullmatch(pattern, text):
            if any(re.search(r"(?:^|[._-])[xX](?:[._-]|$)", version) for version in m.groups()):
                return None, "wildcard"
            return rule, m.groups()
    return None, "sentence"


def table_problem(rows, grid, clash, roles):
    """이 표를 해석하지 않는 이유(설계서 8.7절 5번). 문제가 없으면 None."""
    if clash or any(cell is None for row in grid for cell in row):
        return "펼친 뒤 빈 자리나 겹침이 있음"
    if any(cell[2] for cell in grid[0]) or any(cell[1][0] == grid[0][0][1][0] for cell in grid[1]):
        return "머리글 줄에 병합 칸이 있음"
    if any(head_key(cell[0]) in ROLES for cell in grid[1]):
        return "머리글이 두 줄"
    if any(roles.count(role) > 1 for role in ("영향", "해결", "CVE")):
        return "같은 역할의 머리글이 둘 이상"
    return None


def kisa_table(record, number, rows):
    """표 하나의 주장을 적고 (버전 표인지, 칸 수, 해석한 칸 수)를 준다."""
    kept = [y for y, row in enumerate(rows) if row]
    if len(kept) < 2:
        return False, 0, 0
    grid, clash = spread(rows)
    grid = [grid[y] for y in range(kept[0], len(rows)) if rows[y] or any(grid[y])]
    heads = [head_key(cell[0]) if cell else "" for cell in grid[0]]
    roles = [ROLES.get(head) for head in heads]
    if roles.count("CVE") > 1:                          # CVE 열이 따로 있으면 "취약점" 열은 설명이다
        roles = [None if head == "취약점" else role for head, role in zip(heads, roles)]
    where, versions = f"content_html/table[{number}]", "영향" in roles or "해결" in roles
    if not versions and (unread := [head[:40] for head in heads if "버전" in head]):
        record.lint("KISA-VERSION-HEAD", f"영향 버전인지 해결 버전인지 알 수 없는 칸이 있음, 원문 확인: {', '.join(unread)}", where)
    if not any(roles):
        record.excluded.update(f"역할 없는 표의 머리글 {head[:40]}" for head in heads if "버전" in head or "CVE" in head)
        return False, 0, 0
    if problem := table_problem(rows, grid, clash, roles):
        record.lint("KISA-TABLE", problem, where)
        return versions, 0, 0
    seen = {}
    for row in grid[1:]:
        cells = defaultdict(list)
        for cell, role in zip(row, roles):
            cells[role].append((" ".join(cell[0].split()), f"{where}/r{cell[1][0] + 1}/c{cell[1][1] + 1}"))
        context = [{"header": head, "text": cell[0].strip()} for head, cell, role in zip(heads, row, roles) if not role and head]
        kisa_row(record, number, cells, context, seen)
    return versions, len(seen), sum(seen.values())


def kisa_row(record, number, cells, context, seen):
    name = " / ".join(text for text, _ in cells["제품"] if text)
    product = {"name": name} if name else None
    cve_text = " ".join(text for text, _ in cells["CVE"])
    cves = re.findall(CVE, cell_text(cve_text)) if re.fullmatch(rf"{CVE}(?:[ ,/·]+(?:및 )?{CVE})*", cell_text(cve_text)) else []
    beside = [at for _, at in cells["제품"] + cells["CVE"]]
    subjects = [f"vuln:{x}" for x in dict.fromkeys(cves)] or [record.subject]
    unit = f"{record.id}|t{number}|{','.join(cves) or '-'}|{name or '-'}"
    record.name(product)
    for x in dict.fromkeys(cves):
        record.claim("describes", f"vuln:{x}", None, "kisa", cells["CVE"][0][1], ["KISA-GRID"])
    for role in ("영향", "해결"):
        for raw, at in cells[role]:
            if not raw:
                record.lint("KISA-EMPTY-CELL", f"{role} 칸이 비어 있음", at)
                continue
            rule, found = read_cell(role, raw)
            seen[at] = bool(rule)
            rules = ["KISA-GRID"] + [rule] * bool(rule)
            if role == "해결":
                predicate, value = "fixed_in", {"unit": unit, "product": product, "version": found[0] if rule else None, "raw": raw} | (
                    {"context": context} if context else {})
            else:
                x = {"status": "affected", "kind": "range", "scheme": "unknown", "from": at, "raw": raw} | NOWHERE | {
                    "parseStatus": "ok" if rule else found}
                if rule:
                    x |= {"upper": found[-1], "upperKind": "lessThan" if cell_text(raw).endswith("미만") else "lessThanOrEqual"}
                if len(found) == 2:
                    x |= {"start": found[0], "startInclusive": True}
                predicate, value = "product_status", status_value(unit, product, "unknown", "unknown", [x], context=context) | {
                    "closureAllowed": False}
            for subject in subjects:
                record.claim(predicate, None, value, "kisa", [at, *beside], rules, subject)


def kisa(record, raw, post, view):
    """공지 하나. 칸이나 표의 문제로 공지를 격리하지 않는다. view: 상세 화면 주소의 모양. 본문을 받은 적이 없으면 originals가 비어 있다."""
    record.lenient = True
    board, _, number = record.id.removeprefix("kisa:").partition("/")
    ident, url, page = f"KISA-{board}-{number}", view.format(board=board, nttId=number), raw.decode()
    record.subject, record.published, record.content = f"adv:{ident}", post["date"], post.get("contentHash") or [post["title"], post["date"]]     # 제목은 hasNotice에
    got = post["originals"]
    at = "h2" if got else "/title"
    html = page if not got or got[-1].get("form") == "extract" else collect.BODY.search(page)[1]
    images = [{"status": "embedded"} for source in collect.ViewPage(html).images if source.startswith("data:")]
    kept = [item for item in post.get("images", []) if not item.get("former")]
    images += [{"status": "stored", "sha256": item["sha256"]} if "sha256" in item and "lost" not in item else {"status": "unavailable"}
               for item in kept]
    files = [{"name": item["name"], "status": "unavailable"} for item in post.get("attachments", [])]
    record.claim("hasNotice", None, {"title": post["title"], "posted": post["date"], "board": board, "url": url, "attachments": files,
                                     "images": images}, "kisa", at)
    failed = [post["bodyError"]["reason"]] if "bodyError" in post else []
    failed += ["보관한 본문이 손상되어 없음"] if post.get("lost") else []
    if not got and not failed:
        failed = ["본문을 받은 적이 없음"]
    for rule, message in (("kisa-missing", post["state"] == "missing" and "KISA 목록에서 빠져 확인 중인 공지"),
                          ("kisa-unlisted", post["state"] == "unlisted" and "KISA 목록에는 없고 원문은 열리는 공지"),
                          ("kisa-body-failed", failed and f"본문을 읽지 못함: {', '.join(failed)}" + " (이전에 받은 본문을 씀)" * bool(got))):
        if message:
            record.issue("lint", "hasNotice", [at], {"rule": rule, "message": message, "locator": [at], "record_id": record.id})
    for item in post.get("attachments", []):
        record.issue("attachment_unavailable", "hasNotice", [at], {"name": item["name"], "url": url})
    for item in kept:
        if "sha256" not in item or "lost" in item:
            record.issue("attachment_unavailable", "hasNotice", [at], {"name": item["url"].rpartition("/")[2], "url": item["url"]})
    if post["state"] == "deleted":
        record.state = "removed_at_source"
        record.claim("withdrawn", None, {"at": moment(post["deletedAt"]), "reason": None}, "kisa", at)
    total = Counter()
    for n, table in enumerate(Tables(html).tables, 1):
        if not table["outer"]:
            versions, cells, read = kisa_table(record, n, table["rows"])
            total.update(tables=versions, cells=cells, read=read)
    described = {claim["object"][5:] for claim in record.claims if claim["predicate"] == "describes"}
    numbers = lambda text: {x.upper() for x in re.findall(CVE, text, re.IGNORECASE)}
    in_title, in_body = numbers(post["title"]), numbers(collect.squash(html))
    if in_title - in_body and in_body - in_title:       # 본문이 없으면 걸리지 않는다. 어느 쪽이 맞는지 정하지 않는다
        record.issue("lint", "mentions", ["h2", "content_html"], {
            "rule": "KISA-CVE-MISMATCH", "record_id": record.id, "locator": ["h2", "content_html"],
            "message": f"제목의 CVE({', '.join(sorted(in_title - in_body))})가 본문에 없고 본문에는 다른 CVE가 있음"})
    for x in sorted((in_title | in_body) - described):
        record.claim("mentions", f"vuln:{x}", None, "kisa", [at] * (x in in_title) + ["content_html"] * (x in in_body), ["KISA-CVE-TEXT"])
    if got and not described | in_title | in_body:      # 이 공지가 다루는, 개수를 모르는 취약점들(설계서 7.4절)
        record.claim("describes", f"vuln:{ident}", None, "kisa", "content_html", ["KISA-ADVISORY-SET"])
    return total


# ── 원본 읽기 ─────────────────────────────────────────

class Inputs:
    """입력 스냅숏에 적힌 객체만, 해시를 확인하면서 읽는다."""

    def __init__(self, root, snapshot, sources, work):
        self.store, self.snapshot, self.sources, self.work = collect.Store(root), snapshot, sources, Path(work)

    def files(self, source):
        return self.snapshot["inputs"][source]["files"]

    def read(self, sha):
        raw = self.store.object(sha).read_bytes()
        collect.need(hashlib.sha256(raw).hexdigest() == sha, f"보관한 원본의 내용이 바뀜: {sha}")
        return raw

    def commit(self, source):
        return self.snapshot["inputs"][source]["git"]["commit"]


def source_file(out, sha, source, path, size):
    out.row("file", sha, source, path, size)


def read_cvelist(out, inputs, part, parts):
    """바깥 zip은 build가 확인하고 풀어 둔다. 이름순으로 나눠 작업끼리 연도가 겹치지 않게 한다."""
    file = inputs.files("cvelist")[0]
    if part == 0:
        source_file(out, file["sha256"], "cvelist", file["name"], file["size"])
    with zipfile.ZipFile(inputs.work / "cves.zip") as archive:
        names = sorted(collect.split_paths(archive.namelist(), inputs.sources["cvelist"]))
        for name in names[len(names) * part // parts:len(names) * (part + 1) // parts]:
            out.count["입력 cvelist"] += 1
            out.add("cvelist", name.rpartition("/")[2].removesuffix(".json"), file["sha256"], [f"cves.zip!{name}"], archive.read(name), cve)


def read_nvd(out, inputs, number):
    file = inputs.files("nvd")[number]
    source_file(out, file["sha256"], "nvd", file["name"], file["size"])
    for n, item in enumerate(loads(gzip.decompress(inputs.read(file["sha256"])))["vulnerabilities"]):
        out.count["입력 nvd"] += 1
        out.add("nvd", item["cve"]["id"], file["sha256"], [f"/vulnerabilities/{n}/cve"], item["cve"], nvd)


def read_git(out, inputs, source, convert, *args):
    commit = inputs.commit(source)
    for path, raw in collect.git_records(inputs.store.raw / "git" / source, commit, inputs.sources[source]):
        sha = hashlib.sha256(raw).hexdigest()
        source_file(out, sha, source, f"{commit}:{path}", len(raw))
        out.count[f"입력 {source}"] += 1
        out.add(source, path.rpartition("/")[2].rpartition(".")[0], sha, [""], raw, convert, *args)


def read_ghsa(out, inputs):
    read_git(out, inputs, "ghsa", osv, "github")


def read_rustsec(out, inputs):
    read_git(out, inputs, "rustsec", rustsec)


def read_go(out, inputs):
    file = inputs.files("go")[0]
    source_file(out, file["sha256"], "go", file["name"], file["size"])
    with zipfile.ZipFile(io.BytesIO(inputs.read(file["sha256"]))) as archive:
        for name in sorted(collect.split_paths(archive.namelist(), inputs.sources["go"])):
            raw = archive.read(name)
            out.count["입력 go"] += 1
            if json.loads(raw).get("database_specific", {}).get("review_status", "REVIEWED") == "REVIEWED":
                out.add("go", name.removeprefix("ID/").removesuffix(".json"), file["sha256"], [name], raw, osv, "go-security")
            else:
                out.count["제외레코드 go UNREVIEWED"] += 1


def read_debian(out, inputs, number):
    file = inputs.files("debian")[number]
    source_file(out, file["sha256"], "debian", file["name"], file["size"])
    release = file["name"].removeprefix("oval-definitions-").partition(".")[0]
    root, groups = collect.parse_xml(bz2.decompress(inputs.read(file["sha256"])), "oval_definitions"), defaultdict(list)
    tests, objects, states = ({x.get("id"): x for x in root.find(f"{{*}}{name}")} for name in ("tests", "objects", "states"))
    for item in root.iterfind("{*}definitions/{*}definition"):
        groups[item.findtext("{*}metadata/{*}title")].append(item)
    for title, items in groups.items():
        out.count["입력 debian"] += 1
        locator = [f"definition[@id='{item.get('id')}']" for item in items]
        out.add("debian", f"{release}/{title.replace(' ', '/', 1)}", file["sha256"], locator, items, debian_checked,
                inputs.sources["debian"]["releases"][release], tests, objects, states)


def debian_checked(record, items, number, tests, objects, states):
    """설명 문장(comment)이 실제 검사와 같은지 확인하고 바꾼다."""
    line = next(x for x in items[0].iterfind(".//{*}criterion") if " DPKG is earlier than " in x.get("comment", ""))
    name, _, version = line.get("comment").partition(" DPKG is earlier than ")
    test = tests[line.get("test_ref")]
    state = states[test.find("{*}state").get("state_ref")].find("{*}evr")
    same = state.text in (version, f"0:{version}") or parse("deb", state.text) == parse("deb", version) is not None
    collect.need(same and state.get("operation") == "less than"
                 and objects[test.find("{*}object").get("object_ref")].findtext("{*}name") == name, "검사와 설명이 다름")
    debian(record, items, number)


def read_alpine(out, inputs):
    for file in inputs.files("alpine"):
        source_file(out, file["sha256"], "alpine", file["name"], file["size"])
        if file["name"] == "last-update":
            continue
        data = loads(inputs.read(file["sha256"]))
        for n, item in enumerate(data["packages"]):
            out.count["입력 alpine"] += 1
            out.count["항목 alpine"] += sum(map(len, item["pkg"]["secfixes"].values()))
            out.add("alpine", f"{data['distroversion']}/{data['reponame']}/{item['pkg']['name']}", file["sha256"], [f"/packages/{n}"], item,
                    alpine, data["distroversion"].removeprefix("v"))


def read_small(out, inputs):
    """KEV, EPSS, CWE, CAPEC."""
    file = inputs.files("kev")[0]
    source_file(out, file["sha256"], "kev", file["name"], file["size"])
    data = loads(inputs.read(file["sha256"]))
    out.row("upstream", "kev", data["catalogVersion"])
    for n, item in enumerate(data["vulnerabilities"]):
        out.count["입력 kev"] += 1
        out.add("kev", item["cveID"], file["sha256"], [f"/vulnerabilities/{n}"], item, kev)
    file = inputs.files("epss")[0]
    source_file(out, file["sha256"], "epss", file["name"], file["size"])
    lines = gzip.decompress(inputs.read(file["sha256"])).decode().splitlines()
    header = dict(part.split(":", 1) for part in lines[0].removeprefix("#").split(","))
    out.row("upstream", "epss", header["model_version"])
    for n, line in enumerate(lines[2:], 3):
        out.count["입력 epss"] += 1
        out.add("epss", line.partition(",")[0], file["sha256"], [f"line:{n}"], line, epss, header)
    for source, root_name, groups in (
            ("cwe", "Weakness_Catalog", {"Weaknesses/Weakness": "weakness", "Groupings/Grouping": "category", "Views/View": "view"}),
            ("capec", "Attack_Pattern_Catalog", {"Attack_Patterns/Attack_Pattern": "attack_pattern"})):
        file = inputs.files(source)[0]
        source_file(out, file["sha256"], source, file["name"], file["size"])
        raw = inputs.read(file["sha256"])
        inside = ""
        if source == "cwe":
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                inside, = collect.split_paths(archive.namelist(), inputs.sources["cwe"])
                raw = archive.read(inside)
        root = collect.parse_xml(raw, root_name)
        out.row("upstream", source, root.get("Version"))
        for path, kind in groups.items():
            for element in root.findall("/".join(f"{{*}}{x}" for x in path.split("/"))):
                out.count[f"입력 {source}"] += 1
                at = f"{path}[@ID='{element.get('ID')}']"
                out.add(source, f"{source.upper()}-{element.get('ID')}", file["sha256"], [f"{inside}!{at}" if inside else at], [element],
                        catalog, kind)


def read_kisa(out, inputs):
    index, = inputs.files("kisa")
    posts = json.loads(inputs.read(index["sha256"]))["posts"]
    source = inputs.sources["kisa"]
    views = {board["id"]: source["view"].replace("{menuNo}", board["menuNo"]) for board in source["boards"]}
    for key, post in sorted(posts.items()):
        out.count["입력 kisa"] += 1
        lost = bool(post["originals"]) and "lost" in post["originals"][-1]
        original = next((x for x in reversed(post["originals"]) if "lost" not in x), None)
        collect.need(original or post["state"] != "present" or post.get("bodyError"), f"KISA {key}: 보관한 원본이 없음")
        file, path = (original, f"{key}.html") if original else (index, index["name"])      # 본문이 없으면 목록의 제목과 게시일만 쓴다
        source_file(out, file["sha256"], "kisa", path, file["size"])
        total = out.add("kisa", key, file["sha256"], ["content_html"] if original else [f"/posts/{key.replace('/', '~1')}"],
                        inputs.read(original["sha256"]) if original else b"", kisa,
                        post | {"originals": [original] * bool(original), "lost": lost} | ({"contentHash": None} if lost else {}), views[key.partition("/")[0]])
        collect.need(total is not None, f"KISA {key}: 공지를 읽지 못함")    # 공지는 격리하지 않고 빌드를 멈춘다
        out.row("notice", post["date"], key, total["tables"], total["cells"], total["read"])


READERS = {f.__name__: f for f in (read_cvelist, read_nvd, read_ghsa, read_rustsec, read_go, read_debian, read_alpine, read_small,
                                   read_kisa)}


def jobs(snapshot, parts=24):
    """(함수 이름, 인자). 오래 걸리는 것을 앞에 둔다."""
    files = snapshot["inputs"]
    years = sorted(range(len(files["nvd"]["files"])), key=lambda n: -files["nvd"]["files"][n]["size"])
    return ([("read_nvd", (n,)) for n in years] + [("read_ghsa", ()), ("read_small", ()), ("read_kisa", ()), ("read_alpine", ())]
            + [("read_debian", (n,)) for n in range(len(files["debian"]["files"]))]
            + [("read_cvelist", (n, parts)) for n in range(parts)] + [("read_go", ()), ("read_rustsec", ())])


def run(job, root, snapshot, sources, work):
    """작업 하나를 돌리고 출력 파일의 위치와 건수를 준다."""
    name, args = job
    out = Output(Path(work) / f"{name}-{'-'.join(map(str, args))}.l1", claim_check())
    try:
        READERS[name](out, Inputs(root, snapshot, sources, work), *args)
    finally:
        result = out.close()
    return result
