"""버전 비교기, PURL → 제품 ID, 버전 판정 (설계서 8.6절, 자료 명세서 4절과 5.6절).

빌더와 조회 명령이 함께 쓰고 Tracker에는 바이트가 같은 복사본을 둔다. 표준 라이브러리만 쓴다.
규칙을 바꾸면 COMPARATOR_VERSION을 올린다. 시험 값은 schema/version-vectors.json이다.
"""

import re
import unicodedata
from collections import namedtuple
from functools import cmp_to_key, lru_cache
from itertools import zip_longest
from urllib.parse import parse_qsl, quote, unquote

COMPARATOR_VERSION = "1.0"
# PURL 유형 → (조회 체계, 받아들이는 구간 체계). 명세서 5.6절의 표
LOOKUP = {
    "npm": ("npm", {"npm", "semver"}),
    "pypi": ("pypi", {"pypi"}),
    "maven": ("maven", {"maven"}),
    "golang": ("golang", {"golang", "semver"}),
    "nuget": ("nuget", {"nuget"}),
    "gem": ("rubygems", {"rubygems"}),
    "composer": ("composer", {"composer"}),
    "cargo": ("cargo", {"cargo", "semver"}),
    "deb": ("deb", {"deb"}),
    "rpm": ("rpm", {"rpm"}),
    "apk": ("apk", {"apk"}),
}


# ── 비교기 ──────────────────────────────────────────────
# 체계마다 버전 글자를 "크기를 비교할 수 있는 값"으로 바꾼다. 해석할 수 없으면 None.

_ID = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_TAIL = rf"(?:-({_ID}(?:\.{_ID})*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
_N = r"(0|[1-9][0-9]*)"
_SEMVER = re.compile(rf"{_N}\.{_N}\.{_N}{_TAIL}")
_NPM = re.compile(rf"v?{_N}\.{_N}\.{_N}{_TAIL}")
_GO = re.compile(rf"v?{_N}(?:\.{_N}(?:\.{_N}{_TAIL})?)?")
_GO_TAG = re.compile(r"go([0-9]+\.[0-9]+)(\.[0-9]+)?(?:(beta|rc|-pre)([0-9]+))?")
_NUGET = re.compile(r"([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:\.([0-9]+))?" + _TAIL)


def _pre(text, limit=None):
    """사전 배포 표시. 없는 쪽이 크고, 숫자는 글자보다 작고, 앞이 같으면 긴 쪽이 크다."""
    if not text:
        return (1,)
    return (0, tuple((0, int(x), "") if x.isdigit() and (limit is None or int(x) <= limit) else (1, 0, x)
                     for x in text.split(".")))


def _three(match, limit=None):
    main = tuple(int(x or 0) for x in match.groups()[:3])
    return None if limit and max(main) > limit else (main, _pre(match[4]))


def _semver(v):
    m = _SEMVER.fullmatch(v)
    return m and _three(m)


def _npm(v):
    m = _NPM.fullmatch(v) if len(v) <= 256 else None
    return m and _three(m, 2**53 - 1)


def _cargo(v):
    m = _SEMVER.fullmatch(v)
    return m and _three(m, 2**64 - 1)


def _golang(v):
    if v.startswith("go"):  # GO-STDLIB: x/vuln의 GoTagToSemver
        if v == "go1":
            v = "v1.0.0"
        else:
            m = _GO_TAG.fullmatch(v)
            if not m or v == "go1.0":
                return None
            v = m[1] + (m[2] or ".0") + (f"-{m[3].lstrip('-')}.{m[4]}" if m[3] else "")
    m = _GO.fullmatch(v)  # GO-V: v가 없어도 받는다
    return m and _three(m)


def _nuget(v):
    m = _NUGET.fullmatch(v)
    if not m:
        return None
    main = tuple(int(x or 0) for x in m.groups()[:4])
    return None if max(main) > 2**31 - 1 else (main, _pre((m[5] or "").upper(), 2**31 - 1))


# PEP 440 부록 B의 정규식
_PEP440 = re.compile(
    r"v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)"
    r"(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?"
    r"(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?"
    r"(?:[-_.]?(dev)[-_.]?([0-9]+)?)?"
    r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?", re.IGNORECASE | re.ASCII)


def _pypi(v):
    m = _PEP440.fullmatch(v)
    if not m:
        return None
    release = [int(x) for x in m[2].split(".")]
    while release and not release[-1]:
        release.pop()
    is_post, dev = m[5] is not None or m[6] is not None, m[8] is not None
    stage = {"a": 0, "b": 1}.get((m[3] or "").lower()[:1], 2)
    pre = (1, stage, int(m[4] or 0)) if m[3] else (0, 0, 0) if dev and not is_post else (2, 0, 0)
    local = (1, tuple((1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.split("[-_.]", m[10].lower()))) if m[10] else (0,)
    return (int(m[1] or 0), tuple(release), pre, (1, int(m[5] or m[7] or 0)) if is_post else (0, 0),
            (0, int(m[9] or 0)) if dev else (1, 0), local)


# Maven ComparableVersion 3.9.x. 숫자는 int, 글자는 str, 하위 목록은 list
_MAVEN = re.compile(r"[0-9A-Za-z._+~-]*[0-9][0-9A-Za-z._+~-]*")
_QUALIFIERS = {"alpha": "0", "beta": "1", "milestone": "2", "rc": "3", "snapshot": "4", "": "5", "sp": "6"}


def _maven_compare(a, b):
    if b is None:
        if isinstance(a, int):
            return 1 if a else 0
        if isinstance(a, str):
            q = _QUALIFIERS.get(a, "7-" + a)
            return (q > "5") - (q < "5")
        return next((c for x in a if (c := _maven_compare(x, None))), 0)
    if a is None:
        return -_maven_compare(b, None)
    rank = {str: 0, list: 1, int: 2}
    if type(a) is not type(b):
        return 1 if rank[type(a)] > rank[type(b)] else -1
    if isinstance(a, list):
        return next((c for x, y in zip_longest(a, b) if (c := _maven_compare(x, y))), 0)
    if isinstance(a, str):
        a, b = _QUALIFIERS.get(a, "7-" + a), _QUALIFIERS.get(b, "7-" + b)
    return (a > b) - (a < b)


def _maven(v):
    if not _MAVEN.fullmatch(v):
        return None
    v = v.lower()
    items = current = []
    stack, digit, start = [items], False, 0

    def text(s, before_digit=False):
        if before_digit:
            s = {"a": "alpha", "b": "beta", "m": "milestone"}.get(s, s)
        return {"ga": "", "final": "", "release": "", "cr": "rc"}.get(s, s)

    def nest():
        nonlocal current
        new = []
        current.append(new)
        stack.append(new)
        current = new

    def item(s):
        return int(s) if digit else text(s)

    for i, c in enumerate(v):
        if c in ".-":
            current.append(0 if i == start else item(v[start:i]))
            start = i + 1
            if c == "-":
                nest()
        elif c.isdigit():
            if not digit and i > start:
                if current:
                    nest()
                current.append(text(v[start:i], True))
                start = i
                nest()
            digit = True
        else:
            if digit and i > start:
                current.append(int(v[start:i]))
                start = i
                nest()
            digit = False
    if len(v) > start:
        if not digit and current:
            nest()
        current.append(item(v[start:]))
    for level in reversed(stack):  # 뒤에 붙은 0, 빈 글자, 빈 목록을 지운다
        for i in range(len(level) - 1, -1, -1):
            if level[i] in (0, "", []):
                del level[i]
            elif not isinstance(level[i], list):
                break
    return cmp_to_key(_maven_compare)(items)


_GEM = re.compile(r"[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")


def _gem_compare(a, b):  # 짧은 쪽은 0으로 채운다. 글자는 숫자보다 작다
    return next((1 if x > y else -1 for x, y in zip_longest(a, b, fillvalue=(1, 0, "")) if x != y), 0)


def _rubygems(v):
    if not _GEM.fullmatch(v):
        return None
    parts = [(1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.findall("[0-9]+|[A-Za-z]+", v.replace("-", ".pre."))]
    cut = next((i for i, x in enumerate(parts) if not x[0]), len(parts))
    head, tail = parts[:cut], parts[cut:]
    for part in (head, tail):
        while part and part[-1] == (1, 0, ""):
            part.pop()
    return cmp_to_key(_gem_compare)(head + tail)


# Composer VersionParser::normalize와 PHP version_compare
_STABILITY = r"[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?[0-9]+)*+)?)?([.-]?dev)?"
_CLASSIC = re.compile(r"v?([0-9]{1,5}+)(\.[0-9]++)?(\.[0-9]++)?(\.[0-9]++)?" + _STABILITY, re.IGNORECASE | re.ASCII)
_DATED = re.compile(r"v?([0-9]{4}(?:[.:-]?[0-9]{2}){1,6}(?:[.:-]?[0-9]{1,3}){0,2})" + _STABILITY, re.IGNORECASE | re.ASCII)
_BRANCH = re.compile(r"v?([0-9]++)(\.(?:[0-9]++|[xX*]))?(\.(?:[0-9]++|[xX*]))?(\.(?:[0-9]++|[xX*]))?[.-]?dev", re.IGNORECASE | re.ASCII)
_STAGES = {"dev": 0, "alpha": 1, "beta": 2, "rc": 3, "patch": 6}  # 4는 끝, 5는 숫자


def _composer(v):
    v = re.sub(r"@(?:stable|RC|beta|alpha|dev)$", "", v, flags=re.IGNORECASE)
    v = re.sub(r"^([^,+]+)\+.+$", r"\1", v)
    if m := _CLASSIC.fullmatch(v):
        main, rest = [x.strip(".") if x else "0" for x in m.groups()[:4]], m.groups()[4:]
    elif m := _DATED.fullmatch(v):
        main, rest = re.split("[.:-]", m[1]), m.groups()[1:]
    elif m := _BRANCH.fullmatch(v):
        main, rest = ["9999999" if not x or x[1:] in ("x", "X", "*") else x.strip(".") for x in m.groups()], ("", "", "dev")
    else:
        return None
    key = [(5, int(x)) for x in main]
    stage = (rest[0] or "").lower()
    if stage and stage != "stable":
        stage = {"a": "alpha", "b": "beta", "p": "patch", "pl": "patch"}.get(stage, stage)
        key += [(_STAGES[stage], 0)] + [(5, int(x)) for x in re.findall("[0-9]+", rest[1] or "")]
    if rest[2] and stage != "stable":
        key.append((0, 0))
    return (*key, (4, 0))


# Debian Policy 5.6.12
_DEB = re.compile(r"(?:([0-9]+):)?([0-9][A-Za-z0-9.+~:-]*)")


def _deb_part(s):
    out = []
    for text, number in re.findall("([^0-9]*)([0-9]*)", s or "0"):
        if text or number:
            out.append((tuple(-1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256 for c in text) + (0,), int(number or 0)))
    return (*out, ((0,), 0))


def _deb(v):
    m = _DEB.fullmatch(v)
    if not m or int(m[1] or 0) > 2**31 - 1:
        return None
    upstream, dash, revision = m[2].rpartition("-")
    if not dash:
        upstream, revision = m[2], ""
    if dash and not revision or ":" in revision or ":" in upstream and not m[1]:
        return None
    return int(m[1] or 0), _deb_part(upstream), _deb_part(revision)


# rpm-version(7). 순서: ~ < 끝 < ^ < 글자 < 숫자
_RPM = re.compile(r"(?:([0-9]+):)?([A-Za-z0-9._+~^]+)-([A-Za-z0-9._+~^]+)")


def _rpm_part(s):
    rank = {"~": (0, 0, ""), "^": (2, 0, "")}
    return (*(rank.get(x) or ((4, int(x), "") if x.isdigit() else (3, 0, x)) for x in re.findall("[0-9]+|[A-Za-z]+|[~^]", s)), (1, 0, ""))


def _rpm(v):
    m = _RPM.fullmatch(v)
    return m and (int(m[1] or 0), _rpm_part(m[2]), _rpm_part(m[3]))


# apk-package(5), apk-tools src/version.c. 토막 종류의 순서: 사전 접미사 < 끝 < -r < ~ < 접미사 번호 < 접미사 < 글자 < 숫자
_SUFFIX = ("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p")
_APK = re.compile(rf"([0-9]+)((?:\.[0-9]+)*)([a-z]?)((?:_(?:{'|'.join(_SUFFIX)})[0-9]*)*)(?:~([0-9a-f]+))?(?:-r([0-9]+))?")


def _apk(v):
    m = _APK.fullmatch(v)
    if not m:
        return None
    key = [(8, int(m[1]), "")]
    key += [(7, 0, x) if x[0] == "0" else (7, 1, int(x)) for x in m[2].split(".")[1:]]
    if m[3]:
        key.append((6, 0, m[3]))
    for name, number in re.findall("_([a-z]+)([0-9]*)", m[4]):
        i = _SUFFIX.index(name)
        key.append((0 if i < 4 else 5, i, ""))
        if number:
            key.append((4, int(number), ""))
    if m[5]:
        key.append((3, 0, m[5]))
    if m[6]:
        key.append((2, int(m[6]), ""))
    return (*key, (1, 0, ""))


_PARSERS = {"semver": _semver, "npm": _npm, "pypi": _pypi, "maven": _maven, "golang": _golang, "nuget": _nuget,
            "rubygems": _rubygems, "composer": _composer, "cargo": _cargo, "deb": _deb, "rpm": _rpm, "apk": _apk}


@lru_cache(maxsize=200_000)
def parse(scheme, version):
    """비교할 수 있는 값. 체계를 모르거나 그 체계의 버전이 아니면 None."""
    parser = _PARSERS.get(scheme)
    if not parser or not version.isascii() or any(c.isspace() for c in version):
        return None
    try:
        return parser(version) or None
    except ValueError:  # 자릿수 제한(4,300자)을 넘는 숫자
        return None


@lru_cache(maxsize=64)
def _asked(scheme, version):
    """조회 버전. 아무나 넣을 수 있는 값이라 길이를 막고, 자료의 버전과 섞어 오래 기억하지 않는다."""
    return parse.__wrapped__(scheme, version) if len(version) <= 256 else None


def compare(scheme, a, b):
    """-1, 0, 1. 하나라도 해석할 수 없으면 None."""
    x, y = parse(scheme, a), parse(scheme, b)
    if x is None or y is None:
        return None
    return -1 if x < y else 1 if y < x else 0


# ── PURL → 제품 ID (명세서 4절) ─────────────────────────

Component = namedtuple("Component", "product version type note")


def name_key(text):
    """이름 검색 키(설계서 8.8절): NFKC, 소문자, 공백 하나."""
    return " ".join(unicodedata.normalize("NFKC", text).lower().split())


def name_finder(names):
    """이름 키에 이 이름들 가운데 하나가 있는지 보는 함수. 로마자 낱말의 가운데는 보지 않는다."""
    keys = {name_key(name) for name in names} - {""}
    pattern = re.compile("|".join(rf"(?<![a-z0-9]){re.escape(x)}(?![a-z0-9])" for x in sorted(keys)))
    return lambda text: any(x in text for x in keys) and bool(pattern.search(text))       # 정규식만 쓰면 전체 CVE에서 오래 걸린다


# 이름의 대소문자를 구분하지 않는 유형. NuGet은 purl 규격과 다르지만 패키지 ID에 대소문자 구분이 없다
_LOWER = {"composer", "github", "bitbucket", "hex", "deb", "apk", "nuget"}
_DISTRO = {("deb", "debian"): re.compile(r"debian-([0-9]+)(?:\.[0-9]+)*"),
           ("apk", "alpine"): re.compile(r"alpine-([0-9]+\.[0-9]+)(?:\.[0-9]+)*")}


def make_purl(kind, namespace, name, qualifiers=""):
    """버전 없는 PURL. namespace는 '/'로 이은 글자나 빈 글자."""
    if kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif kind in _LOWER:
        namespace, name = namespace.lower(), name.lower()
    path = "/".join(quote(x, safe=":") for x in [*namespace.split("/"), name] if x)
    return f"pkg:{kind}/{path}" + (f"?{qualifiers}" if qualifiers else "")


def split_purl(text):
    """(유형, 네임스페이스, 이름, 버전, 한정자). 모양이 틀리면 None."""
    m = re.fullmatch(r"pkg:/*([A-Za-z][A-Za-z0-9.+-]*)/([^?#]+)(?:\?([^#]*))?(?:#.*)?", text)
    if not m:
        return None
    path, at, version = m[2].strip("/").rpartition("@")
    if not at or not path or "/" in version:
        path, version = m[2].strip("/"), ""
    parts = [unquote(x) for x in path.split("/") if x]
    if not parts:
        return None
    qualifiers = {k.lower(): v for k, v in parse_qsl((m[3] or "").replace("+", "%2B"))}
    return m[1].lower(), "/".join(parts[:-1]), parts[-1], unquote(version), qualifiers


def product_purl(text):
    """출처의 PURL을 제품 ID에 쓰는 모양으로 바꾼다. deb·apk는 배포판을 아는 것만 한정자를 남긴다."""
    p = split_purl(text)
    if not p:
        return None
    kind, namespace, name, _, qualifiers = p
    distro = _distro(kind, namespace, qualifiers)
    if distro and kind == "apk":
        return distro_purl(kind, name, distro)
    if distro and qualifiers.get("arch") == "source":
        return distro_purl(kind, name, distro)
    return make_purl(kind, namespace, name)


def _distro(kind, namespace, qualifiers):
    pattern = _DISTRO.get((kind, namespace.lower()))
    m = pattern and pattern.fullmatch(qualifiers.get("distro", ""))
    return m[1] if m else None


def distro_purl(kind, name, release):
    if kind == "deb":
        return make_purl("deb", "debian", name, f"arch=source&distro=debian-{release}")
    return make_purl("apk", "alpine", name, f"distro=alpine-{release}")


def component(text, syft=None):
    """SBOM 구성요소의 PURL → Component(제품 ID, 비교할 버전, 유형, 이유).

    syft: 이 SBOM을 Syft가 만들었으면 True, 아니면 False, 사람이 PURL만 넣었으면 None.
    """
    p = split_purl(text)
    if not p:
        return None
    kind, namespace, name, version, qualifiers = p
    plain = "purl:" + make_purl(kind, namespace, name)
    if kind == "rpm" and version and qualifiers.get("epoch"):
        version = f"{qualifiers['epoch']}:{version}"
    if kind not in ("deb", "apk"):
        return Component(plain, version, kind, None)
    release = _distro(kind, namespace, qualifiers)
    if not release:
        return Component(plain, version, kind, "배포판을 알 수 없음")
    source, _, source_version = qualifiers.get("upstream", "").partition("@")
    note = None
    if not source and qualifiers.get("arch") != "source":
        if syft is False:
            return Component(plain, version, kind, "원본 패키지를 알 수 없음")
        note = None if syft else "이름을 원본 패키지 이름으로 봄"
    return Component("purl:" + distro_purl(kind, source or name, release), source_version or version, kind, note)


# ── 버전 판정 (명세서 5.6절) ────────────────────────────

Verdict = namedtuple("Verdict", "result conditional reason")


def interval_verdict(value, kind, version):
    """조건을 보지 않고 구간만 본 결과: (결과, 이유)."""
    scheme, accepted = LOOKUP.get(kind, (None, set()))
    query = _asked(scheme, version) if scheme else None
    pending, reasons, compared = set(), [], 0

    def result(status):
        return (status, None) if pending <= {status} else ("not_evaluable", ", ".join(sorted(set(reasons))))

    for x in value["intervals"]:
        if x["parseStatus"] == "skipped_git":
            continue
        if x["kind"] == "all" or x["kind"] == "exact" and x["version"] == version:
            return result(x["status"])
        why = (x["parseStatus"] if x["parseStatus"] != "ok" else "다른 버전 체계" if x["scheme"] not in accepted
               else "조회 버전을 해석할 수 없음" if query is None else None)
        if not why:
            matched = _match(x, scheme, query)
            if matched is None:
                why = "version_syntax"
            elif matched:
                return result(matched)
            else:
                compared += 1
        if why:
            reasons.append(why)
            pending |= {x["status"], *(c["status"] for c in x.get("changes", []))}
    if value["closureAllowed"] and not pending and compared:
        return value["closure"], None
    return "not_evaluable", ", ".join(sorted(set(reasons))) or "범위 밖의 상태를 알 수 없음"


def _match(x, scheme, query):
    """구간에 들면 그 상태, 들지 않으면 False, 끝 값을 해석할 수 없으면 None."""
    if x["kind"] == "exact":
        at = parse(scheme, x["version"])
        return None if at is None else x["status"] if at == query else False
    low = parse(scheme, x["start"]) if x["start"] is not None else None
    high = parse(scheme, x["upper"]) if x["upper"] is not None else None
    if low is None and x["start"] is not None or high is None and x["upper"] is not None:
        return None
    changes = [(parse(scheme, c["at"]), c["status"]) for c in x.get("changes", [])]
    if any(at is None for at, _ in changes):
        return None
    if low is not None and (query < low or query == low and not x["startInclusive"]):
        return False
    if high is not None and (high < query or query == high and x["upperKind"] in ("fixed", "lessThan")):
        return False
    status = x["status"]
    for at, after in sorted(changes, key=lambda c: c[0]):
        if not query < at:
            status = after
    return status


def verdict(claim, target):
    """주장 하나(claim_row, value는 푼 JSON)를 구성요소에 대어 판정한다. 판정에 쓰지 않는 주장이면 None."""
    if claim["object"] != target.product or "KISA-PRODUCT" in claim["derivation"]:
        return None
    value = claim["value"]
    result, reason = interval_verdict(value, target.type, target.version)
    if value.get("condition") or value.get("platforms"):
        return Verdict("not_evaluable", result == "affected", "조건에 해당하면 영향" if result == "affected" else "조건이 맞는지 알 수 없음")
    if result == "unaffected" and claim["asserter"] in ("debian", "alpine"):
        release = target.product.rpartition("-")[2]
        if claim["asserter"] == "debian" and "~bpo" in target.version:
            reason = "백포트 패키지라 판단할 수 없음"
        elif claim["asserter"] == "debian":
            reason = f"Debian {release} 기본·보안 저장소의 패키지라면 영향 없음"
        else:
            reason = f"Alpine {release} 저장소의 패키지라면 영향 없음"
        return Verdict("not_evaluable", False, reason)
    return Verdict(result, False, reason)


def combine(results):
    """같은 unit의 결과를 합친다: (결과, 원소 간 불일치인지)."""
    kinds = set(results)
    if "affected" in kinds:
        return "affected", len(kinds) > 1
    return (kinds.pop() if len(kinds) == 1 else "not_evaluable"), len(set(results)) > 1
