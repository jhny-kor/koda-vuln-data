import itertools
import json
import random
import re
import unittest
from pathlib import Path

import knowledge_versions as kv

VECTORS = json.loads((Path(__file__).parent / "schema/version-vectors.json").read_text())["schemes"]


class ComparatorTest(unittest.TestCase):
    def test_official_vectors(self):
        self.assertEqual(set(VECTORS), set(kv._PARSERS))
        for scheme, data in VECTORS.items():
            for row in data["order"]:
                for a, b in itertools.combinations(row, 2):
                    self.assertEqual((kv.compare(scheme, a, b), kv.compare(scheme, b, a)), (-1, 1), (scheme, a, b))
            for row in data["equal"]:
                for a, b in itertools.combinations_with_replacement(row, 2):
                    self.assertEqual((kv.compare(scheme, a, b), kv.compare(scheme, b, a)), (0, 0), (scheme, a, b))
            for v in data["invalid"]:
                self.assertIsNone(kv.parse(scheme, v), (scheme, v))

    def test_total_order(self):
        """세 값을 어떻게 뽑아도 순서가 모순되지 않는다. 정렬과 판정이 여기에 기댄다."""
        rng = random.Random(1)
        for scheme, data in VECTORS.items():
            # 1-0.alpha 모양은 Maven 자신의 규칙에서 순서가 모순된다(벡터 파일의 note)
            pool = sorted({v for row in data["order"] + data["equal"] for v in row if not v.startswith("1-0.")})
            for _ in range(20_000):
                a, b, c = rng.choices(pool, k=3)
                ab, bc, ac = kv.compare(scheme, a, b), kv.compare(scheme, b, c), kv.compare(scheme, a, c)
                self.assertEqual(ab, -kv.compare(scheme, b, a))
                if ab <= 0 and bc <= 0:
                    self.assertEqual(ac, min(ab, bc), (scheme, a, b, c))

    def test_unknown_scheme_and_text(self):
        self.assertIsNone(kv.parse("unknown", "1.0"))
        for scheme in VECTORS:
            for v in ("1.0 and prior", "<1.0", "*", "1.0,2.0", "１.0.0-1", "1" * 5000 + ".0.0-1"):
                self.assertIsNone(kv.parse(scheme, v), (scheme, v))

    def test_composer_normalize(self):
        for given, normal in VECTORS["composer"]["normalized"]:
            want = tuple((5, int(x)) if x.isdigit() else (kv._STAGES[x.lower()], 0) for x in re.findall("[0-9]+|[A-Za-z]+", normal))
            self.assertEqual(kv.parse("composer", given), (*want, (4, 0)), given)


class PurlTest(unittest.TestCase):
    def test_product_purl(self):
        for given, want in {
            "pkg:npm/%40angular/core@12.3.1": "pkg:npm/%40angular/core",
            "pkg:npm/@angular/core@12.3.1": "pkg:npm/%40angular/core",
            "pkg:npm/@angular/core": "pkg:npm/%40angular/core",
            "pkg:pypi/Django_REST.framework@1.0": "pkg:pypi/django-rest-framework",
            "pkg:maven/org.apache/x@1?classifier=sources&type=jar#a/b": "pkg:maven/org.apache/x",
            "pkg:golang/github.com/Azure/azure-sdk@v1.0.0": "pkg:golang/github.com/Azure/azure-sdk",
            "pkg:nuget/Newtonsoft.Json@13.0.1": "pkg:nuget/newtonsoft.json",
            "pkg:deb/debian/libsigc++-2.0?arch=source&distro=debian-12.5": "pkg:deb/debian/libsigc%2B%2B-2.0?arch=source&distro=debian-12",
            "pkg:deb/debian/openssl@3.0?arch=amd64&distro=debian-12": "pkg:deb/debian/openssl",
            "pkg:deb/debian/openssl": "pkg:deb/debian/openssl",
            "pkg://npm/x": "pkg:npm/x",
        }.items():
            self.assertEqual(kv.product_purl(given), want, given)
        for bad in ("npm/x", "pkg:npm", "pkg:npm/", "", "cpe:2.3:a:b:c"):
            self.assertIsNone(kv.product_purl(bad), bad)

    def test_component(self):
        util = "purl:pkg:deb/debian/util-linux?arch=source&distro=debian-12"
        cases = [
            ("pkg:deb/debian/bsdutils@1%3A2.38.1-5?arch=amd64&distro=debian-12&upstream=util-linux%402.38.1-5", True, util, "2.38.1-5", None),
            ("pkg:deb/debian/mount@2.38.1-5?arch=amd64&distro=debian-12.9&upstream=util-linux", True, util, "2.38.1-5", None),
            ("pkg:deb/debian/util-linux@2.38.1-5?arch=amd64&distro=debian-12", True, util, "2.38.1-5", None),
            ("pkg:deb/debian/util-linux@2.38.1-5?arch=amd64&distro=debian-12", None, util, "2.38.1-5", "이름을 원본 패키지 이름으로 봄"),
            ("pkg:deb/debian/util-linux@2.38.1-5?arch=amd64&distro=debian-12", False, "purl:pkg:deb/debian/util-linux", "2.38.1-5", "원본 패키지를 알 수 없음"),
            ("pkg:deb/debian/libsigc%2B%2B-2.0-0v5@2.12.0-1?distro=debian-12&upstream=libsigc%2B%2B-2.0", True,
             "purl:pkg:deb/debian/libsigc%2B%2B-2.0?arch=source&distro=debian-12", "2.12.0-1", None),
            ("pkg:apk/alpine/libssl3@3.5.4-r0?arch=x86_64&distro=alpine-3.22.2&upstream=openssl", True,
             "purl:pkg:apk/alpine/openssl?distro=alpine-3.22", "3.5.4-r0", None),
            ("pkg:deb/debian/x@1-1?arch=amd64&distro=debian-12&upstream=libsigc++-2.0", True,
             "purl:pkg:deb/debian/libsigc%2B%2B-2.0?arch=source&distro=debian-12", "1-1", None),
            ("pkg:deb/debian/x@1-1?arch=source&distro=debian-12", False, "purl:pkg:deb/debian/x?arch=source&distro=debian-12", "1-1", None),
            ("pkg:rpm/redhat/openssl@3.0.7-1.el9?epoch=1&distro=rhel-9", True, "purl:pkg:rpm/redhat/openssl", "1:3.0.7-1.el9", None),
        ]
        for text, syft, product, version, note in cases:
            c = kv.component(text, syft)
            self.assertEqual((c.product, c.version, c.note), (product, version, note), text)
        for distro in ("alpine-edge", "alpine-3.26_alpha20261201", "alpine-3", ""):
            c = kv.component(f"pkg:apk/alpine/x@1-r0?distro={distro}&upstream=y", True)
            self.assertEqual((c.product, c.note), ("purl:pkg:apk/alpine/x", "배포판을 알 수 없음"), distro)
        self.assertEqual(kv.component("pkg:deb/ubuntu/x@1?distro=ubuntu-24.04", True).note, "배포판을 알 수 없음")


def span(status="affected", start=None, upper=None, kind="lessThan", scheme="semver", parse_status="ok", **more):
    return {"status": status, "kind": "range", "scheme": scheme, "start": start, "startInclusive": None if start is None else True,
            "upper": upper, "upperKind": kind if upper else "none", "parseStatus": parse_status, "from": "/x", "raw": {}} | more


def exact(version, status="affected", scheme="semver", parse_status="ok"):
    return {"status": status, "kind": "exact", "scheme": scheme, "version": version, "parseStatus": parse_status, "from": "/x", "raw": {}}


class VerdictTest(unittest.TestCase):
    def judge(self, intervals, version, closure="unaffected", allowed=True, kind="npm"):
        return kv.interval_verdict({"intervals": intervals, "closure": closure, "closureAllowed": allowed}, kind, version)[0]

    def test_order_and_bounds(self):
        rows = [span("unaffected", "1.0.0", "2.0.0"), span("affected", None, "3.0.0", "lessThanOrEqual")]
        for version, want in {"0.9.0": "affected", "1.0.0": "unaffected", "1.9.9": "unaffected", "2.0.0": "affected", "3.0.0": "affected",
                              "3.0.1": "unaffected", "3.0.0-rc.1": "affected"}.items():
            self.assertEqual(self.judge(rows, version), want, version)
        self.assertEqual(self.judge([span(start="1.0.0", startInclusive=False)], "1.0.0"), "unaffected")
        self.assertEqual(self.judge([{**exact("x"), "kind": "all"}], "이상한 값"), "affected")

    def test_long_version_is_not_read_and_not_kept(self):
        """누구나 넣을 수 있는 값이다. 긴 버전은 판정하지 않고, 자료의 버전을 기억하는 곳에 쌓지도 않는다."""
        rows = [span("affected", None, "2.15.0", scheme="maven")]
        kept = kv.parse.cache_info().currsize
        for version, want in {"2.14.0" + "-" * 200 + "1": "affected", "2.14.0" + "-" * 900 + "1": "not_evaluable", "9" + "1a" * 400: "not_evaluable"}.items():
            self.assertEqual(self.judge(rows, version, kind="maven"), want, len(version))
        self.assertLessEqual(kv.parse.cache_info().currsize, kept + 1)  # 구간의 끝 값만

    def test_changes(self):
        rows = [span("affected", "1.0.0", "3.0.0", changes=[{"at": "2.5.0", "status": "affected"}, {"at": "2.0.0", "status": "unaffected"}])]
        for version, want in {"1.5.0": "affected", "2.0.0": "unaffected", "2.4.0": "unaffected", "2.5.0": "affected"}.items():
            self.assertEqual(self.judge(rows, version), want, version)
        rows[0]["changes"][0]["at"] = "문장"
        self.assertEqual(self.judge(rows, "2.0.0"), "not_evaluable")

    def test_unreadable_interval_blocks_other_answers(self):
        bad = span("affected", None, "4.4.18, <5.2.9", parse_status="sentence")
        self.assertEqual(self.judge([bad], "4.4.10"), "not_evaluable")
        self.assertEqual(self.judge([bad, span("unaffected", "4.0.0", "5.0.0")], "4.4.10"), "not_evaluable")
        self.assertEqual(self.judge([bad, span("affected", "4.0.0", "5.0.0")], "4.4.10"), "affected")
        self.assertEqual(self.judge([span("affected", "4.0.0", "5.0.0"), bad], "4.4.10"), "affected")
        self.assertEqual(self.judge([bad, exact("4.4.10", "unaffected", "unknown", "missing_version_type")], "4.4.10"), "not_evaluable")

        changed = {**bad, "changes": [{"at": "4.4.0", "status": "unaffected"}]}
        self.assertEqual(self.judge([changed, span("affected", "4.0.0", "5.0.0")], "4.4.10"), "not_evaluable")
        self.assertEqual(self.judge([span(upper="2.0.0"), span(upper="2.0", scheme="maven")], "9.0.0"), "not_evaluable")

    def test_scheme_and_query(self):
        self.assertEqual(self.judge([span(upper="2.0.0", scheme="maven")], "1.0.0"), "not_evaluable")
        self.assertEqual(self.judge([span(upper="2.0.0")], "latest"), "not_evaluable")
        self.assertEqual(self.judge([exact("1.0", scheme="unknown", parse_status="scheme_unknown")], "1.0"), "affected")
        self.assertEqual(self.judge([exact("1.0.0")], "1.0.0+build"), "affected")
        self.assertEqual(self.judge([span(upper="2.0.0")], "v1.0.0", kind="golang"), "affected")
        self.assertEqual(self.judge([span(upper="2.0.0")], "1.0.0", kind="hex"), "not_evaluable")

    def test_closure(self):
        git = span("affected", "a", "b", scheme="git", parse_status="skipped_git")
        self.assertEqual(self.judge([git], "9.0.0"), "not_evaluable")
        self.assertEqual(self.judge([git, span(upper="2.0.0")], "9.0.0"), "unaffected")
        self.assertEqual(self.judge([span(upper="2.0.0")], "9.0.0", allowed=False), "not_evaluable")
        self.assertEqual(self.judge([], "1.0.0"), "not_evaluable")

    def test_claim(self):
        target = kv.component("pkg:deb/debian/libx@1.0-1?distro=debian-12&upstream=x", True)
        value = {"intervals": [span(upper="1.0-3", scheme="deb")], "closure": "unaffected", "closureAllowed": True}
        claim = {"object": target.product, "derivation": "parsed:DEBIAN-OVAL", "asserter": "debian", "value": value}
        self.assertEqual(kv.verdict(claim, target).result, "affected")
        fixed = target._replace(version="1.0-3")
        self.assertEqual(kv.verdict(claim, fixed), ("not_evaluable", False, "Debian 12 기본·보안 저장소의 패키지라면 영향 없음"))
        self.assertEqual(kv.verdict(claim, target._replace(version="1.0-4~bpo12+1")).reason, "백포트 패키지라 판단할 수 없음")
        self.assertEqual(kv.verdict({**claim, "asserter": "github"}, fixed).result, "unaffected")
        self.assertIsNone(kv.verdict({**claim, "derivation": "parsed:KISA-GRID+KISA-PRODUCT"}, target))
        self.assertIsNone(kv.verdict({**claim, "object": None}, target))
        held = {**claim, "value": {**value, "platforms": ["Windows"]}}
        self.assertEqual(kv.verdict(held, target)[:2], ("not_evaluable", True))
        self.assertEqual(kv.verdict(held, fixed)[:2], ("not_evaluable", False))

    def test_combine(self):
        for given, want in {("affected", "unaffected"): ("affected", True), ("unaffected", "unaffected"): ("unaffected", False),
                            ("unknown",): ("unknown", False), ("unknown", "unaffected"): ("not_evaluable", True)}.items():
            self.assertEqual(kv.combine(given), want)


if __name__ == "__main__":
    unittest.main()
