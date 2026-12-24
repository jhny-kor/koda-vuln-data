"""조회 명령. test_build의 작은 저장소로 만든 빌드에 대고 확인한다."""
import contextlib
import io
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

import collect
import knowledge_query as kq
import knowledge_versions as kv
from test_build import BRACE, HERE, NOW, TABLE, TANGLED, Base, tangled

LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core"
XORG = "pkg:deb/debian/xorg-server@2:21.1.7-3+deb12u{}?distro=debian-12"


class QueryTest(Base):
    def setUp(self):
        self.build = self.open()

    def open(self, now=NOW, folder=None):
        build = kq.Build(folder or self.folder, now)
        self.addCleanup(build.close)
        return build

    def run_main(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = kq.main([str(self.folder), *arguments])
        return code, out.getvalue(), err.getvalue()

    def judge(self, purl, build=None):
        return {x["id"]: x for x in kq.by_package(build or self.build, purl)["vulnerabilities"]}

    def text(self, purl, build=None):
        build = build or self.build
        return "\n".join(kq.show_package(build, kq.find(build, purl)))

    def copy(self, change):
        """빌드를 고친 사본. 매니페스트의 해시도 맞춘다."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        for name in ("knowledge.db", "build-manifest.json"):
            shutil.copy(self.folder / name, folder / name)
        with contextlib.closing(sqlite3.connect(folder / "knowledge.db")) as db, db:
            db.executescript(change)
        manifest = self.manifest | {"files": {"knowledge.db": collect.file_sha(folder / "knowledge.db")}}
        (folder / "build-manifest.json").write_text(json.dumps(manifest))
        return folder

    def test_queries_are_the_ones_in_the_specification(self):
        spec = (HERE / "vulnerability-data-spec-ko.md").read_text(encoding="utf-8").split("\n## 9. ")[1].split("\n## 10. ")[0]
        self.assertEqual(sorted(re.findall(r"```sql\n(.*?)```", spec, re.DOTALL)), sorted(kq.SPEC_QUERIES))

    def test_kinds_of_input(self):
        for text, want in {"cve-2021-44228": ("id", "CVE-2021-44228"), "ghsa-JFH8-c2jp-5v3q": ("id", "GHSA-jfh8-c2jp-5v3q"),
                           "kisa-b0000133-2": ("id", "KISA-B0000133-2"), "CVE-1999-0001": ("id", "CVE-1999-0001"), "cwe-502": ("id", "CWE-502"),
                           " log4j ": ("name", "log4j"), "CVE-2021": ("name", "CVE-2021"), f"{LOG4J}@2": ("package", f"{LOG4J}@2"),
                           "PKG:npm/a@1": ("package", "pkg:npm/a@1")}.items():
            self.assertEqual(kq.classify(self.build, text), want, text)
        for text in ("pkg:npm", "  ", "pkg:/x"):
            self.assertRaises(kq.Refused, kq.classify, self.build, text)

    def test_exit_codes(self):
        self.assertEqual([self.run_main(*x)[0] for x in (["CVE-2021-44228"], ["CVE-2021-44228", "CVE-1999-0001"], ["pkg:npm/nothing@1"],
                                                         ["없는이름"], ["pkg:npm", "CVE-1999-0001"])], [0, 1, 1, 1, 2])
        for text in ("CVE-1999-0001", "pkg:npm/nothing@1", "없는이름"):
            self.assertIn("영향 없음이라는 뜻이 아님", self.run_main(text)[1])

    def test_issues_are_sentences(self):
        for kind, detail, want in (
                ("conflict_severity", {"version": "3.1", "values": {"nist-nvd": ["9.7"]}, "recomputed": "9.8"}, "CVSS 3.1 점수가 벡터로 다시 계산한 값과 다름: NVD 9.7, 다시 계산하면 9.8"),
                ("conflict_fixed", {"product": "purl:pkg:golang/a", "values": {"github": ["1", "2"], "go-security": ["3"]}, "notation_only": False},
                 "해결 버전이 출처마다 다름 pkg:golang/a: GitHub 1·2, Go 3"),
                ("conflict_identity", {"products": {"github": ["pkg:golang/a"], "go-security": ["pkg:golang/b"]}},
                 "같은 취약점의 패키지를 출처마다 다르게 적음: GitHub pkg:golang/a, Go pkg:golang/b"),
                ("alias_rejected", {"ids": ["GHSA-x", "CVE-1"], "reason": "unknown_cve"}, "같은 취약점이라고 적었지만 잇지 않은 번호 GHSA-x, CVE-1 (CVE 자료에 없는 번호)"),
                ("source_lag", {"present_in": ["nvd"], "missing_in": ["cvelist"]}, "NVD에만 있고 CVE Program에는 없는 번호"),
                ("dangling_id", {"id": "CVE-1", "record_ids": ["ghsa:GHSA-x"]}, "어느 출처에도 내용이 없는 번호 CVE-1 (ghsa:GHSA-x에 적힘)")):
            self.assertEqual(kq.issue_text({"subject": "vuln:CVE-1", "kind": kind, "detail": {"claims": []} | detail}, "CVE-1"), want)

    def test_caller_that_checked_the_hash_does_not_read_the_file_twice(self):
        folder = self.copy("UPDATE claim SET derivation = 'verbatim' WHERE n = 1")
        manifest = json.loads((folder / "build-manifest.json").read_text())
        (folder / "build-manifest.json").write_text(json.dumps(manifest | {"files": {"knowledge.db": "0" * 64}}))
        self.assertRaises(kq.Refused, kq.Build, folder, NOW)
        build = kq.Build(folder, NOW, hashed=True)
        self.addCleanup(build.close)
        self.assertTrue(kq.by_id(build, "CVE-2021-44228")["found"])

    def test_changed_file_is_not_opened(self):
        folder = self.copy("UPDATE claim SET derivation = 'verbatim' WHERE n = 1")
        self.open(folder=folder)
        with open(folder / "knowledge.db", "r+b") as file:
            file.seek(-1, 2)
            file.write(b"\x01")
        with self.assertRaisesRegex(kq.Refused, "다름. 열지 않음"):
            kq.Build(folder)
        (folder / "build-manifest.json").unlink()
        self.assertRaises(kq.Refused, kq.Build, folder)

    def test_mixed_or_incomplete_manifest_is_refused(self):
        folder = self.copy("UPDATE claim SET derivation = 'verbatim' WHERE n = 1")
        manifest = json.loads((folder / "build-manifest.json").read_text())
        for changed in ({"build_id": "다른 빌드"}, {"logical_hash": "0" * 64}, {"built_at": None}, {"sources": None}):
            (folder / "build-manifest.json").write_text(json.dumps(manifest | changed))
            self.assertRaises(kq.Refused, kq.Build, folder)

    def test_command_in_a_terminal_that_cannot_show_korean(self):
        done = subprocess.run([sys.executable, HERE / "knowledge_query.py", self.folder, "KISA-B0000133-2"], capture_output=True, check=False,
                              env={"PYTHONIOENCODING": "ascii"})
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        self.assertIn(rb"12.0.0.2 (KISA)", done.stdout)

    def test_other_schema_and_comparator(self):
        folder = self.copy("UPDATE meta SET value = '2.0' WHERE key = 'schema_version'")
        self.assertRaisesRegex(kq.Refused, "스키마 버전: 2.0", kq.Build, folder)
        build = self.open(folder=self.copy("UPDATE meta SET value = '0' WHERE key = 'comparator_vectors_sha256'"))
        self.assertEqual({x["result"] for x in self.judge(f"{LOG4J}@2.10.0", build).values()}, {None})
        text = self.text(f"{LOG4J}@2.10.0", build)
        self.assertIn("비교기가 빌드와 달라 판정하지 않고", text)
        self.assertIn("GitHub: 2.13.0 이상 2.15.0 미만 영향", text)

    def test_one_package_split_into_several_ranges(self):
        for version, want in {"2.10.0": "affected", "2.12.2": "unaffected", "2.3.1": "unaffected", "2.15.0": "unaffected"}.items():
            found = self.judge(f"{LOG4J}@{version}")["CVE-2021-44228"]
            self.assertEqual((found["result"], [x["asserter"] for x in found["units"]]), (want, ["github"]), version)
        self.assertIsNone(self.judge(LOG4J)["CVE-2021-44228"]["result"])
        self.assertIn("KISA 제안 버전 cpe:2.3:a:apache:log4j (Apache Log4j): 2.15.0 이상 (KISA)", self.text(f"{LOG4J}@2.10.0"))

    def test_statements_not_used_are_counted_and_same_names_shown(self):
        found = self.judge(f"{BRACE}@2.1.7")["CVE-2026-13149"]
        self.assertEqual((found["result"], len(found["unused"]), [x["asserter"][:4] for x in found["same_name"]]), ("unaffected", 1, ["cna:"]))
        text = self.text(f"{BRACE}@2.1.7")
        self.assertIn("CVE-2026-13149 영향 없음(GitHub). 판정에 쓰지 않은 제품 진술 1개(CNA)", text)
        self.assertIn("이름이 같은 진술: CNA juliangruber / brace-expansion (이름만 있음) 5.0.6 이하 영향", text)
        self.assertIn("KISA 공지에서 언급", text)

    def test_sources_disagree(self):
        found = self.judge("pkg:golang/example.com/x/v2@v2.2.5")["GHSA-6666-6666-6666"]
        self.assertEqual((found["result"], {x["asserter"]: x["result"] for x in found["units"]}),
                         ("affected", {"github": "affected", "go-security": "unaffected"}))
        text = self.text("pkg:golang/example.com/x/v2@v2.2.5")
        self.assertIn("영향(GitHub) [판정이 서로 충돌]", text)
        self.assertIn("판정 충돌 pkg:golang/example.com/x/v2 2.2.0: GitHub 영향, Go 영향 없음", text)

    def test_withdrawn_and_shared_advisories(self):
        self.assertIn("GHSA-4444-4444-4444 철회된 주장만 있음", self.text("pkg:npm/gone@0.5.0"))
        found = self.judge("pkg:npm/many@1.0.0")
        self.assertEqual({key: (x["result"], x["shared"]) for key, x in found.items()},
                         dict.fromkeys(("CVE-2026-2001", "CVE-2026-2002"), ("affected", {"GHSA-5555-5555-5555": 2})))
        text = "\n".join(kq.show_id(self.build, kq.by_id(self.build, "GHSA-4444-4444-4444")))
        self.assertIn("철회됨 GHSA-4444-4444-4444: 2026-02-02T00:00:00Z", text)
        self.assertIn("철회되거나 삭제된 레코드가 적은 제품과 해결 버전", text)
        self.assertNotIn("  해결 버전\n", text)

    def test_distribution(self):
        old, new = self.judge(XORG.format(3))["CVE-2026-2001"], self.judge(XORG.format(4))["CVE-2026-2001"]
        self.assertEqual((old["result"], sorted(x["result"] for x in old["units"])), ("affected", ["affected", "not_evaluable"]))
        self.assertEqual((new["result"], new["only_if"]), (
            "unknown", "Debian 12 기본·보안 저장소의 패키지라면 영향 없음(수정 버전 2:21.1.7-3+deb12u3, 2:21.1.7-3+deb12u4)"))
        self.assertIn("2:21.1.7-3+deb12u4 (Debian 12 xorg-server, DSA-5576-2)", self.text(XORG.format(3)))
        self.assertIn("DSA-5460-1 [CVE가 적히지 않은 권고] 영향(Debian)", self.text("pkg:deb/debian/curl@7.88.1-10?distro=debian-12"))
        self.assertIn("CVE-2026-2002 알 수 없음: Debian: 수정 버전 없음(미해결 또는 검토 중)", self.text("pkg:deb/debian/apt@2.6.1?distro=debian-12"))
        found = self.judge("pkg:apk/alpine/avahi@0.8-r1?distro=alpine-3.22.1")
        self.assertEqual({key: (x["result"], x["only_if"]) for key, x in found.items()}, {
            "CVE-2026-2001": ("affected", None), "CVE-2026-2002": ("unknown", "Alpine 3.22 저장소의 패키지라면 영향 없음")})
        for release in ("debian-sid", "alpine-edge"):
            text = self.text(f"pkg:deb/debian/apt@2.6.1?distro={release}")
            self.assertIn("배포판을 알 수 없음", text)
            self.assertIn("주장 없음", text)

    def test_old_data_hides_not_affected(self):
        build = self.open(NOW + timedelta(days=400))
        self.assertTrue(build.old)
        self.assertIn("CVE-2026-13149 자료 오래됨", self.text(f"{BRACE}@2.1.7", build))
        for old, stale in ((True, []), (False, ["debian"])):
            build.old, build.stale = old, stale
            self.assertIn("CVE-2026-2001 알 수 없음: 자료 오래됨", self.text(XORG.format(4), build))
        self.assertEqual(self.judge(f"{LOG4J}@2.10.0", build)["CVE-2021-44228"]["result"], "affected")
        self.assertIn("주의: 오래된 출처", "\n".join(kq.header(build)))
        self.assertIn("시계 이상", "\n".join(kq.header(self.open(NOW - timedelta(days=400)))))

    def test_informational_advisory_gives_no_verdict(self):
        found = self.judge("pkg:cargo/rust-crypto@0.2.36")["RUSTSEC-2016-0005"]
        self.assertEqual((found["result"], found["units"], len(found["informational"])), (None, [], 1))
        self.assertIn("RUSTSEC-2016-0005 알림만 있음", self.text("pkg:cargo/rust-crypto@0.2.36"))

    def test_cve_shows_every_source(self):
        code, text, _ = self.run_main("cve-2021-44228")
        self.assertEqual(code, 0)
        for part in ("해시 확인됨, 서명은 확인하지 않음", "제목: Apache Log4j2 JNDI", "다른 ID: GHSA-jfh8-c2jp-5v3q", "CVSS 3.1 10.0 HIGH", "KEV) 등재 2021-12-10",
                     "CWE-502 — CNA", "해석 못 함, 원문", "2.15.0 (GitHub)", "cpe:2.3:a:apache:log4j (Apache Log4j): 2.15.0 이상 (KISA) [이름을 규칙으로 이음]",
                     "2026-01-02 KISA-B0000133-1", "점수가 출처마다 다름: CNA 10.0, NVD 9.7"):
            self.assertIn(part, text)
        self.assertEqual(text.count("https://example.com/both (exploit, patch) — CNA"), 2)      # 패치이면서 공격 코드인 링크
        text = self.run_main("CVE-2026-1002")[1]
        self.assertIn("철회되지 않은 자료에서 이 취약점의 제품 상태를 찾지 못함(영향 없음이라는 뜻이 아님)", text)
        self.assertIn("어느 CVE의 것인지 적히지 않은 영향 버전 1건은 공지 번호로 조회", text)
        self.assertIn("대신 쓸 ID: CVE-2021-44228(CVE Program)", self.run_main("CVE-2026-1002")[1])

    def test_notice_without_a_cve(self):
        text = self.run_main("KISA-B0000133-2")[1]
        for part in ("제목: 한컴오피스 보안 업데이트 권고", "번호가 적히지 않은 취약점들", "한컴오피스 2022 (이름만 있음): 12.0.0.2 (KISA)",
                     "첨부 1개 있음, 원문에서 확인", "받지 못한 첨부나 이미지, 원문에서 확인: a.pdf"):
            self.assertIn(part, text)

    def test_versions_of_a_notice_that_only_mentions_the_cve(self):
        """어느 CVE의 것인지 적히지 않은 해결 버전은 판정과 섞지 않지만, 있다는 것은 말한다."""
        text = self.run_main("CVE-2026-13149")[1]
        self.assertIn("KISA 공지에서 언급, 어느 CVE의 것인지 적히지 않은 해결 버전 2건은 공지 번호로 조회", text)
        self.assertIn("해결 버전 2건은 공지 번호로 조회", self.text(f"{BRACE}@2.1.7"))
        text = self.run_main("KISA-B0000302-4")[1]              # 제품 칸이 없으면 옆 칸으로 구분한다
        for part in ("서버", "단말"):
            self.assertIn(f"원문에 제품 표기 없음; 구분: {part}: 3.1 (KISA)", text)

    def test_no_fixed_version_is_said_only_when_there_is_none(self):
        """GitHub 진술을 빼면 언급한 공지에만 해결 버전이 있다."""
        for change, said in (("DELETE FROM claim WHERE predicate = 'fixed_in' AND asserter = 'github'", False),
                             ("DELETE FROM claim WHERE predicate = 'fixed_in'", True),
                             ("UPDATE record SET state = 'withdrawn' WHERE source_id = 'ghsa'; DELETE FROM claim WHERE asserter = 'kisa'", False)):    # 철회된 레코드의 것은 아래에 나온다
            build = self.open(folder=self.copy(change))
            text = "\n".join(kq.show_id(build, kq.by_id(build, "CVE-2026-13149")))
            self.assertEqual("해결 버전으로 읽은 값이 없음, KISA 공지 원문에서 확인" in text, said)
            self.assertNotIn("적은 출처 없음", text)                          # 공지 본문에는 있을 수 있다

    def test_names_in_a_notice_with_versions_elsewhere(self):
        self.assertNotIn("읽은 칸이 없음", self.run_main("V P")[1])       # 그 공지의 버전은 CVE 쪽에 적혀 있다
        self.assertIn("이 이름에 영향·해결 버전으로 읽은 칸이 없음(영향 없음이라는 뜻이 아님), 원문에서 확인", self.run_main("이름만 있는 제품")[1])
        for text, marked in (("DSA-5576", True), ("KISA-1", True), ("go-ethereum", False)):
            self.assertEqual("(번호의 형식이 아님)" in self.run_main(text)[1], marked)
        build = self.open(folder=self.copy("DELETE FROM named_product"))        # 식별자가 있는 제품 하나로 정해지면 내용까지 나온다
        text = "\n".join(kq.show_name(build, kq.by_name(build, "brace-expansion") | {"input": "x"}))
        self.assertIn("KISA 공지에서 언급, 어느 CVE의 것인지 적히지 않은 해결 버전 2건은", text)

    def test_withdrawn_marks_in_a_package(self):
        build = self.open(folder=self.copy("UPDATE record SET state = 'withdrawn' WHERE id = 'rustsec:RUSTSEC-2016-0005'"))
        text = self.text("pkg:cargo/rust-crypto@0.2.36", build)
        self.assertIn("RUSTSEC-2016-0005 철회된 알림만 있음", text)
        self.assertIn("rustsec:RUSTSEC-2016-0005 [철회됨]", text)
        build = self.open(folder=self.copy("""INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value) SELECT (SELECT max(n) + 1 FROM claim), entity, 'withdrawn', NULL,
            (SELECT n FROM record WHERE id = 'cvelist:CVE-2026-2001'), '[""]', 'cve-program', 'verbatim', '{"at":null,"reason":null}'
            FROM identifier WHERE value = 'CVE-2026-2001'"""))
        self.assertIn("철회됨: CVE Program cvelist:CVE-2026-2001", self.text("pkg:apk/alpine/avahi@0.8-r1?distro=alpine-3.22", build))

    def test_a_withdrawn_advisory_does_not_withdraw_the_cve(self):
        build = self.open(folder=self.copy("""INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value) SELECT (SELECT max(n) + 1 FROM claim), entity, 'withdrawn', NULL,
            (SELECT n FROM record WHERE id LIKE 'ghsa:GHSA-jfh8%'), '["/withdrawn"]', 'github', 'verbatim', '{"at":"2026-01-01","reason":null}'
            FROM identifier WHERE value = 'CVE-2021-44228'"""))
        text = "\n".join(kq.show_id(build, kq.by_id(build, "CVE-2021-44228")))
        self.assertIn("GitHub의 GHSA-jfh8-c2jp-5v3q 기록만 철회됨(CVE-2021-44228의 철회는 아님): 2026-01-01, 이유 적히지 않음", text)
        self.assertNotIn("철회됨 CVE-2021-44228", text)

    def test_kisa_versions_of_a_notice_on_several_cves_say_so(self):
        log4j, notice = "(SELECT entity FROM identifier WHERE value = 'CVE-2021-44228')", "(SELECT n FROM entity WHERE id = 'adv:KISA-B0000133-1')"
        moved = f"UPDATE claim SET subject = {notice} WHERE predicate = 'fixed_in' AND asserter = 'kisa' AND subject = {log4j};"
        line = "2.15.0 이상 (KISA) [이름을 규칙으로 이음]"
        shown = lambda build, ident: "\n".join(kq.show_id(build, kq.by_id(build, ident)))
        several = self.open(folder=self.copy(moved))
        for text in (shown(several, "CVE-2021-44228"), self.text(f"{LOG4J}@2.10.0", several)):
            self.assertIn(f"{line} [KISA-B0000133-1 공지에 어느 CVE의 것인지 적히지 않음]\n", text)
        alone = self.open(folder=self.copy(moved + f"DELETE FROM claim WHERE predicate = 'describes' AND subject = {notice} AND object != {log4j};"))
        self.assertIn(f"{line}, KISA-B0000133-1\n", shown(alone, "CVE-2021-44228"))     # CVE 하나만 다룬 공지의 값은 그 CVE의 것이다
        self.assertNotIn("어느 CVE의 것인지 적히지 않음]", self.text(f"{LOG4J}@2.10.0", alone))
        self.assertIn(f"{line}, CVE-2021-44228\n", shown(self.build, "KISA-B0000133-1"))      # KISA가 CVE를 적은 값은 공지 번호로 찾아도 그 CVE의 것이다

    def test_an_old_build_does_not_repeat_the_builders_verdicts(self):
        lines = lambda build: [line for line in kq.show_id(build, kq.by_id(build, "GHSA-6666-6666-6666")) if "판정 충돌" in line]
        self.assertTrue(any("영향 없음" in line for line in lines(self.build)))
        old = lines(self.open(NOW + timedelta(days=40)))
        self.assertTrue(old and not any("영향" in line for line in old), old)
        text = self.text("pkg:golang/example.com/x/v2@v2.2.5", self.open(NOW + timedelta(days=40)))
        self.assertIn("Go 자료 오래됨: ", text)
        self.assertNotIn("Go 영향 없음", text)
        unit = {"asserter": "cna:a", "result": "affected", "mixed": ["affected", "unaffected"]}
        for old, want in ((False, "영향(CNA); CNA 원소 간 불일치(영향 / 영향 없음)"), (True, "영향(CNA); CNA 원소 간 불일치")):
            self.assertEqual(kq.headline({"result": "affected", "units": [unit], "old": old}), want)

    def test_platforms_are_part_of_the_condition(self):
        change = f"""UPDATE claim SET value = json_set(value, '$.platforms', json('["Linux"]'), '$.closureAllowed', json('false'))
            WHERE object = (SELECT n FROM entity WHERE id = 'purl:{BRACE}') AND predicate = 'product_status' AND n < 900000"""
        build = self.open(folder=self.copy(change))
        self.assertIn('조건에 해당하면 영향(GitHub): {"platforms": ["Linux"]}', self.text(f"{BRACE}@2.1.0", build))
        copy = f"""INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value)
            SELECT 900000 + n, subject, predicate, object, record, '["/x"]', asserter, derivation,
            json_set(value, '$.platforms', json('["Windows"]'), '$.intervals[1].upper', '0.0.1')
            FROM claim WHERE object = (SELECT n FROM entity WHERE id = 'purl:{BRACE}') AND predicate = 'product_status';"""
        text = self.text(f"{BRACE}@2.1.0", self.open(folder=self.copy(copy + change)))
        self.assertIn('{"platforms": ["Linux"]}', text)
        self.assertNotIn('"platforms": ["Windows"]', text)              # 이 버전이 들지 않은 범위의 조건은 말하지 않는다

    def test_unknown_predicate_is_not_ignored(self):
        build = self.open(folder=self.copy(f"""INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value) SELECT (SELECT max(n) + 1 FROM claim), entity, 'affects',
            (SELECT n FROM entity WHERE id = 'purl:{BRACE}'), 1, '[""]', 'vendor:x', 'verbatim', '{{}}' FROM identifier WHERE value = 'CVE-2026-13149'"""))
        self.assertIn("CVE-2026-13149 알 수 없음: 이 버전에서 해석하지 못하는 자료 1건", self.text(f"{BRACE}@2.1.7", build))
        text = self.text(f"{BRACE}@2.1.0", build)
        self.assertIn("CVE-2026-13149 영향(GitHub)", text)
        self.assertIn("      이 버전에서 해석하지 못하는 자료 1건", text)
        build = self.open(folder=self.copy(f"""UPDATE claim SET predicate = 'affects' WHERE predicate = 'product_status'
            AND object = (SELECT n FROM entity WHERE id = 'purl:{BRACE}')"""))
        self.assertIn("CVE-2026-13149 판정하지 못함", self.text(f"{BRACE}@2.1.0", build))

    def test_names(self):
        text = self.run_main("한컴")[1]
        self.assertIn("이름만 있음 1개\n    한컴오피스 2022 (레코드 1건)", text)
        text = self.run_main("한컴오피스 2022")[1]      # 완전히 같은 것이 하나뿐이면 내용까지
        self.assertIn("12.0.0.2 (KISA)", text)
        self.assertIn("공지 2026-01-02 KISA-B0000133-2", text)
        found = kq.by_name(self.build, "apache log4j")  # 규칙으로 이어진 이름은 두 조회에 모두 나오므로 목록만
        self.assertEqual(([x["name"] for x in found["linked"]], [x["name"] for x in found["named"]], found["subjects"]),
                         (["apache log4j"], ["apache log4j", "apache log4j2"], None))

    def test_one_of_the_names_can_be_picked(self):
        """이름이 여럿이라 목록만 나올 때 화면은 이름과 공급자로 하나를 고른다."""
        rows = kq.by_name(self.build, "log4j")["named"]
        self.assertGreater(len(rows), 1)
        for row in rows:
            found = kq.by_name(self.build, row["name"], row["vendor"])
            self.assertEqual([found["exact"][key] for key in ("name", "vendor", "records")], [row[key] for key in ("name", "vendor", "records")])
            self.assertEqual(found["total"], len(found["subjects"]))
            for subject in found["subjects"]:                                                     # 공지는 그 취약점의 것 모두(명세서 9.1절)
                self.assertEqual(list(subject["notices"]), list(kq.notices(kq.by_id(self.build, subject["id"])["claims"])))
            self.assertIn("KISA-B0000133-1", found["subjects"][0]["notices"])
        self.assertIsNone(kq.by_name(self.build, rows[0]["name"], "없는 공급자")["subjects"])
        self.assertEqual(len(kq.by_name(self.build, "log4j", limit=1)["named"]), 1)

    def test_a_part_of_the_vulnerabilities_can_be_read(self):
        for found in (kq.by_package(self.build, f"{LOG4J}@2.14.1", pick=lambda numbers: []), kq.by_product(self.build, "cpe:2.3:a:apache:log4j", pick=lambda numbers: numbers[1:]),
                      kq.by_name(self.build, "한컴오피스 2022", pick=lambda numbers: [])):
            self.assertEqual((found["total"], found.get("vulnerabilities", found.get("subjects"))), (1, []))

    def test_notices_are_found_by_title(self):
        """CVE도 제품 표도 없는 공지가 "이 자료에 없음"이 되면 안 된다."""
        build = self.open(folder=self.copy("DELETE FROM named_product; DELETE FROM name_index;"))
        for text in ("한컴오피스", "한컴 오피스 보안"):
            found = kq.find(build, text)
            self.assertEqual((found["found"], found["linked"], found["named"], list(found["notices"])), (True, [], [], ["KISA-B0000133-2"]))
        self.assertIn("KISA 공지 1건\n    2026-01-02 KISA-B0000133-2 한컴오피스 보안 업데이트 권고 http", "\n".join(kq.show_name(build, found)))
        self.assertEqual(self.run_main("한컴 오피스 보안")[0], 0)
        for text in ("2022", "한컴 오피스2022"):                                                  # 제목에는 없고 제품 표에만 있는 글자
            self.assertEqual(list(kq.by_name(self.build, text)["notices"]), ["KISA-B0000133-2"])
        table, = kq.by_name(self.build, "단말")["notices"]                                         # 제품 이름으로 읽지 않은 열(구분)에만 있는 글자
        self.assertIn(table, kq.naming(self.build, {"단말"}))
        place = self.open(folder=self.copy("UPDATE claim SET value = replace(value, '구분', '동작환경')"))
        self.assertIn(table, kq.by_name(place, "단말")["notices"])
        self.assertFalse(kq.naming(place, {"단말"}))                                                # 제품이 도는 곳은 제품의 이름이 아니다
        self.assertNotIn("fixed", found["notices"]["KISA-B0000133-2"])                              # 세지 않은 칸 수를 0으로 적지 않는다
        self.assertFalse(kq.by_name(self.build, "없는이름")["notices"])

    def test_quarantined_record_makes_it_unknown(self):
        change = """INSERT INTO issue SELECT 1 + (SELECT max(n) FROM issue), 'quarantined', entity, '', '{"record_id": "x", "reason": "y"}'
                    FROM identifier WHERE value = 'CVE-2026-13149'"""
        build = self.open(folder=self.copy(change))
        self.assertIn("CVE-2026-13149 알 수 없음: 격리된 레코드 있음(1건)", self.text(f"{BRACE}@2.1.7", build))
        text = self.text(XORG.format(4), self.open(folder=self.copy(change.replace("13149", "2001"))))
        self.assertIn("CVE-2026-2001 알 수 없음: Debian: Debian 12 기본·보안 저장소의 것인지 확인하지 못함; 격리된 레코드 있음(1건)", text)
        self.assertIn("CVE-2026-13149 영향(GitHub)", self.text(f"{BRACE}@2.1.0", build))

    def test_control_characters_never_reach_the_terminal(self):
        _, text, _ = self.run_main("CVE-2026-13149")
        self.assertIn(r"제목: brace \x1b[31m\u202e", text)
        self.assertEqual(kq.safe("모든\xa0OS\n둘째 줄"), "모든 OS 둘째 줄")
        self.assertTrue(all(c.isprintable() or c == "\n" for c in text))
        _, text, _ = self.run_main("CVE-2026-13149", "--json")
        self.assertTrue(text.isascii())

    def test_json_has_the_place_in_the_original(self):
        data = json.loads(self.run_main("CVE-2021-44228", f"{LOG4J}@2.10.0", "log4j", "--json")[1])
        self.assertEqual((data["build"]["signature_checked"], len(data["results"])), (False, 3))
        claim = next(x for x in data["results"][0]["claims"] if x["asserter"] == "nist-nvd" and x["predicate"] == "product_status")
        self.assertEqual((claim["record_id"], claim["logical_path"], claim["record_locator"], claim["locator"]), (
            "nvd:CVE-2021-44228", "nvd-2026.json.gz", ["/vulnerabilities/0/cve"], ["/configurations/0/nodes/0/cpeMatch/0"]))
        self.assertTrue(self.mini.store.object(claim["sha256"]).is_file())

    def test_conditions_are_shown_with_their_original(self):
        claims = [x for x in kq.by_id(self.build, "CVE-2021-44228")["claims"] if x["object"] == "cpe:2.3:a:siemens:tool"]
        self.assertEqual(self.build.condition(claims[0])["operator"], "AND")

    def test_long_lists_say_how_much_was_left_out(self):
        self.assertEqual(kq.cut(["a", "a", "b", "c"], 2), ["a", "b", "… 1건 줄임(--json으로 모두 보기)"])
        self.assertEqual(kq.cut("ab", 2), ["a", "b"])


class TableQueryTest(Base):
    """대응표가 있는 빌드의 조회."""
    table = TABLE

    def setUp(self):
        self.build = kq.Build(self.folder, NOW)
        self.addCleanup(self.build.close)

    def show(self, text):
        return "\n".join(kq.show_name(self.build, kq.find(self.build, text)))

    def test_one_name_gathers_every_source(self):
        for text in ("로그포제이", "log4j", "Apache Log4j"):         # 대응표의 이름, CPE의 이름, KISA의 이름
            found = kq.find(self.build, text)
            self.assertEqual(found["product"], {"id": "product:log4j", "name": "로그포제이", "reviewed": True, "record_id": "curation:log4j",
                                            "names": ["apache log4j", "apache log4j2", "log4j", "로그포제이"], "ids": ["cpe:2.3:a:apache:log4j"]})
            self.assertEqual([(x["id"], {claim["asserter"][:4] for claim in x["claims"]}) for x in found["subjects"]], [("CVE-2021-44228", {"nist", "cna:", "kisa"})])
        text = self.show("log4j")
        self.assertIn("대응표에 있는 제품 1개\n    product:log4j ← ", text)
        self.assertIn("로그포제이(product:log4j)의 자료: KODA 대응표로 모음, 사람이 검토함. 같은 제품으로 본 식별자 cpe:2.3:a:apache:log4j", text)
        self.assertIn("product:log4j (Apache Log4j): 2.15.0 이상 (KISA) [이름을 대응표로 이음]", text)

    def test_notice_whose_table_names_no_product(self):
        text = self.show("서버 제품")
        self.assertIn("사람이 검토하기 전", text)
        self.assertIn("원문에 제품 표기 없음; 구분: 서버: 3.1 (KISA)", text)       # 이어지지 않은 칸도 함께 보인다
        self.assertIn("product:server (서버 제품): 버전 표기 없음 — KODA 대응표", text)
        self.assertIn("KISA-B0000302-4", text)
        self.assertEqual([x["id"] for x in kq.find(self.build, "서버 제품")["subjects"]], ["CVE-2026-2001", "KISA-B0000302-4"])

    def test_product_ids(self):
        self.assertEqual(kq.classify(self.build, "CPE:2.3:a:Apache:log4j"), ("product", "cpe:2.3:a:apache:log4j"))
        for product in ("product:log4j", "cpe:2.3:a:apache:log4j"):                             # 어느 쪽으로 찾아도 같은 취약점
            self.assertEqual(kq.subjects_of(self.build, product), ["CVE-2021-44228"])
            text = "\n".join(kq.show_product(self.build, kq.find(self.build, product)))
            self.assertIn(f"{product} — 제품으로 찾음: {product}\n", text)
            self.assertIn("  로그포제이(product:log4j)의 자료: KODA 대응표로 모음, 사람이 검토함", text)
            self.assertNotIn("이름만 같은 제품", text)                                          # 대응표가 이름만 적힌 진술까지 이었다
            self.assertIn("2.15.0 미만", text)
        found = kq.find(self.build, "cpe:2.3:a:v:p:1.0\\:x:*:*:*:*:*:*:*")                      # 대응표에 없는 제품, CPE 이름 전체
        self.assertEqual((found["product_id"], found["version_ignored"], "product" in found, [x["id"] for x in found["subjects"]]),
                         ("cpe:2.3:a:v:p", True, False, ["CVE-2026-2002"]))
        lines = list(kq.show_product(self.build, found))
        self.assertIn("버전은 보지 않음", lines[0])
        self.assertEqual((found["same_name_records"], list(found["notices"])), (3, ["KISA-B0000133-1"]))       # 이름을 "p"나 "V P"로 적은 레코드
        self.assertIn("  이름만 같은 제품이 나오는 레코드 3건. 아래 취약점에 들어 있지 않을 수 있어 이름으로도 찾아야 함", lines)
        self.assertTrue(any("KISA-B0000133-1 Apache 제품 보안 업데이트" in line for line in lines))
        for missing in ("product:none", "cpe:2.3:a:none:none", "cpe:2.3:a:none:pache_log4j"):                  # 낱말의 가운데는 보지 않는다
            found = kq.find(self.build, missing)
            self.assertEqual((found["found"], found["notices"]), (False, {}))
            self.assertIn("  이 제품 ID는 이 자료에 없음(영향 없음이라는 뜻이 아님)", list(kq.show_product(self.build, found)))
        found = kq.find(self.build, "cpe:2.3:a:apache:apache_log4j")                                           # ID는 없지만 이름이 공지에 있다
        self.assertEqual((found["found"], found["subjects"], list(found["notices"])), (False, None, ["KISA-B0000133-1"]))

    def test_packages_do_not_change(self):
        found = {x["id"]: x for x in kq.by_package(self.build, f"{LOG4J}@2.14.0")["vulnerabilities"]}["CVE-2021-44228"]
        self.assertEqual((found["result"], {unit["asserter"] for unit in found["units"]}), ("affected", {"github"}))
        self.assertIn(("kisa", "product:log4j"), found["unused"])


class TangledTableQueryTest(Base):
    table, prepare = TANGLED, staticmethod(tangled)

    def setUp(self):
        self.build = kq.Build(self.folder, NOW)
        self.addCleanup(self.build.close)

    def test_the_table_does_not_say_that_no_fix_exists(self):
        """대응표가 번호로 이은 공지: 해결 버전이 본문에 있을 수 있으므로 "적은 출처 없음"이라고 하지 않는다."""
        text = "\n".join(kq.show_id(self.build, kq.find(self.build, "KISA-B0000302-12")))
        self.assertIn("product:log4j (로그포제이): 버전 표기 없음 — KODA 대응표", text)
        self.assertNotIn("해결 버전", text)
        self.assertIn("해결 버전을 적은 출처 없음", "\n".join(kq.show_id(self.build, kq.find(self.build, "CVE-2026-3004"))))      # 여기는 CNA와 NVD가 말했다

    def test_everything_the_original_says_is_shown(self):
        found = kq.find(self.build, "Apache Log4j2")            # 같은 이름의 CPE가 따로 있어도 대응표의 제품을 보인다
        self.assertEqual(found["exact"]["entity_id"], "product:log4j")
        self.assertEqual([x["id"] for x in found["subjects"]],
                         ["CVE-2021-44228", "CVE-2026-3004", *(f"KISA-B0000302-{n}" for n in (10, 12, 16, 17))])
        for name in ("Apache Log4j2", "product:log4j"):         # 이 제품의 다른 이름이 제목에만 있는 공지도
            self.assertIn("KISA-B0000302-14", kq.find(self.build, name)["notices"])
        self.assertNotIn("same_name_records", kq.find(self.build, "product:log4j"))
        text = "\n".join(kq.show_name(self.build, found))
        self.assertIn("cpe:2.3:a:other:apache_log4j2: 3.0 미만 영향 — NVD", text)              # 번호로 이은 CVE는 다른 제품의 진술도 보인다
        self.assertIn("공지 2026-01-02 KISA-B0000302-12 본문만 있는 공지", text)
        self.assertEqual(text.count("영향·해결 버전으로 읽은 칸이 없음"), 1)                       # 공지 12

    def test_kisa_lines_are_never_cut(self):
        claims = [({"asserter": who}, f"{who} {n}") for who, count in (("kisa", 30), ("nist-nvd", 25)) for n in range(count)]
        lines = kq.cut_but_kisa(claims)
        self.assertEqual((len(lines), sum(x.startswith("kisa ") for x in lines), lines[20]), (51, 30, "… 5건 줄임(--json으로 모두 보기)"))

        def text(show, name):
            return "\n".join(show(self.build, kq.find(self.build, name)))
        for show, name in ((kq.show_id, "KISA-B0000302-17"), (kq.show_product, "product:log4j"), (kq.show_name, "Apache Log4j2")):
            self.assertEqual([n for n in range(25) if f"3.{n} 이하" not in text(show, name)], [], name)
        gone = text(kq.show_id, "KISA-B0000302-19")
        self.assertIn("철회되거나 삭제된 레코드", gone)
        self.assertEqual([n for n in range(25) if f"4.{n} 이하" not in gone], [])
        package = text(kq.show_package, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
        self.assertEqual([n for n in range(8) if f"이름이 같은 진술: KISA log4j-core (이름만 있음) 2.{n} 이하" not in package], [])

    def test_a_notice_may_state_the_fix_in_its_text(self):
        """해결 버전 칸을 읽지 못한 공지에서 "적은 출처 없음"이라고 하면 틀릴 수 있다."""
        text = "\n".join(kq.show_id(self.build, kq.find(self.build, "KISA-B0000302-17")))
        self.assertIn("해결 버전으로 읽은 값이 없음, KISA 공지 원문에서 확인", text)
        self.assertNotIn("적은 출처 없음", text)


class SummaryTest(unittest.TestCase):
    """설계서 10.5절의 규칙을 하나씩."""

    def claim(self, upper, record="ghsa:1", closure="unaffected", target="purl:pkg:npm/a", **more):
        SummaryTest.n = getattr(SummaryTest, "n", 0) + 1
        interval = {"kind": "range", "parseStatus": "ok", "scheme": "npm", "start": None, "startInclusive": None, "upper": upper, "upperKind": "fixed",
                    "status": "affected", "from": "", "raw": {}}
        return {"via": "self", "n": self.n, "subject": "vuln:CVE-2026-1000", "predicate": "product_status", "object": target, "asserter": "github",
                "record_id": record, "derivation": "verbatim", "state": "active", "value": {
                    "unit": record, "product": None, "scheme": "npm", "closure": closure, "closureAllowed": True, "intervals": [interval]}} | more

    def summary(self, *claims, issues=(), purl="pkg:npm/a@1.5.0"):
        return kq.summarize(claims, issues, kv.component(purl))

    def test_only_conditions_that_apply_are_shown(self):
        value = self.claim("2.0.0")["value"]
        met, unmet = (self.claim("0", value=value | {"platforms": [name], "intervals": [value["intervals"][0] | {"upper": upper}]})
                      for name, upper in (("Windows", "2.0.0"), ("Linux", "1.0.0")))
        unit, = self.summary(met, unmet)["units"]
        self.assertEqual((unit["result"], unit["conditional"], [claim["value"]["platforms"] for claim in unit["if_met"]]), ("not_evaluable", True, [["Windows"]]))

    def test_result(self):
        affected, unaffected, unknown = self.claim("2.0.0"), self.claim("1.0.0", "ghsa:2"), self.claim("1.0.0", "ghsa:3", "unknown")
        for claims, want in (((affected, unaffected, unknown), "affected"), ((unaffected,), "unaffected"), ((unaffected, unknown), "unknown"),
                             ((unknown,), "unknown"), ((), None)):
            self.assertEqual(self.summary(*claims)["result"], want)
        self.assertEqual(self.summary(unaffected, issues=[{"kind": "quarantined"}])["result"], "unknown")

    def test_what_is_not_used(self):
        base = self.claim("1.0.0")
        for more in ({"via": "mentions"}, {"derivation": "parsed:KISA-GRID+KISA-PRODUCT"}, {"state": "withdrawn"}, {"object": "purl:pkg:npm/b"}):
            self.assertEqual(self.summary(base, self.claim("2.0.0", "ghsa:2", **more))["result"], "unaffected", more)

    def test_claims_of_one_unit_are_one_statement(self):
        unit, = self.summary(self.claim("1.0.0"), self.claim("2.0.0"))["units"]
        self.assertEqual((unit["result"], len(unit["claims"])), ("affected", 2))

    def test_quarantine_hides_the_distribution_hint(self):
        def hint(*issues):
            claim = self.claim("1.0-1", target="purl:pkg:deb/debian/a?arch=source&distro=debian-12", asserter="debian")
            claim["value"]["scheme"] = claim["value"]["intervals"][0]["scheme"] = "deb"
            return self.summary(claim, *more, issues=issues, purl="pkg:deb/debian/a@1.0-2?distro=debian-12")["only_if"]
        more = []
        self.assertIn("패키지라면", hint())
        more = [self.claim("1", predicate="affects", asserter="vendor:x")]      # 해석하지 못하는 진술이 있어도 말하지 않는다
        self.assertIsNone(hint())
        more = []
        self.assertIsNone(hint({"kind": "quarantined"}))

    def test_ranges_in_words(self):
        value = self.claim("2.0")["value"] | {"closureAllowed": False}
        value["intervals"][0] |= {"start": "1.0", "startInclusive": False, "upperKind": "lessThanOrEqual"}
        self.assertEqual(kq.range_text(value), "1.0 초과 2.0 이하 영향; 그 밖은 영향 없음(판정에 쓰지 않음)")
        value["intervals"] = [{"parseStatus": "skipped_git", "status": x} for x in ("affected", "unaffected", "affected")] + [
            {"parseStatus": "skipped_git", "status": "affected", "changes": [{"at": "abc", "status": "unaffected"}]}]
        self.assertEqual(kq.range_text(value), "커밋 범위 2개 영향; 커밋 범위 1개 영향(중간에 상태가 바뀜); 커밋 범위 1개 영향 없음; 그 밖은 영향 없음(판정에 쓰지 않음)")

    def test_long_ranges_and_unread_versions(self):
        value = self.claim("2.0")["value"] | {"closureAllowed": False, "closure": "unknown"}
        value["intervals"] = [value["intervals"][0] | {"parseStatus": "version_syntax"}] * 22
        self.assertTrue(kq.range_text(value).endswith("… 구간 2개 줄임"))
        self.assertEqual(kq.range_text(value, None).count("해석 못 함"), 22)
        unit = {"asserter": "github", "reasons": ["version_syntax, 다른 버전 체계"], "result": "not_evaluable"}
        self.assertEqual(kq.reasons_of({"units": [unit], "quarantined": 0, "strange": []}), ["GitHub: 버전 표기가 그 체계에 맞지 않음, 다른 버전 체계"])

    def test_things_not_read_are_said_in_words(self):
        issue = {"subject": "adv:KISA-B0000133-1", "kind": "lint", "detail": {
            "claims": [], "rule": "KISA-TABLE", "message": "머리글이 두 줄", "record_id": "kisa:B0000133/1", "locator": ["content_html/table[4]"]}}
        self.assertEqual(kq.issue_text(issue, "CVE-2026-1"),
                         "KISA-B0000133-1: 표를 해석하지 못함, 원문 확인: 머리글이 두 줄 (kisa:B0000133/1 content_html/table[4])")
        line, = kq.notice_lines({"KISA-B0000133-1": {"title": "t", "posted": "2026-01-02", "url": "u", "attachments": [], "via": "self", "state": "active",
                                                     "affected": 0, "fixed": 0, "images": [{"status": "stored"}, {"status": "unavailable"}]}})
        self.assertTrue(line.endswith("[이미지 1개를 받지 못함, 원문에서 확인]"))


class LooseNameTest(unittest.TestCase):
    def test_component_names(self):
        for purl, want in {"pkg:golang/github.com/containerd/containerd/v2@1": {"containerd", "github-com-containerd-containerd-v2",
                                                                                  "github-com-containerd-containerd"},
                           "pkg:maven/org.x/y_z@1": {"y-z", "org-x-y-z"}, "pkg:npm/%40a/b@1": {"b", "@a-b"}}.items():
            self.assertEqual(kq.component_names(kv.component(purl)), want)
        claim = {"object": r"cpe:2.3:a:v:p\:q_r", "value": {"product": {"name": "Apache  Airflow", "packageName": "org.x:y"}}}
        self.assertEqual(kq.statement_names(claim), {"p-q-r", "apache-airflow", "org-x-y"})


if __name__ == "__main__":
    unittest.main()
