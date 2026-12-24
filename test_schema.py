"""명세서의 조회식이 schema/knowledge.sql에서 그대로 돌고 약속한 행을 내는지 확인한다."""
import json
import re
import sqlite3
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SPEC = (HERE / "vulnerability-data-spec-ko.md").read_text(encoding="utf-8")
CVE, NOTICE, GHSA = "vuln:CVE-2024-0001", "adv:KISA-B0000133-1", "purl:pkg:npm/a"


def query(marker):
    """명세서에서 marker가 들어 있는 sql 블록 하나."""
    found = [q for q in re.findall(r"```sql\n(.*?)```", SPEC, re.DOTALL) if marker in q]
    assert len(found) == 1, (marker, len(found))
    return found[0]


class SpecQueries(unittest.TestCase):
    def setUp(self):
        db = self.db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript("PRAGMA foreign_keys = ON;" + (HERE / "schema/knowledge.sql").read_text(encoding="utf-8"))
        for source in ("nvd", "ghsa", "kisa", "go"):
            db.execute("INSERT INTO source VALUES (?, '-', '-', '-', '-', '-', '-')", (source,))
            db.execute("INSERT INTO source_file(sha256, source_id, logical_path, size) VALUES (?, ?, ?, 1)",
                       (source.ljust(64, "0"), source, source + "/file"))
        for record, state in (("nvd:CVE-2024-0001", "active"), ("ghsa:GHSA-2222-2222-2222", "active"),
                              ("kisa:B0000133/1", "active"), ("go:GO-2024-0001", "withdrawn")):
            source = record.split(":")[0]
            db.execute("INSERT INTO record(id, source_id, file, locator, content_hash, state) SELECT ?, ?, n, '[\"record\"]', ?, ? "
                       "FROM source_file WHERE source_id = ?", (record, source, "0" * 64, state, source))
        for entity, kind, granularity in ((CVE, "vulnerability", "single"), (NOTICE, "advisory", None),
                                          (GHSA, "product", None), ("cpe:2.3:a:v:a", "product", None)):
            db.execute("INSERT INTO entity(id, kind, granularity) VALUES (?, ?, ?)", (entity, kind, granularity))
        for value, entity in (("CVE-2024-0001", CVE), ("GHSA-2222-2222-2222", CVE), ("KISA-B0000133-1", NOTICE)):
            db.execute("INSERT INTO identifier SELECT ?, n FROM entity WHERE id = ?", (value, entity))
        fixed = {"product": {"name": "제품 가", "vendor": "공급자"}, "version": None, "raw": "2.0 이상"}
        self.claim(NOTICE, "hasNotice", None, {"title": "공지"}, "kisa", "kisa:B0000133/1")
        self.claim(NOTICE, "describes", CVE, None, "kisa", "kisa:B0000133/1")
        self.claim(NOTICE, "mentions", CVE, None, "kisa", "kisa:B0000133/1")
        self.claim(CVE, "fixed_in", None, fixed, "kisa", "kisa:B0000133/1")
        self.claim(CVE, "fixed_in", GHSA, {"version": "1.2"}, "github", "ghsa:GHSA-2222-2222-2222")
        self.claim(CVE, "product_status", "cpe:2.3:a:v:a", {"condition": {"ref": "/configurations/0"}}, "nist-nvd", "nvd:CVE-2024-0001")
        db.execute("INSERT INTO condition SELECT n, '/configurations/0', '{\"operator\":\"AND\"}' FROM record WHERE source_id = 'nvd'")
        db.execute("INSERT INTO named_product SELECT '제품 가', '공급자', n FROM record WHERE source_id = 'kisa'")
        db.execute("INSERT INTO name_index SELECT 'a', n FROM entity WHERE kind = 'product'")
        db.execute("INSERT INTO name_fts SELECT 'log4j', n FROM entity WHERE id = ?", (GHSA,))
        for kind, subject in (("lint", NOTICE), ("quarantined", CVE)):
            db.execute("INSERT INTO issue(kind, subject, predicate, detail) SELECT ?, n, '', '{\"claims\":[]}' FROM entity WHERE id = ?", (kind, subject))

    def claim(self, subject, predicate, obj, value, asserter, record):
        self.db.execute(
            "INSERT INTO claim(subject, predicate, object, value, asserter, derivation, record, locator) SELECT "
            "(SELECT n FROM entity WHERE id = ?), ?, (SELECT n FROM entity WHERE id = ?), ?, ?, 'verbatim', n, '[\"claim\"]' FROM record WHERE id = ?",
            (subject, predicate, obj, None if value is None else json.dumps(value, ensure_ascii=False), asserter, record))

    def run_spec(self, marker, **args):
        return [dict(row) for row in self.db.execute(query(marker), args)]

    def test_cve_brings_every_source_and_the_notice(self):
        rows = self.run_spec("hit AS", id="CVE-2024-0001")
        self.assertEqual(6, len(rows))
        self.assertEqual({"self", "describes"}, {row["via"] for row in rows})  # describes가 mentions보다 앞선다
        self.assertEqual({CVE, NOTICE}, {row["subject"] for row in rows})
        self.assertTrue(all(row["record_id"] and row["sha256"] and row["logical_path"] for row in rows))

    def test_notice_brings_claims_about_its_cve(self):
        rows = self.run_spec("hit AS", id="KISA-B0000133-1")
        self.assertIn("2.0 이상", [json.loads(row["value"])["raw"] for row in rows if row["predicate"] == "fixed_in"])

    def test_condition_text_is_found_from_the_claim(self):
        row = next(row for row in self.run_spec("hit AS", id="CVE-2024-0001") if row["asserter"] == "nist-nvd")
        ref = json.loads(row["value"])["condition"]["ref"]
        self.assertEqual([{"content": '{"operator":"AND"}'}], self.run_spec("FROM condition", record_id=row["record_id"], ref=ref))

    def test_other_ids_and_issues(self):
        self.assertEqual(["CVE-2024-0001", "GHSA-2222-2222-2222"], [row["any_id"] for row in self.run_spec("AS any_id", id="CVE-2024-0001")])
        for ident in ("CVE-2024-0001", "KISA-B0000133-1"):  # 어느 쪽으로 찾아도 공지와 CVE의 이슈가 모두 나온다
            self.assertEqual({(NOTICE, "lint"), (CVE, "quarantined")}, {(row["subject"], row["kind"]) for row in self.run_spec("FROM issue", id=ident)})

    def test_names_with_and_without_an_identifier(self):
        self.assertEqual(["cpe:2.3:a:v:a", GHSA], [row["entity_id"] for row in self.run_spec("FROM name_index", key="a", limit=9)])
        found = self.run_spec("GROUP BY name_key", key="제품", limit=9)
        self.assertEqual([("제품 가", "공급자", 1)], [(row["name"], row["vendor"], row["total"]) for row in found])
        rows = self.run_spec("u.name_key = :name", name="제품 가", vendor="공급자")
        self.assertEqual([(NOTICE, "hasNotice", "kisa:B0000133/1"), (CVE, "fixed_in", "kisa:B0000133/1")], [(row["subject"], row["predicate"], row["record_id"]) for row in rows])

        self.assertEqual(1, self.db.execute("SELECT count(*) FROM name_fts WHERE name_fts MATCH '\"og4\"'").fetchone()[0])

    def test_claim_row_maps_every_column(self):
        self.claim(CVE, "fixed_in", GHSA, {"version": "9"}, "go-security", "go:GO-2024-0001")
        row = next(row for row in self.run_spec("hit AS", id="CVE-2024-0001") if row["asserter"] == "go-security")
        self.assertEqual({"via": "self", "n": 7, "subject": CVE, "predicate": "fixed_in", "object": GHSA, "value": '{"version": "9"}',
                          "asserter": "go-security", "derivation": "verbatim", "record_id": "go:GO-2024-0001", "locator": '["claim"]',
                          "record_locator": '["record"]', "state": "withdrawn", "sha256": "go".ljust(64, "0"), "logical_path": "go/file"}, row)

    def test_broken_rows_are_refused(self):
        for statement in ("INSERT INTO claim VALUES (99, 99, 'hasTag', NULL, NULL, 'x', 'verbatim', 1, '[]')",
                          "INSERT INTO claim VALUES (99, 1, 'hasTag', 99, NULL, 'x', 'verbatim', 1, '[]')",
                          "INSERT INTO claim VALUES (99, 1, 'hasTag', NULL, NULL, 'x', 'verbatim', 99, '[]')",
                          "INSERT INTO claim VALUES (99, 1, 'hasTag', NULL, '{', 'x', 'verbatim', 1, '[]')",
                          "INSERT INTO claim VALUES (99, 1, 'noSuch', NULL, NULL, 'x', 'verbatim', 1, '[]')",
                          "INSERT INTO claim VALUES (99, 1, 'hasTag', NULL, NULL, 'x', 'parsed:', 1, '[]')",
                          "INSERT INTO condition VALUES (99, '/a', '{}')", "INSERT INTO condition VALUES (1, '/a', '{')",
                          "INSERT INTO issue VALUES (99, 'lint', 99, '', '{}')", "INSERT INTO issue VALUES (99, 'lint', 1, '', '{')",
                          "INSERT INTO identifier VALUES ('X', 99)", "INSERT INTO identifier VALUES ('CVE-2024-0001', 1)",
                          "INSERT INTO name_index VALUES ('x', 99)", "INSERT INTO named_product VALUES ('x', '', 99)",
                          "INSERT INTO alias_assertion VALUES ('a', 'b', 'alias', 99)",
                          "INSERT INTO entity SELECT 99, id, kind, granularity, label FROM entity WHERE n = 1",
                          "INSERT INTO record SELECT 99, id, source_id, file, locator, content_hash, state, NULL, NULL, NULL FROM record WHERE n = 1",
                          "INSERT INTO source_file SELECT 99, sha256, source_id, logical_path, size FROM source_file WHERE n = 1"):
            with self.subTest(statement), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(statement)

    def test_product(self):
        self.assertEqual([{"subject": CVE}], self.run_spec("id = :product", product=GHSA))
        self.assertEqual([], self.run_spec("id = :product", product="purl:pkg:npm/none"))


if __name__ == "__main__":
    unittest.main()
