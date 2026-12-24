"""수집기 시험. python3 -m unittest -v  (네트워크를 쓰지 않는다)"""
import bz2
import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
import warnings
import zipfile
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from unittest import mock

import collect

CONFIG = json.loads((collect.ROOT / "sources.json").read_text(encoding="utf-8"))
HTTP = CONFIG["http"]
OPENER = collect.OPENER            # 시험은 이 자리를 가짜로 바꾸므로 진짜를 따로 둔다
NOW = datetime(2026, 12, 23, 15, 0, tzinfo=UTC)
KEV_URL = next(s for s in CONFIG["sources"] if s["id"] == "kev")["url"]


def source(name, **changes):
    return json.loads(json.dumps(next(item for item in CONFIG["sources"] if item["id"] == name))) | changes


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Response(io.BytesIO):
    def __init__(self, body, kind="application/json", status=200, **headers):
        super().__init__(body)
        self.status, self.headers = status, Message()
        self.headers["Content-Type"] = kind
        for key, value in ({"Content-Length": str(len(body))} | headers).items():
            del self.headers[key.replace("_", "-")]
            self.headers[key.replace("_", "-")] = value


class Web:
    """주소별 응답. 값은 Response를 만드는 함수, (코드, Location), 또는 그 목록(차례로 씀)."""

    def __init__(self):
        self.pages, self.requests = {}, []

    def open(self, request, timeout):
        url = request.full_url
        self.requests.append(url)
        answer = self.pages.get(url, (404, None))
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, tuple):
            headers = Message()
            if answer[1]:
                headers["Location"] = answer[1]
            raise urllib.error.HTTPError(url, answer[0], "x", headers, io.BytesIO())
        return answer()


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.web = Path(folder.name), Web()
        self.store = collect.Store(self.root)
        with self.store.lock():
            pass
        self.store.tmp.mkdir()
        for patch in (mock.patch.object(collect, "OPENER", self.web), mock.patch("time.sleep"),
                      mock.patch.object(collect, "WORKERS", 1)):
            patch.start()
            self.addCleanup(patch.stop)
        self.now, self.errors = NOW, ""

    def run_source(self, item, *, accepted=None, rebaseline=(), force=True, legacy=None, clean=True):
        out, err = io.StringIO(), io.StringIO()
        with self.store.lock(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            ok = collect.collect_one(self.store, item, CONFIG, "c" * 40, accepted or {}, list(rebaseline),
                                     force=force, now=self.now, legacy=legacy)
            if clean:
                self.store.clean()
        self.output, self.errors = out.getvalue(), err.getvalue()
        return ok

    def write(self, name, data):
        self.store.tmp.mkdir(exist_ok=True)         # 잠금이 끝나면 치워지는 폴더
        self.store.write(name, data)

    def fill(self):
        """kev만 받은 저장소를 출처를 모두 받은 것처럼 만든다. KISA 글 원본도 하나 둔다."""
        for name in collect.COLLECT:
            if name != "kev":
                shutil.copy(self.root / "state/kev.json", self.root / f"state/{name}.json")
        self.store.tmp.mkdir(exist_ok=True)
        page = self.store.temp()
        page.write_bytes(b"page")
        self.store.put(page, sha(b"page"))
        self.write("kisa-index", {"posts": {"B1/1": {"originals": [{"sha256": sha(b"page")}]}}})

    def run_state(self, name):
        return self.store.read(name)["runs"][-1]

    def objects(self):
        return {path.name for path in (self.root / "raw/objects").glob("*/*")}

    def assertFails(self, item, text, **options):
        before = {path.name: path.read_bytes() for path in (self.root / "state").glob("*.json")}
        self.assertFalse(self.run_source(item, **options), self.output)
        self.assertIn(text, self.errors)
        after = {path.name: path.read_bytes() for path in (self.root / "state").glob("*.json")}
        if item["id"] != "kisa":
            self.assertEqual(before, after, "실패한 실행이 상태를 바꿈")


# ── 공통 받기 ─────────────────────────────────────────────────────────────

class FetchTest(Base):
    def context(self, name="kev"):
        return collect.Context(self.store, source(name), HTTP, NOW)

    def test_allowed(self):
        item = source("kev")
        good = "https://www.cisa.gov/sites/default/files/feeds/x.json"
        self.assertTrue(collect.allowed(good, item))
        for bad in ("http://www.cisa.gov/sites/default/files/feeds/x.json",
                    "https://www.cisa.gov.evil.example/sites/default/files/feeds/x.json",
                    "https://user@www.cisa.gov/sites/default/files/feeds/x.json",
                    "https://www.cisa.gov:8443/sites/default/files/feeds/x.json",
                    "https://www.cisa.gov:x/sites/default/files/feeds/x.json",
                    "https://www.cisa.gov/sites/default/files/feeds/../../../secret",
                    "https://www.cisa.gov/sites/default/files/feeds/%2e%2e/secret",
                    "https://www.cisa.gov/sites/default/files/feeds/..\\secret",
                    "https://www.cisa.gov/other", "file:///etc/passwd", ""):
            self.assertFalse(collect.allowed(bad, item), bad)

    def test_redirect_is_checked_each_time(self):
        self.web.pages[KEV_URL] = (302, "https://evil.example/kev.json")
        self.web.pages["https://evil.example/kev.json"] = lambda: Response(b"{}")
        with self.assertRaisesRegex(collect.Fail, "허용되지 않은 주소"):
            self.context().fetch(KEV_URL, "x")
        self.assertEqual(self.web.requests, [KEV_URL])

    def test_redirect_chain_hides_query(self):
        self.web.pages[KEV_URL] = (302, "/sites/default/files/feeds/b.json?sig=secret")
        self.web.pages["https://www.cisa.gov/sites/default/files/feeds/b.json?sig=secret"] = lambda: Response(b"{}")
        context = self.context()
        info = context.received[context.fetch(KEV_URL, "x")]
        self.assertEqual(info["chain"], [KEV_URL, "https://www.cisa.gov/sites/default/files/feeds/b.json"])

    def test_redirect_loop(self):
        self.web.pages[KEV_URL] = (302, KEV_URL)
        with self.assertRaisesRegex(collect.Fail, "리다이렉트가 너무 많음"):
            self.context().fetch(KEV_URL, "x")

    def test_retries_transport_errors_only(self):
        self.web.pages[KEV_URL] = [lambda: Response(b"cut", Content_Length="9"), (503, None), lambda: Response(b"whole")]
        self.assertEqual(self.context().fetch(KEV_URL, "x").read_bytes(), b"whole")
        self.web.requests.clear()
        self.web.pages[KEV_URL] = (403, None)
        with self.assertRaisesRegex(collect.Fail, "HTTP 403"):
            self.context().fetch(KEV_URL, "x")
        self.assertEqual(len(self.web.requests), 1)

    def test_bad_responses_are_not_saved(self):
        for answer, text in ((lambda: Response(b"cut", Content_Length="9"), "잘린 응답"),
                             (lambda: Response(b""), "잘린 응답"),
                             (lambda: Response(b"<html>", "text/html"), "예상하지 않은 형식"),
                             (lambda: Response(b"x" * 99), "크기 상한"),
                             (lambda: Response(b"x", Content_Encoding="gzip"), "Content-Encoding")):
            self.web.pages[KEV_URL] = answer
            with self.assertRaisesRegex(collect.Fail, text):
                self.context().fetch(KEV_URL, "x", limit=50)
            self.assertEqual(list(self.store.tmp.iterdir()), [])

    def test_slow_response_hits_the_time_limit(self):
        class Drip(Response):
            def read1(self, size=-1):       # 조금씩 끝없이 오는 응답
                clock[0] += 10
                return b"x"
            read = None                     # CHUNK가 찰 때까지 기다리는 read를 쓰면 상한을 볼 수 없다
        clock = [0.0]
        self.web.pages[KEV_URL] = lambda: Drip(b"x")
        with mock.patch("time.monotonic", lambda: clock[0]), self.assertRaisesRegex(collect.Fail, "시간 상한"):
            self.context().fetch(KEV_URL, "x")
        self.assertLessEqual(clock[0], collect.MAX_SECONDS + 10)

    def test_real_opener_has_no_proxy_or_redirect(self):
        kinds = {type(handler) for handler in OPENER.handlers}
        self.assertIn(collect.NoRedirect, kinds)
        self.assertNotIn(urllib.request.HTTPRedirectHandler, kinds)
        self.assertFalse([handler for handler in OPENER.handlers if getattr(handler, "proxies", None)])

    def test_opener_built_under_a_proxy_setting_ignores_it(self):
        code = "import collect; print([h.proxies for h in collect.OPENER.handlers if getattr(h, 'proxies', None)])"
        done = subprocess.run([sys.executable, "-c", code], cwd=collect.ROOT, capture_output=True, text=True, check=True,
                              env=os.environ | {"https_proxy": "http://127.0.0.1:9", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(done.stdout.strip(), "[]")

    def test_requests_are_spaced(self):
        self.web.pages[KEV_URL] = lambda: Response(b"{}")
        context = collect.Context(self.store, source("kev", minIntervalSeconds=5), HTTP, NOW)
        with mock.patch("time.sleep") as sleep:
            context.fetch(KEV_URL, "x")
            context.fetch(KEV_URL, "x")
        self.assertAlmostEqual(sleep.call_args[0][0], 5, delta=1)

    def test_ignores_proxy_and_sends_no_credentials(self):
        with mock.patch.dict(os.environ, {"https_proxy": "http://127.0.0.1:9"}):
            opener = collect.urllib.request.build_opener(collect.urllib.request.ProxyHandler({}), collect.NoRedirect())
        self.assertFalse([h for h in opener.handlers if getattr(h, "proxies", None)])
        seen = []
        self.web.open = lambda request, timeout: seen.append(request) or Response(b"{}")
        self.context().fetch(KEV_URL, "x")
        self.assertEqual({key.lower() for key in seen[0].headers}, {"user-agent", "accept-encoding"})


# ── 상태, 단조 검사, 정리 ─────────────────────────────────────────────────

def kev_body(ids, day="2026-12-22"):
    fields = dict.fromkeys(collect.KEV_FIELDS, "x")
    return json.dumps({"catalogVersion": day.replace("-", "."), "dateReleased": f"{day}T17:44:22.387Z", "count": len(ids),
                       "vulnerabilities": [fields | {"cveID": f"CVE-2021-{number}"} for number in ids]}).encode()


class StateTest(Base):
    def setUp(self):
        super().setUp()
        self.item = source("kev", baseline={"records": 3})

    def serve(self, *arguments):
        body = kev_body(*arguments)
        self.web.pages[KEV_URL] = lambda: Response(body)
        return sha(body)

    def test_first_run_and_unchanged(self):
        digest = self.serve([1000, 1001, 1002])
        self.assertTrue(self.run_source(self.item), self.errors)
        run = self.run_state("kev")
        self.assertEqual((run["counts"], run["dataDate"], run["files"][0]["sha256"]),
                         ({"records": 3}, "2026-12-22T17:44:22+00:00", digest))
        self.now += timedelta(days=1)
        self.assertTrue(self.run_source(self.item))
        state = self.store.read("kev")
        self.assertEqual((len(state["runs"]), state["runs"][0]["checkedAt"], state["runs"][0]["files"]),
                         (1, "2026-12-24T15:00:00+00:00", run["files"]))

    def test_first_run_baseline_is_per_source(self):
        self.write("nvd", {"runs": [{"files": [], "ids": None}], "max": {}})     # 다른 출처는 이미 성공함
        self.serve([1000, 1001])
        self.assertFails(self.item, "첫 수집 기준보다 적음")

    def test_skip_interval(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.now += timedelta(hours=19)
        self.web.requests.clear()
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.web.requests, [])
        for path in (self.root / "raw/objects").glob("*/*"):       # 원본을 잃었으면 간격과 상관없이 받는다
            path.unlink()
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.web.requests, [KEV_URL])
        self.now += timedelta(hours=20)
        self.run_source(self.item, force=False)
        self.assertEqual(len(self.web.requests), 2)
        self.now -= timedelta(hours=5)              # 시계가 앞섰던 기록은 믿지 않는다
        self.run_source(self.item, force=False)
        self.assertEqual(len(self.web.requests), 3)

    def test_removed_id_needs_record_and_then_keeps_passing(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.serve([1000, 1001, 1003], "2026-12-23")
        self.assertFails(self.item, "사라진 ID 1건: CVE-2021-1002")
        self.assertEqual(len(list((self.root / "raw/quarantine/kev").glob("*/*"))), 1)
        accepted = {"kev": {"id_removed": {"CVE-2021-1002"}}}
        self.assertTrue(self.run_source(self.item, accepted=accepted), self.errors)
        self.serve([1000, 1001, 1003, 1004], "2026-12-24")
        self.assertTrue(self.run_source(self.item, accepted=accepted), self.errors)
        self.now += timedelta(days=1)
        self.serve([1000, 1001, 1004], "2026-12-25")
        self.assertFails(self.item, "CVE-2021-1003", accepted=accepted)

    def test_signal_going_back_and_rebaseline(self):
        self.serve([1000, 1001, 1002], "2026-12-22")
        self.run_source(self.item)
        self.serve([1000, 1001, 1002], "2026-12-20")
        self.assertFails(self.item, "과거로 돌아감")
        entry = {"source": "kev", "key": "signal", "from": "2026-12-22T17:44:22+00:00", "to": "2026-12-01T00:00:00+00:00"}
        self.assertTrue(self.run_source(self.item, rebaseline=[entry]), self.errors)
        self.serve([1000, 1001, 1002], "2026-12-19")
        self.assertFails(self.item, "과거로 돌아감", rebaseline=[entry])   # 기준 재설정은 한 번만 듣는다

    def test_best_signal_is_kept(self):
        self.serve([1000, 1001, 1002], "2026-12-22")
        self.run_source(self.item)
        data = self.store.read("kev")
        data["max"]["signal"] = "2026-12-25T00:00:00+00:00"     # 예전에 더 늦은 값을 본 적이 있음
        self.write("kev", data)
        self.serve([1000, 1001, 1002], "2026-12-23")
        self.assertFails(self.item, "과거로 돌아감")

    def test_lost_or_broken_state(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        path = self.root / "state/kev.json"
        good = path.read_text()
        for broken in ("{", "[]", '{"formatVersion": 2}', '{"formatVersion": 1, "runs": []}'):
            path.write_text(broken)
            self.assertFails(self.item, "state/kev.json", clean=False)
            with self.assertRaises(collect.Fail):       # 하나라도 읽지 못하면 아무것도 지우지 않는다
                self.store.clean()
            other = SmallSourcesTest.epss(self, "#model_version:v1,score_date:2026-12-22T00:00:00Z\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n")
            self.assertTrue(self.run_source(other, clean=False), "다른 출처까지 실패함")
            self.serve([1000, 1001, 1002])
        path.write_text(good)
        ids = self.store.object(self.run_state("kev")["ids"])
        ids.chmod(0o644)
        ids.write_text("CVE-1\t\n")
        self.serve([1000, 1001], "2026-12-23")
        self.assertFails(self.item, "이전보다 건수가 적음")
        self.serve([1000, 1001, 1002], "2026-12-23")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn("ID 목록이 손상", self.output)

    def test_damaged_id_list_does_not_reuse_old_allowance(self):
        accepted = {"kev": {"id_removed": {"CVE-2021-1000"}}}
        self.serve([1000, 1001, 1002], "2026-12-20")
        self.run_source(self.item)
        self.serve([1001, 1002, 1003], "2026-12-21")
        self.assertTrue(self.run_source(self.item, accepted=accepted), self.errors)
        for run in self.store.read("kev")["runs"][::-1]:
            path = self.store.object(run["ids"])
            path.chmod(0o644)
            path.write_text("")
            self.serve([1002, 1003], "2026-12-22")          # 1001이 허용 없이 빠짐
            self.assertFails(self.item, "사라진 ID 1건: CVE-2021-1001" if run["checkedAt"] and path.name != self.store.read("kev")["runs"][0]["ids"]
                             else "이전보다 건수가 적음", accepted=accepted)

    def test_damaged_id_list_does_not_hide_a_shrunken_feed(self):
        self.serve([1000, 1001, 1002], "2026-12-20")
        self.run_source(self.item)
        self.serve([1000, 1001, 1002, 1003, 1004], "2026-12-21")
        self.run_source(self.item)
        path = self.store.object(self.run_state("kev")["ids"])
        path.chmod(0o644)
        path.write_text("")
        self.serve([1000, 1001, 1002], "2026-12-22")
        self.assertFails(self.item, "이전보다 건수가 적음")

    def test_lost_original_of_an_older_run_does_not_force_collection(self):
        first = self.serve([1000, 1001, 1002], "2026-12-20")
        self.run_source(self.item)
        self.serve([1000, 1001, 1002, 1003], "2026-12-21")
        self.run_source(self.item)
        self.store.object(first).unlink()
        self.web.requests.clear()
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.web.requests, [])

    def test_unencodable_reason_is_still_logged(self):
        self.store.log(source="kev", result="failed", reason="\ud800")
        self.assertEqual(json.loads((self.root / "state/log.jsonl").read_text())["reason"], "\ud800")

    def test_clean_keeps_three_runs_and_unknown_objects(self):
        digests = []
        for day in range(20, 25):
            digests.append(self.serve([1000, 1001, 1002, day + 2000], f"2026-12-{day}"))
            self.run_source(self.item, accepted={"kev": {"id_removed": {f"CVE-2021-{n}" for n in range(2020, 2030)}}},
                            clean=day != 23)        # 정리를 못 한 실행이 있어도 다음 정리가 이어받는다
        self.assertEqual(len(self.store.read("kev")["runs"]), 3)
        self.assertEqual({d for d in digests if d in self.objects()}, set(digests[-3:]))
        self.assertEqual(self.store.referenced(self.store.runs()), self.objects())      # 쓰는 것은 남고 안 쓰는 것은 없다
        stray = self.root / "raw/objects/ab" / ("ab" + "0" * 62)
        stray.parent.mkdir(exist_ok=True)
        stray.write_text("모르는 파일")
        (self.root / "build").mkdir()                       # 빌드가 있으면 아무것도 지우지 않는다
        self.now += timedelta(days=1)
        self.serve([1000, 1001, 1002, 2025], "2026-12-25")
        self.run_source(self.item, accepted={"kev": {"id_removed": {"CVE-2021-2024"}}})
        self.assertIn(digests[2], self.objects())
        (self.root / "build").rmdir()
        (self.root / "shipped.json").write_text("{}")
        with self.store.lock():
            self.store.clean()
        self.assertIn(digests[2], self.objects())
        (self.root / "shipped.json").unlink()
        data = self.store.read("kev")
        data["retired"].append(digests[-1])                 # 아직 쓰는 객체는 목록에 있어도 지우지 않는다
        self.write("kev", data)
        with self.store.lock():
            self.store.clean()
        self.assertNotIn(digests[2], self.objects())
        self.assertEqual(self.store.referenced(self.store.runs()) | {stray.name}, self.objects())

    def test_damaged_original_is_found_and_replaced(self):
        digest = self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        path = self.store.object(digest)
        path.chmod(0o644)
        path.write_bytes(path.read_bytes()[:-1] + b" ")
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)
        self.assertEqual(self.store.read("scrub")["bad"], [digest])
        self.assertFalse(path.exists())
        self.assertTrue(self.run_source(self.item, force=False))
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 0)

    def test_put_replaces_damaged_copy(self):
        digest = self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.store.object(digest).chmod(0o644)
        self.store.object(digest).write_bytes(b"broken")
        self.assertTrue(self.run_source(self.item))
        self.assertTrue(self.store.good(digest))

    def test_quarantine_keeps_two(self):
        self.serve([1000])
        old = self.root / "raw/quarantine/epss/20200101T000000.0Z"
        old.mkdir(parents=True)
        for _ in range(4):
            self.assertFails(self.item, "첫 수집 기준")
            (self.root / "raw/quarantine/kev/.DS_Store").write_text("")
        self.assertEqual(len(list((self.root / "raw/quarantine/kev").glob("*/"))), 2)
        self.assertFalse(old.exists())

    def test_every_damaged_original_is_kept_aside(self):
        digests = []
        for number in range(5):
            data = str(number).encode()
            path = self.root / "x"
            path.write_bytes(data)
            self.store.put(path, sha(data))
            digests.append(sha(data))
        for digest in digests[1:]:
            self.store.object(digest).chmod(0o644)
            self.store.object(digest).write_bytes(b"broken")
        self.store.object(digests[1]).chmod(0)                  # 읽지 못하는 것도 손상이다
        (self.root / "raw/objects/00").mkdir(exist_ok=True)
        (self.root / "raw/objects/00/.DS_Store").write_text("")
        for _ in range(2):
            with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
                collect.verify(self.store)
        self.assertEqual({path.name for path in (self.root / "raw/quarantine/objects").glob("*/*")}, set(digests[1:]))
        self.assertEqual(self.objects() - {".DS_Store"}, {digests[0]})

    def test_disk_errors_do_not_stop_other_sources(self):
        self.serve([1000])
        with mock.patch.object(self.store, "quarantine", side_effect=OSError("가득 참")):
            self.assertFalse(self.run_source(self.item))
        (self.root / "state/log.jsonl").unlink()
        (self.root / "state/log.jsonl").mkdir()
        self.serve([1000, 1001, 1002])
        self.assertTrue(self.run_source(self.item))
        self.assertIn("실행 기록을 쓰지 못함", self.errors)

    def test_state_is_replaced_not_overwritten(self):
        self.write("x", {"a": 1})
        path = self.root / "state/x.json"
        before = path.stat().st_ino
        self.write("x", {"a": 2})
        self.assertNotEqual(before, path.stat().st_ino)

    def test_lock(self):
        with self.store.lock(), self.assertRaisesRegex(collect.Fail, "실행 중"), collect.Store(self.root).lock():
            pass

    def test_status(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        for days, code, text in ((1, 0, "정상"), (4, 1, "오래됨")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(collect.status(self.store, [self.item], NOW + timedelta(days=days)), code)
            self.assertIn(text, out.getvalue())

    def test_status_survives_broken_records(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        with mock.patch.dict(collect.COLLECT, kev=mock.Mock(side_effect=KeyboardInterrupt)), self.assertRaises(KeyboardInterrupt):
            self.run_source(self.item)
        with open(self.root / "state/log.jsonl", "a") as file:
            file.write('[]\n{"at": "2026')
        (self.root / "state/epss.json").write_text("{")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(collect.status(self.store, [source("epss"), self.item], NOW), 1)
        for text in ("epss     상태를 읽지 못함", "kev      정상", "마지막 시도 중단"):
            self.assertIn(text, out.getvalue())

    def backup(self, now=NOW):
        folder = self.root / "disk"
        folder.mkdir(exist_ok=True)
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()) as out:
            code = collect.backup(self.store, folder, now)
        return code, json.loads(out.getvalue()), collect.Store(folder)

    def test_backup_restores_into_an_empty_folder(self):
        digest = self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        for name in ("kisa/B1/1.json", "raw/git/ghsa/HEAD"):
            (self.root / name).parent.mkdir(parents=True)
            (self.root / name).write_text(name)
        code, report, there = self.backup()
        self.assertEqual((code, report["copied"], report["objects"]), (0, len(self.objects()), len(self.objects())))
        new = self.root / "new"
        shutil.copytree(there.raw, new / "raw")
        with tarfile.open(there.root / "snapshots/20261223T150000Z.tar.gz") as tar:
            tar.extractall(new, filter="data")
        restored = collect.Store(new)
        with restored.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(restored), 0)
        self.assertTrue(restored.good(digest) and restored.good(sha(b"page")))
        self.assertEqual(restored.read("kev"), self.store.read("kev"))
        for name in ("kisa/B1/1.json", "raw/git/ghsa/HEAD"):
            self.assertEqual((new / name).read_text(), name)

    def test_backup_only_adds(self):
        first = self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        self.backup()
        self.store.object(first).unlink()               # 여기서 없어져도 백업에 있으면 빠진 것이 아니다
        self.assertEqual(self.backup(NOW + timedelta(days=1))[:1], (0,))
        second = self.serve([1000, 1001, 1002, 1003])
        self.run_source(self.item)
        code, _, there = self.backup(NOW + timedelta(days=2))
        self.assertEqual((code, there.good(first), there.good(second)), (0, True, True))
        self.assertEqual(len(list((there.root / "snapshots").iterdir())), 3)
        self.assertFalse(there.tmp.exists())
        with self.assertRaisesRegex(collect.Fail, "이미 있는 백업"):
            self.backup(NOW + timedelta(days=2))

    def test_backup_finds_damage_on_both_sides(self):
        digest = self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        there = self.backup()[2]
        there.object(digest).chmod(0o644)
        there.object(digest).write_bytes(b"broken")
        code, report, there = self.backup(NOW + timedelta(days=1))
        self.assertEqual((code, report["bad"], report["lost"], report["copied"], there.good(digest)), (1, [digest], [], 1, True))
        self.assertEqual(len(list((there.raw / "quarantine/objects").glob("*/*"))), 1)
        page = sha(b"page")
        there.object(digest).chmod(0o644)
        there.object(digest).write_bytes(b"broken")
        self.store.object(digest).unlink()              # 백업은 손상, 여기는 없음
        there.object(page).unlink()
        self.store.object(page).chmod(0o644)
        self.store.object(page).write_bytes(b"broken")  # 백업은 없음, 여기는 손상
        code, report, there = self.backup(NOW + timedelta(days=2))
        self.assertEqual((code, report["lost"], report["missing"]), (1, [digest], sorted([digest, page])))
        self.assertFalse(there.object(digest).exists() or there.object(page).exists())
        self.assertEqual(self.store.read("backup")["at"], (NOW + timedelta(days=1)).isoformat())     # 빠진 것이 있으면 완료로 적지 않는다

    def test_backup_without_state_is_not_complete(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        with self.assertRaisesRegex(collect.Fail, "KISA 글 목록이 없음"):
            self.backup()
        self.assertEqual(list((self.root / "disk").iterdir()), [])
        self.fill()
        (self.root / "state/kev.json").unlink()
        ghsa = self.store.read("ghsa")
        ghsa["runs"][-1]["git"] = {"commit": "c", "tree": "t"}
        self.write("ghsa", ghsa)
        stray = self.store.temp()
        stray.write_bytes(b"stray")
        self.store.put(stray, sha(b"stray"))            # 어느 기록에도 없는 원본도 백업한다
        code, report, there = self.backup()
        self.assertEqual((code, there.good(sha(b"stray"))), (1, True))
        self.assertEqual(report["problems"], ["kev: 수집 기록이 없음", "ghsa: git 작업 저장소가 없음"])
        self.assertIsNone(self.store.read("backup"))

    def test_backup_refuses_a_folder_with_other_files(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        (self.root / "disk/raw/tmp").mkdir(parents=True)
        with self.assertRaisesRegex(collect.Fail, "백업 폴더도 아님"):
            self.backup()
        self.assertTrue((self.root / "disk/raw/tmp").exists())

    def test_backup_checks_the_snapshot(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        real = tarfile.TarFile.add

        def add(tar, path, name, *rest, **options):
            real(tar, path, name, *rest, **options)
            if name == "state":
                (self.root / "state/kev.json").write_text("{}")
        with mock.patch.object(tarfile.TarFile, "add", add), \
                self.assertRaisesRegex(collect.Fail, "묶음의 파일이 원본과 다름"):
            self.backup()
        self.assertEqual(list((self.root / "disk/snapshots").iterdir()), [])

    def test_backup_rejects_a_bad_copy(self):
        self.serve([1000, 1001, 1002])
        self.run_source(self.item)
        self.fill()
        with mock.patch("shutil.copyfile", side_effect=lambda source, target: Path(target).write_bytes(b"x")), \
                self.assertRaisesRegex(collect.Fail, "복사본이 원본과 다름"):
            self.backup()
        self.assertIsNone(self.store.read("backup"))
        self.assertEqual(list((self.root / "disk/raw/objects").glob("*/*")), [])


class MainTest(Base):
    """명령 전체. 가짜 저장소에서 kev만 수집한다."""

    def setUp(self):
        super().setUp()
        config = json.loads(json.dumps(CONFIG))
        next(item for item in config["sources"] if item["id"] == "kev")["baseline"]["records"] = 3
        (self.root / "sources.json").write_text(json.dumps(config))
        for arguments in (["init", "-q"], ["add", "sources.json"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", self.root, *arguments], check=True, capture_output=True)
        patch = mock.patch.object(collect, "ROOT", self.root)
        patch.start()
        self.addCleanup(patch.stop)
        self.web.pages[KEV_URL] = lambda: Response(kev_body([1000, 1001, 1002]))

    def main(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = collect.main(list(arguments))
        self.output = out.getvalue() + err.getvalue()
        return code

    def logged(self):
        return json.loads((self.root / "state/log.jsonl").read_text().splitlines()[-1])

    def test_exit_codes(self):
        self.assertEqual(self.main("kev"), 0, self.output)
        self.assertEqual((self.logged()["result"], len(self.store.read("kev")["runs"][0]["configCommit"])), ("ok", 40))
        self.assertEqual((self.main("kev"), self.logged()["result"]), (0, "skipped"))
        self.assertEqual(self.main("--verify"), 0, self.output)
        self.assertEqual(self.main("--status"), 1)              # 나머지 출처는 받은 적 없음
        self.web.pages[KEV_URL] = (404, None)
        self.assertEqual((self.main("kev", "--force"), self.logged()["result"]), (1, "failed"))
        self.assertEqual(self.main("없는출처"), 2)

    def test_backup_needs_another_disk(self):
        self.assertEqual(self.main("kev"), 0, self.output)
        self.main("--status")
        self.assertIn("백업     한 적 없음", self.output)
        self.assertEqual(self.main("--backup", str(self.root / "없음")), 2)
        self.assertIn("백업 폴더가 없음", self.output)
        folder = self.root / "disk"
        folder.mkdir()
        self.assertEqual(self.main("--backup", str(folder)), 2)
        self.assertIn("같은 볼륨", self.output)
        self.fill()
        self.assertEqual(list(folder.iterdir()), [])
        real = Path.stat
        with mock.patch.object(Path, "stat", lambda path, **options: mock.Mock(st_dev=-1, st_mode=real(path).st_mode)
                               if path == folder else real(path, **options)):
            self.assertEqual(self.main("--backup", str(folder)), 0, self.output)
        for change, text in (({}, "정상"), ({"at": "2020-01-01T00:00:00+00:00"}, "오래됨"), ({"at": None}, "기록을 읽지 못함")):
            self.write("backup", self.store.read("backup") | change)
            self.main("--status")
            self.assertIn(f"백업     {text}", self.output)

    def test_refuses_and_logs(self):
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=1)):
            self.assertEqual(self.main("kev"), 2)
        self.assertIn("공간이 부족", self.logged()["reason"])
        self.main("--status")
        self.assertIn("실행하지 못함", self.output)
        self.assertIn("공간이 부족", self.output)
        self.assertEqual(self.main("kev"), 0, self.output)
        self.main("--status")
        self.assertNotIn("공간이 부족", self.output)
        self.web.requests.clear()
        with open(self.root / "sources.json", "a") as file:
            file.write(" ")
        self.assertEqual(self.main("kev"), 2)
        self.assertIn("커밋하지 않은", self.logged()["reason"])
        self.assertEqual(self.web.requests, [])


class CurationTest(Base):
    def write(self, name, data):
        (self.root / "curation").mkdir(exist_ok=True)
        (self.root / "curation" / name).write_text(json.dumps(data))

    def test_load(self):
        self.assertEqual(collect.load_curation(self.root), ({}, []))
        common = {"reason": "r", "url": "u", "by": "b", "date": "2026-12-23"}
        self.write("overrides.json", [{"source": "kev", "check": "id_removed", "ids": ["CVE-2022-28958"]} | common,
                                      {"source": "ghsa", "check": "quarantine_ratio", "input": "0" * 64} | common])
        self.assertEqual(collect.load_curation(self.root)[0], {"kev": {"id_removed": {"CVE-2022-28958"}}})
        for bad in ({"source": "kev", "check": "id_removed", "ids": ["x"]}, {"source": "kev", "check": "typo", "ids": ["x"]} | common,
                    {"source": "kev", "check": "id_removed", "ids": []} | common,
                    {"source": "kev", "check": "id_removed", "ids": "CVE-1"} | common, "x",
                    {"source": "kisa", "check": "kisa_missing", "ids": ["73321"]} | common,
                    {"source": "kev", "check": "id_removed", "ids": ["x"]} | common | {"url": ""},
                    {"source": "KEV", "check": "id_removed", "ids": ["x"]} | common,
                    {"source": ["kev"], "check": "id_removed", "ids": ["x"]} | common):
            self.write("overrides.json", [bad])
            with self.assertRaises(collect.Fail):
                collect.load_curation(self.root)
        self.write("overrides.json", [])
        self.write("rebaseline.json", [{"source": "kev", "key": ["records"], "from": 2, "to": 1} | common])
        with self.assertRaises(collect.Fail):
            collect.load_curation(self.root)

    def test_uncommitted_config_is_refused(self):
        run = lambda *a: subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@example.com", *a],
                                        check=True, capture_output=True, text=True).stdout
        run("init", "-q")
        (self.root / "sources.json").write_text("{}")
        run("add", ".")
        run("commit", "-qm", "x")
        self.assertEqual(collect.committed(self.root), run("rev-parse", "HEAD").strip())
        (self.root / "sources.json").write_text('{"a": 1}')
        with self.assertRaisesRegex(collect.Fail, "커밋하지 않은"):
            collect.committed(self.root)


# ── 출처별 검사 ───────────────────────────────────────────────────────────

def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return out.getvalue()


class CvelistTest(Base):
    def setUp(self):
        super().setUp()
        self.item = source("cvelist", baseline={"records": 2})
        self.members = {self.path(n): self.record(n) for n in ("CVE-2021-44228", "CVE-2020-0001")}

    path = staticmethod(lambda cve: f"cves/{cve[4:8]}/{cve[9:-3]}xxx/{cve}.json")

    @staticmethod
    def record(cve, state="PUBLISHED", updated="2026-01-02T00:00:00.000Z"):
        return json.dumps({"dataType": "CVE_RECORD", "cveMetadata": {"cveId": cve, "state": state, "dateUpdated": updated},
                           "containers": {"cna": {}}})

    def serve(self, day="2026-12-23", outer=None, digest=None):
        inner = zipped([("cves/", ""), ("cves/delta.json", "[]"), *self.members.items()])
        body = zipped(outer or [("cves.zip", inner)])
        name = f"{day}_all_CVEs_at_midnight.zip.zip"
        url = f"https://github.com/CVEProject/cvelistV5/releases/download/x/{name}"
        real = "https://release-assets.githubusercontent.com/github-production-release-asset/457006774/a?sig=1"
        release = {"draft": False, "prerelease": False, "assets": [
            {"name": name, "digest": digest or "sha256:" + sha(body), "size": len(body), "browser_download_url": url}]}
        listing = json.dumps([{"draft": False, "prerelease": False, "assets": []}, release]).encode()
        self.web.pages = {self.item["discover"]: lambda: Response(listing), url: (302, real),
                          real: lambda: Response(body, "application/octet-stream")}

    def test_ok_and_reuse(self):
        self.members[self.path("CVE-2020-0002")] = self.record("CVE-2020-0002", "REJECTED")
        self.serve()
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.run_state("cvelist")["counts"], {"records": 3, "published": 2, "rejected": 1})
        self.web.requests.clear()
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.web.requests, [self.item["discover"]])        # 같은 자산은 다시 받지 않는다

    def test_rejects(self):
        self.serve(digest="sha256:" + "0" * 64)
        self.assertFails(self.item, "digest나 크기가 다름")
        self.serve(outer=[("cves.zip", b"x"), ("extra.txt", b"x")])
        self.assertFails(self.item, "모르는 파일")
        for path, data, text in (("cves/readme.txt", "x", "모르는 파일"),
                                 (self.path("CVE-2020-0009"), self.record("CVE-2020-0008"), "레코드 형식이 다름"),
                                 (self.path("CVE-2020-0009"), "{", "JSONDecodeError")):
            self.members[path] = data
            self.serve()
            self.assertFails(self.item, text)
            del self.members[path]

    def test_limits_and_choice(self):
        self.serve()
        good = json.loads(self.web.pages[self.item["discover"]]().read())
        asset = good[1]["assets"][0]
        for change, text in (({"maxUnpackedBytes": 10}, "상한"), ({"maxRecordBytes": 10}, "레코드가 너무 큼"),
                             ({"baseline": {"records": 3}}, "첫 수집 기준보다 적음")):
            self.assertFails(self.item | change, text)
        with mock.patch.object(collect, "MAX_DROP", 0.5):                   # CVE 목록의 첫 기준은 비율로 봐주지 않는다
            self.assertFails(self.item | {"baseline": {"records": 3}}, "첫 수집 기준보다 적음")
        older = {**asset, "name": "2026-12-22" + asset["name"][10:], "browser_download_url": "https://github.com/CVEProject/cvelistV5/releases/download/x/old"}
        future = {**asset, "name": "2026-12-25" + asset["name"][10:], "browser_download_url": older["browser_download_url"]}
        for releases in ([{**good[1], "assets": [older]}, good[1]], [good[1], {**good[1], "assets": [older]}],
                         [{**good[1], "draft": True, "assets": [future]}, {**good[1], "prerelease": True, "assets": [future]}, good[1]]):
            self.web.pages[self.item["discover"]] = lambda releases=releases: Response(json.dumps(releases).encode())
            self.assertTrue(self.run_source(self.item), self.errors)
            self.assertEqual(self.run_state("cvelist")["dataDate"][:10], "2026-12-23")
        digest = self.run_state("cvelist")["files"][0]["sha256"]
        self.store.object(digest).chmod(0o644)
        self.store.object(digest).write_bytes(b"broken")
        self.assertTrue(self.run_source(self.item), self.errors)            # 손상된 보관본을 다시 쓰지 않는다
        self.assertTrue(self.store.good(digest))
        asset["size"] += 1
        asset["digest"] = "sha256:" + "0" * 64
        self.web.pages[self.item["discover"]] = lambda: Response(json.dumps(good).encode())
        self.assertFails(self.item, "digest나 크기가 다름")

    def test_same_cve_twice(self):
        self.members["cves/2020/1xxx/CVE-2020-0001.json"] = self.record("CVE-2020-0001")
        self.serve()
        self.assertFails(self.item, "겹침")

    def test_first_run_is_compared_with_nvd(self):
        listing = self.store.temp()
        listing.write_text("CVE-2020-0001\t\nCVE-2020-0002\t\n")
        digest = collect.file_sha(listing)
        self.store.put(listing, digest)
        run = {"checkedAt": NOW.isoformat(), "files": [], "ids": digest}
        self.write("nvd", {"runs": [run], "max": {}})
        self.serve()
        self.assertFails(self.item, "cvelist와 NVD의 CVE가 2건 다름")
        self.write("nvd", {"runs": [run | {"checkedAt": "2026-11-01T00:00:00+00:00"}], "max": {}})
        self.assertTrue(self.run_source(self.item), self.errors)            # 시점이 멀면 비교할 수 없다
        self.assertIn("맞춰 보지 못함", self.output)

    def test_lost_id_and_older_update(self):
        self.serve()
        self.run_source(self.item)
        self.members[self.path("CVE-2020-0001")] = self.record("CVE-2020-0001", updated="2025-01-01T00:00:00Z")
        self.serve("2026-12-24")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn("이른 레코드 1건: CVE-2020-0001", self.output)
        self.members[self.path("CVE-2020-0003")] = self.record("CVE-2020-0003")
        del self.members[self.path("CVE-2020-0001")]
        self.now += timedelta(days=1)
        self.serve("2026-12-25")
        self.assertFails(self.item, "사라진 ID 1건: CVE-2020-0001")

    def test_older_baseline(self):
        self.serve("2026-12-23")
        self.run_source(self.item)
        self.serve("2026-12-22")
        self.assertFails(self.item, "과거로 돌아감")


class NvdTest(Base):
    def setUp(self):
        super().setUp()
        self.item = source("nvd", firstYear=2025, baseline={"records": 2})
        self.web.pages.clear()

    def feed(self, year, ids, at="2026-12-23T03:00:44-05:00", total=None, change=lambda text: text, meta_sha=None):
        items = [{"cve": {"id": cve, "lastModified": "2026-12-01T00:00:00.000", "vulnStatus": "Analyzed",
                          "text": '한글 "vulnerabilities" : [ ] }'}} for cve in ids]
        raw = change(json.dumps({"resultsPerPage": 1, "totalResults": len(ids) if total is None else total, "format": "NVD_CVE",
                                 "version": "2.0", "vulnerabilities": items}, ensure_ascii=False, indent=1)).encode()
        url = self.item["url"].format(year=year)
        meta = f"lastModifiedDate:{at}\r\nsize:{len(raw)}\r\nsha256:{(meta_sha or sha(raw)).upper()}\r\n".encode()
        self.web.pages[url] = lambda: Response(gzip.compress(raw), "application/x-gzip")
        self.web.pages[self.item["meta"].format(year=year)] = lambda: Response(meta, "text/plain")
        return url

    def test_ok_and_only_changed_year_is_fetched(self):
        old, new = self.feed(2025, ["CVE-2025-0001"]), self.feed(2026, ["CVE-2026-0001", "CVE-2026-0002"])
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.run_state("nvd")["counts"]["records"], 3)
        self.web.requests.clear()
        self.feed(2026, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], "2026-12-24T03:00:00-05:00")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn(new, self.web.requests)
        self.assertNotIn(old, self.web.requests)
        self.assertEqual(self.run_state("nvd")["counts"]["records"], 4)

    def test_large_feed_crosses_chunks(self):
        self.feed(2025, ["CVE-2025-0001"])
        ids = [f"CVE-2026-{number}" for number in range(1000, 3000)]
        self.feed(2026, ids)
        with mock.patch.object(collect, "CHUNK", 257):
            self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.run_state("nvd")["counts"]["records"], 2001)

    def test_rejects(self):
        self.feed(2025, ["CVE-2025-0001"])
        good = ["CVE-2026-0001", "CVE-2026-0002"]
        for options, text in (({"meta_sha": "0" * 64}, "sha256·크기와 다름"), ({"total": 3}, "totalResults"),
                              ({"ids": ["CVE-2025-0009", "CVE-2026-0002"]}, "2026년 피드에 CVE-2025-0009"),
                              ({"ids": ["CVE-2026-0002"] * 2}, "겹침"),
                              ({"change": lambda t: t[:-9]}, ""), ({"change": lambda t: t + "x"}, ""), ({"change": lambda t: t.replace("NVD_CVE", "X")}, "totalResults"),
                              ({"change": lambda t: t.replace("},\n  {", "}\n  {")}, "목록 형식"),
                              ({"change": lambda t: t.replace('"vulnerabilities": [', '"other": [')}, "")):
            self.feed(2026, **({"ids": good} | options))
            self.assertFails(self.item, text)
        self.feed(2026, good)
        self.assertFails(self.item | {"maxUnpackedBytes": 10}, "상한을 넘음")

    def test_damaged_year_is_fetched_again(self):
        self.feed(2025, ["CVE-2025-0001"])
        url = self.feed(2026, ["CVE-2026-0001"])
        self.assertTrue(self.run_source(self.item), self.errors)
        digest = self.run_state("nvd")["files"][1]["sha256"]
        self.store.object(digest).chmod(0)
        self.web.requests.clear()
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn(url, self.web.requests)
        self.assertTrue(self.store.good(self.run_state("nvd")["files"][1]["sha256"]))

    def test_changed_while_downloading(self):
        self.feed(2025, ["CVE-2025-0001"])
        self.feed(2026, ["CVE-2026-0001"])
        meta = self.item["meta"].format(year=2026)
        before = self.web.pages[meta]
        self.feed(2026, ["CVE-2026-0001", "CVE-2026-0002"], "2026-12-23T04:00:00-05:00")
        self.web.pages[meta] = [before, self.web.pages[meta]]
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.run_state("nvd")["counts"]["records"], 3)

    def test_new_year(self):
        self.feed(2025, ["CVE-2025-0001"])
        self.feed(2026, ["CVE-2026-0001"])
        self.now = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn("2027년 피드가 아직 없음", self.output)
        self.now = datetime(2027, 2, 1, tzinfo=UTC)
        self.assertFails(self.item, "HTTP 404")
        self.now = datetime(2027, 1, 20, tzinfo=UTC)
        self.feed(2027, ["CVE-2027-0001"], "2027-01-20T00:00:00-05:00")
        self.assertTrue(self.run_source(self.item), self.errors)
        for url in (self.item["url"], self.item["meta"]):
            del self.web.pages[url.format(year=2027)]
        self.assertFails(self.item, "HTTP 404")             # 한 번 받은 해가 사라지면 1월이라도 실패
        self.feed(2027, ["CVE-2027-0001"], "2027-01-20T00:00:00-05:00")
        del self.web.pages[self.item["meta"].format(year=2025)]
        self.assertFails(self.item, "HTTP 404")

    def test_first_run_is_compared_with_cvelist(self):
        listing = self.store.temp()
        listing.write_text("".join(f"CVE-2026-{n}\t\n" for n in range(1000, 1300)))
        digest = collect.file_sha(listing)
        self.store.put(listing, digest)
        self.write("cvelist", {"runs": [{"checkedAt": NOW.isoformat(), "files": [], "ids": digest}], "max": {}})
        self.feed(2025, ["CVE-2025-0001"])
        self.feed(2026, [f"CVE-2026-{n}" for n in range(1000, 1298)])
        self.assertFails(self.item, "cvelist와 NVD의 CVE가 3건 다름")
        self.feed(2026, [f"CVE-2026-{n}" for n in range(1000, 1300)])
        self.assertTrue(self.run_source(self.item), self.errors)


class SmallSourcesTest(Base):
    def test_kev_rejects(self):
        item = source("kev", baseline={"records": 1})
        for change, text in ((lambda d: d.update(count=5), "count 5"),
                             (lambda d: d["vulnerabilities"][0].pop("product"), "KeyError"),
                             (lambda d: d["vulnerabilities"][0].update(cveID="CVE-1"), "필수 필드"),
                             (lambda d: d["vulnerabilities"][1].update(cveID="CVE-2021-1000"), "겹침"),
                             (lambda d: d.pop("dateReleased"), "KeyError")):
            data = json.loads(kev_body([1000, 1001]))
            change(data)
            self.web.pages[KEV_URL] = lambda data=data: Response(json.dumps(data).encode())
            self.assertFails(item, text)

    def epss(self, text, day="2026-12-22"):
        item = source("epss", baseline={"records": 1})
        self.web.pages = {item["url"]: (302, f"epss_scores-{day}.csv.gz"),
                          f"https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz":
                              lambda: Response(gzip.compress(text.encode()), "binary/octet-stream")}
        return item

    def test_epss(self):
        head = "#model_version:v2026.06.15,score_date:2026-12-22T12:00:22Z\ncve,epss,percentile\n"
        self.assertTrue(self.run_source(self.epss(head + "CVE-1999-0001,0.04753,0.92332\n")), self.errors)
        self.assertEqual(self.run_state("epss")["dataDate"], "2026-12-22T12:00:22+00:00")
        self.assertFails(self.epss(head + "CVE-1999-0001,0.1,0.2\n", "2026-12-23"), "날짜와 score_date")
        for row, text in (("CVE-1999-0001,1.5,0.2", "범위 밖"), ("CVE-1999-0001,nan,0.2", "범위 밖"),
                          ("CVE-1999-0001,0.1", "ValueError"), ("CVE-1999-0001,0.1,0.2\nCVE-1999-0001,0.1,0.2", "겹침")):
            self.assertFails(self.epss(head + row + "\n"), text)
        self.assertFails(self.epss(head.replace("epss,p", "p,epss")), "머리줄")
        self.assertFails(self.epss(head + "CVE-1999-0001,0.1,0.2\n") | {"maxUnpackedBytes": 10}, "상한을 넘음")

    def test_ratio_drop(self):
        head = "#model_version:v1,score_date:2026-12-{}T00:00:00Z\ncve,epss,percentile\n"
        rows = lambda count: "".join(f"CVE-2020-{n},0.1,0.2\n" for n in range(10000, 10000 + count))
        self.assertTrue(self.run_source(self.epss(head.format(20) + rows(1000), "2026-12-20")), self.errors)
        self.assertTrue(self.run_source(self.epss(head.format(21) + rows(996), "2026-12-21")), self.errors)
        self.assertFails(self.epss(head.format(22) + rows(992), "2026-12-22"), "건수 급감")     # 조금씩 줄어도 최고 기록과 비교

    def test_catalogs(self):
        xml = ('<?xml version="1.0" encoding="UTF-8"?>{}<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Version="5.1" '
               'Date="2026-12-16"><Weaknesses><Weakness ID="79"/><Weakness ID="{}"/></Weaknesses><Groupings><Grouping ID="2"/></Groupings><Views><View ID="1"/></Views>'
               '</Weakness_Catalog>')
        item = source("cwe", baseline={"records": 2})

        def serve(text, name="cwec_v5.1.xml"):
            body = zipped([(name, text)])
            self.web.pages[item["url"]] = lambda: Response(body, "application/zip")
        serve(xml.format("", 80))
        self.assertTrue(self.run_source(item), self.errors)
        self.assertEqual(self.run_state("cwe")["counts"], {"records": 2, "categories": 1, "views": 1})
        for text, name, message in ((xml.format("<!DOCTYPE x>", 80), "cwec_v5.1.xml", "DTD"),
                                    (xml.format("", 79), "cwec_v5.1.xml", "겹침"),
                                    (xml.format("", 80).replace("Grouping", "Category"), "cwec_v5.1.xml", "요소가 없음"),
                                    (xml.format("", 80), "cwec_v5.0.xml", "Version"),
                                    (xml.format("", 80), "other.xml", "모르는 파일"),
                                    (xml.format("", 80)[:-5], "cwec_v5.1.xml", "ParseError"),
                                    (xml.format("", 80).encode("utf-16"), "cwec_v5.1.xml", "UnicodeDecodeError")):
            serve(text, name)
            self.assertFails(item, message)
        capec = source("capec", baseline={"records": 1})
        body = (b'<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Date="2023-01-24"><Attack_Patterns>'
                b'<Attack_Pattern ID="1"/></Attack_Patterns></Attack_Pattern_Catalog>')
        self.web.pages[capec["url"]] = lambda: Response(body, "text/xml")
        self.assertTrue(self.run_source(capec), self.errors)

    def test_go(self):
        item = source("go", baseline={"records": 2})
        body = lambda ident, status: json.dumps({"id": ident, "modified": "2026-01-01T00:00:00Z",
                                                 "database_specific": {"review_status": status}})

        def serve(index_ids, extra=(), at="2026-01-01T00:00:00Z"):
            index = json.dumps([{"id": ident, "modified": at} for ident in index_ids])
            data = zipped([("index/db.json", '{"modified": "2026-12-16T21:59:06Z"}'), ("index/vulns.json", index),
                           ("ID/GO-2020-0001.json", body("GO-2020-0001", "REVIEWED")),
                           ("ID/GO-2020-0002.json", body("GO-2020-0002", "UNREVIEWED")), *extra])
            self.web.pages[item["url"]] = lambda: Response(data, "application/zip")
        serve(["GO-2020-0001", "GO-2020-0002"])
        self.assertTrue(self.run_source(item), self.errors)
        self.assertEqual(self.run_state("go")["counts"], {"records": 2, "reviewed": 1, "unreviewed": 1})
        serve(["GO-2020-0001"])
        self.assertFails(item, "색인과 보고서")
        serve(["GO-2020-0001", "GO-2020-0002"], [("note.txt", "x")])
        self.assertFails(item, "모르는 파일")
        serve(["GO-2020-0001", "GO-2020-0002"], at="2026-01-02T00:00:00Z")
        self.assertFails(item, "색인과 보고서")
        serve(["GO-2020-0001", "GO-2020-0002"])
        self.assertFails(item | {"maxRecordBytes": 10}, "레코드가 너무 큼")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            serve(["GO-2020-0001", "GO-2020-0002"], [("ID/GO-2020-0002.json", body("GO-2020-0002", "UNREVIEWED"))])
        self.assertFails(item, "같은 경로가 두 번")


    @staticmethod
    def definition(title="CVE-2026-0001 a", test=None, kind="vulnerability", number="12", count=1, version="1.0-1", cves=()):
        test = f'<criterion comment="{test or title.partition(" ")[2]} DPKG is earlier than {version}"/>' * count
        refs = "".join(f'<reference source="CVE" ref_id="{cve}"/>' for cve in cves)
        return (f'<definition class="{kind}"><metadata><title>{title}</title><affected><platform>Debian GNU/Linux {number}</platform>'
                f'</affected>{refs}</metadata><criteria><criterion comment="all architecture"/><criteria>{test}</criteria></criteria></definition>')

    def debian(self, *items, made="2026-12-22T19:26:10.188-04:00", head="", other=None):
        item = source("debian", baseline={"records": 1})
        for release, number, body in (("bookworm", "12", items), ("trixie", "13", other or [self.definition(number="13"), self.definition("DSA-2-1 a", kind="patch", number="13")])):
            made = made if number == "12" else made.replace("T19", "T20")       # 가장 이른 시각이 기준일
            text = (f'<?xml version="1.0"?>{head}<oval_definitions xmlns="urn:x" xmlns:o="urn:y"><generator><o:timestamp>{made}</o:timestamp>'
                    f'</generator><definitions>{"".join(body)}</definitions></oval_definitions>')
            self.web.pages[item["url"].format(release=release)] = \
                lambda text=text: Response(bz2.compress(text.encode()), "application/x-bzip2")
        return item

    def test_debian(self):
        make = self.definition
        self.assertTrue(self.run_source(self.debian(make(), make("CVE-2026-0001 b", "b-data"), *[make("DSA-1-1 a", kind="patch", cves=["CVE-2026-0001"])] * 2)), self.errors)
        run = self.run_state("debian")
        self.assertEqual(run["counts"], {"records": 5, "bookworm": 2, "bookworm/DSA": 1, "trixie": 1, "trixie/DSA": 1})
        self.assertEqual(run["dataDate"], "2026-12-22T19:26:10+00:00")      # 뒤의 -04:00은 시간대가 아니다
        self.assertEqual(run["warnings"], ["bookworm: 제목과 검사 대상이 다른 정의: CVE-2026-0001 b / b-data"])
        for items, text in (([make(), make()], "정의가 겹침"), ([make(number="13")], "배포판이 다름"), ([make("DSA-1-1 a", kind="patch")], "bookworm: CVE 정의가 없음"),
                            ([make(), make("DSA-1-1 a", kind="patch"), make("DSA-1-1 a", kind="patch", version="2")], "정의가 겹침"),
                            ([make(), make("DSA-1-1 a", kind="patch"), make("DSA-1-1 a", kind="patch", cves=["CVE-2026-0001"])], "정의가 겹침"),
                            ([make(), make("DSA-1-1 a", kind="patch", cves=["CVE-1"])], "모양이 다름"), ([make(kind="patch")], "모양이 다름"),
                            ([make(), make("DSA-1-1x a", kind="patch")], "모양이 다름"), ([make(), make("DSA-1-1 a", kind="inventory")], "모양이 다름"),
                            ([make(count=0)], "모양이 다름"), ([make(count=2)], "모양이 다름"), ([make(kind="inventory")], "모양이 다름"),
                            ([make("CVE-2026-0001", "a")], "모양이 다름"), ([make("TEMP-1 a")], "모양이 다름")):
            self.assertFails(self.debian(*items), text)
        self.assertFails(self.debian(make(), other=["x"]), "trixie: CVE 정의가 없음")
        self.assertFails(self.debian(make(), other=[make(number="13")]), "모든 배포판에 보안 권고(DSA)가 없음")
        self.assertFails(self.debian(make(), make("CVE-2026-0002 a"), made="2026-12-23T19:26:10Z"), "표기가 바뀜")
        self.assertFails(self.debian(make(), make("CVE-2026-0002 a"), made="2026-12-21T19:26:10.188-04:00"), "bookworm가 과거로")
        self.assertFails(self.debian(make(), make("CVE-2026-0002 a"), made="2026-12-25T19:26:10.188-04:00"), "bookworm가 미래임")
        self.assertFails(self.debian(make(), head="<!DOCTYPE x>"), "DTD")
        for raw in (b"<oval_definitions><!ENTITY x></oval_definitions>", b"<oval_definitions>\0</oval_definitions>"):
            self.assertRaisesRegex(collect.Fail, "DTD", collect.parse_xml, raw, "oval_definitions")
        self.assertRaisesRegex(collect.Fail, "최상위 요소", collect.parse_xml, b"<other/>", "oval_definitions")
        self.assertFails(self.debian(make()) | {"maxUnpackedBytes": 10}, "상한을 넘음")
        item = self.debian(make())
        self.web.pages[item["url"].format(release="trixie")] = lambda: Response(bz2.compress(b"<oval_definitions/>")[:-4], "application/x-bzip2")
        self.assertFails(item, "EOFError")

    def test_debian_release_without_advisories(self):
        self.assertTrue(self.run_source(self.debian(self.definition())), self.errors)
        self.assertEqual(self.run_state("debian")["warnings"], ["bookworm: 보안 권고(DSA)가 하나도 없음"])

    def test_debian_release_drop(self):
        many = lambda count, number="12": [self.definition(f"CVE-2026-{1000 + n} a", number=number) for n in range(count)] + [
            self.definition("DSA-1-1 a", kind="patch", number=number)]
        self.assertTrue(self.run_source(self.debian(*many(400), other=many(400, "13"))), self.errors)
        self.assertEqual(self.store.read("debian")["max"]["records.bookworm"], 400)
        self.assertFails(self.debian(*many(150), other=many(700, "13")), "records.bookworm 건수 급감: 400 → 150")      # 합계는 늘었다
        path = self.root / "state/debian.json"          # 배포판별 최고 기록이 생기기 전의 상태로 되돌린다
        old = json.loads(path.read_text())
        old["max"] = {key: value for key, value in old["max"].items() if not key.startswith("records.")}
        path.write_text(json.dumps(old))
        self.assertFails(self.debian(*many(150), other=many(700, "13")), "records.bookworm 건수 급감: 400 → 150")

    def alpine(self, packages=None, stamps=("1798059562",), body=None, **changes):
        item = source("alpine", baseline={"records": 1}, releases=["v3.22"], repositories=["main"])
        packages = packages or [{"pkg": {"name": "a", "secfixes": {"1.0-r0": ["CVE-2026-0001 XSA-1", "CVE-2026-0002"], "0": ["CVE-2026-0003"]}}}]
        body = json.dumps({"distroversion": "v3.22", "reponame": "main", "packages": packages if body is None else body} | changes).encode()
        self.web.pages = {item["url"] + "last-update": [lambda stamp=stamp: Response(stamp.encode() + b"\n", "application/octet-stream") for stamp in stamps],
                          item["url"] + "v3.22/main.json": lambda: Response(body)}
        return item

    def test_alpine(self):
        self.assertTrue(self.run_source(self.alpine()), self.errors)
        run = self.run_state("alpine")
        self.assertEqual(run["counts"], {"records": 3, "v3.22/main": 3})
        self.assertEqual(run["dataDate"], "2026-12-23T20:59:22+00:00")
        self.assertEqual([file["name"] for file in run["files"]], ["last-update", "v3.22-main.json"])
        package = {"pkg": {"name": "a", "secfixes": {"1-r0": ["CVE-2026-0001"]}}}
        self.assertFails(self.alpine(stamps=("1798059562", "1798059563")), "자료가 바뀜")
        self.assertFails(self.alpine(stamps=("1798059561",)), "과거로 돌아감")
        for bad in ("<html>", "179805956", "17980595620"):
            self.assertFails(self.alpine(stamps=(bad,)), "last-update의 모양")
        item = self.alpine()
        self.web.pages[item["url"] + "v3.22/main.json"] = lambda: Response(b'{"packages": [], "packages": []}')
        self.assertFails(item, "같은 키가 두 번")
        self.assertFails(self.alpine(packages=[{"pkg": {"name": "", "secfixes": {}}}]), "항목의 모양")
        self.assertFails(self.alpine(body=[]), "없거나 겹침")
        self.assertFails(self.alpine(packages=[{"pkg": {"name": 7, "secfixes": {}}}]), "항목의 모양")
        self.assertFails(self.alpine(packages=[{"pkg": {"name": "a", "secfixes": {"1-r0": ["CVE-2026-0001"]}}}]), "records.v3.22/main 건수 급감: 3 → 1")
        self.assertFails(self.alpine([package, package]), "없거나 겹침")
        self.assertFails(self.alpine(distroversion="v3.23"), "배포판이나 저장소")
        self.assertFails(self.alpine(reponame="community"), "배포판이나 저장소")
        for bad in ([], {"1-r0": []}, {"1-r0": "CVE-2026-0001"}, {"1-r0": [None]}, {"1-r0": [7]}, {"1-r0": [""]}, {"": ["CVE-2026-0001"]}):
            self.assertFails(self.alpine([{"pkg": {"name": "a", "secfixes": bad}}]), "항목의 모양")


class GitTest(Base):
    """실제 git으로 시험한다. 주소 허용 검사만 로컬 저장소에 맞춘다."""

    def setUp(self):
        super().setUp()
        self.upstream = self.root / "upstream"
        self.upstream.mkdir()
        self.item = source("rustsec", git=f"file://{self.upstream}", baseline={"records": 1})
        options = ["protocol.file.allow=always" if value == "protocol.https.allow=always" else value for value in collect.GIT_OPTIONS]
        for patch in (mock.patch.object(collect, "GIT_OPTIONS", options), mock.patch.object(collect, "allowed", lambda *a: True)):
            patch.start()
            self.addCleanup(patch.stop)
        self.git("init", "-q", "-b", "main")
        self.day = datetime(2026, 11, 1, tzinfo=UTC)

    def git(self, *arguments, **environment):
        return subprocess.run(["git", "-C", self.upstream, "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
                              check=True, capture_output=True, text=True, env=os.environ | environment).stdout.strip()

    def commit(self, ident, path=None, body=None):
        file = self.upstream / (path or f"crates/x/{ident}.md")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(body or f'```toml\n[advisory]\nid = "{ident}"\n```\n\n# x\n')
        self.day += timedelta(days=5)
        stamp = self.day.isoformat()
        self.git("add", ".")
        self.git("commit", "-qm", ident, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
        return self.git("rev-parse", "HEAD")

    def test_fast_forward(self):
        for number in range(1, 5):
            head = self.commit(f"RUSTSEC-2020-000{number}")
        self.assertTrue(self.run_source(self.item), self.errors)
        run = self.run_state("rustsec")
        self.assertEqual((run["git"]["commit"], run["counts"]["records"]), (head, 4))
        self.assertTrue(self.run_source(self.item), self.errors)            # 바뀐 것 없음
        self.assertEqual(len(self.store.read("rustsec")["runs"]), 1)
        self.commit("RUSTSEC-2020-0005")
        head = self.commit("CVE-2020-0001", "rust/std/CVE-2020-0001.md")
        self.assertTrue(self.run_source(self.item), self.errors)
        run = self.run_state("rustsec")
        self.assertEqual((run["git"]["commit"], run["counts"]["rust"], run["counts"]["records"]), (head, 1, 6))
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 0)
        shutil.rmtree(self.root / "raw/git")                                # 작업 위치를 잃어도 조상 확인은 한다
        self.commit("RUSTSEC-2020-0006")
        self.assertTrue(self.run_source(self.item), self.errors)

    def test_rewritten_history(self):
        first = self.commit("RUSTSEC-2020-0001")
        old = self.commit("RUSTSEC-2020-0002")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.git("reset", "-q", "--hard", first)
        new = self.commit("RUSTSEC-2020-0003")
        self.assertFails(self.item, "이어지지 않음")
        entry = {"source": "rustsec", "key": "commit", "from": old, "to": first}
        self.assertTrue(self.run_source(self.item, rebaseline=[entry]), self.errors)
        self.assertEqual(self.run_state("rustsec")["git"]["commit"], new)

    def test_history_reset_far_back(self):
        first = self.commit("RUSTSEC-2020-0001")
        self.day += timedelta(days=60)
        old = self.commit("RUSTSEC-2020-0002")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.git("reset", "-q", "--hard", first)
        self.assertFails(self.item, "이어지지 않음")
        entries = [{"source": "rustsec", "key": "commit", "from": old, "to": first},
                   {"source": "rustsec", "key": "records", "from": 2, "to": 1}]
        self.assertTrue(self.run_source(self.item, rebaseline=entries), self.errors)

    def test_recovers_from_killed_git_and_damage(self):
        self.commit("RUSTSEC-2020-0001")
        self.assertTrue(self.run_source(self.item), self.errors)
        repository = self.root / "raw/git/rustsec"
        self.commit("RUSTSEC-2020-0002")
        (repository / "shallow.lock").write_text("")            # 강제로 끝난 git이 남긴 잠금
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.run_state("rustsec")["counts"]["records"], 2)
        data = self.store.read("rustsec")
        tree = data["runs"][-1]["git"]["tree"]
        data["runs"][-1]["git"]["tree"] = "0" * 40              # 기록과 다른 트리
        self.write("rustsec", data)
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)
        data["runs"][-1]["git"]["tree"] = tree
        self.write("rustsec", data)
        self.assertTrue(self.run_source(self.item, force=False), self.errors)
        pack = max(repository.glob("objects/pack/*.pack"), key=lambda path: path.stat().st_mtime)
        pack.chmod(0o644)
        data = bytearray(pack.read_bytes())
        data[-24] ^= 0xFF                                       # 커밋과 트리는 멀쩡하고 마지막 파일 내용만 깨진 경우
        pack.write_bytes(data)
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)
        self.assertFalse(repository.exists())
        self.assertEqual(len(list(self.root.glob("raw/quarantine/objects/*/rustsec/HEAD"))), 2)     # 지우지 않고 옮긴다
        hidden = self.upstream.rename(self.root / "hidden")
        self.assertFails(self.item, "fetch 실패")
        hidden.rename(self.upstream)
        self.assertTrue(self.run_source(self.item, force=False), self.errors)       # 간격 안이고 폴더가 있어도 다시 받는다
        self.assertEqual(self.run_state("rustsec")["checkedAt"], self.now.isoformat())
        self.assertTrue((repository / "refs/koda/pinned").is_file())
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 0)

    def test_verify_does_not_blame_the_repository_for_a_broken_git(self):
        self.commit("RUSTSEC-2020-0001")
        self.assertTrue(self.run_source(self.item), self.errors)
        (self.root / "bin").mkdir()
        (self.root / "bin/git").write_text("#!/bin/sh\nexit 69\n")
        (self.root / "bin/git").chmod(0o755)
        with self.store.lock(), mock.patch.dict(os.environ, PATH=str(self.root / "bin")), self.assertRaises(collect.Fail):
            collect.verify(self.store)
        self.assertTrue((self.root / "raw/git/rustsec/refs/koda/pinned").is_file())

    def test_broken_repository_does_not_reach_the_outer_one(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        self.commit("RUSTSEC-2020-0001")
        self.assertTrue(self.run_source(self.item), self.errors)
        (self.root / "raw/git/rustsec/HEAD").write_text("")
        self.assertFails(self.item, "not a git repository")
        self.assertFalse((self.root / ".git/refs/koda").exists())
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)
        self.assertTrue(self.run_source(self.item, force=False), self.errors)

    def test_github_wording_for_an_empty_shallow_range(self):
        self.commit("RUSTSEC-2020-0001")
        self.assertTrue(self.run_source(self.item), self.errors)
        real = collect.git

        def git(folder, *arguments, **options):
            if any(value.startswith("--shallow-since") for value in arguments):
                raise collect.Fail("git fetch 실패: fatal: error processing shallow info: 4")
            return real(folder, *arguments, **options)
        with mock.patch.object(collect, "git", git):
            self.assertTrue(self.run_source(self.item), self.errors)

    def test_options_block_proxy_and_redirect(self):
        for option in ("http.proxy=", "http.followRedirects=false", "transfer.fsckObjects=true", "protocol.allow=never", "credential.helper="):
            self.assertIn(option, collect.GIT_OPTIONS)

    def test_rejects(self):
        self.commit("RUSTSEC-2020-0001")
        for ident, path, body, text in (("a", "unknown.bin", "x", "모르는 파일"),
                                        ("b", "crates/x/RUSTSEC-2020-0009.md", '```toml\n[advisory]\nid = "RUSTSEC-2020-0008"\n```\n', "id가 다름"),
                                        ("c", "crates/x/RUSTSEC-2020-0009.md", "# 머리말 없음", "TOML 머리말")):
            self.commit(ident, path, body)
            self.assertFails(self.item, text)
            (self.upstream / path).unlink()
        link = self.upstream / "crates/x/RUSTSEC-2020-0007.md"
        link.symlink_to("/etc/passwd")
        self.commit("d", "crates/x/RUSTSEC-2020-0006.md", '```toml\n[advisory]\nid = "RUSTSEC-2020-0006"\n```\n')
        self.assertFails(self.item, "일반 파일이 아니거나")
        self.assertFails(self.item | {"maxBytes": 10}, "크기의 합이 상한")
        link.unlink()
        self.commit("RUSTSEC-2020-0002")
        self.assertFails(self.item | {"maxRecordBytes": 10}, "너무 큼")
        with mock.patch.object(collect, "allowed", lambda *a: False):
            self.assertFails(self.item, "허용되지 않은 주소")

    def test_environment_is_isolated(self):
        home = self.root / "home"
        home.mkdir()
        (home / ".gitconfig").write_text('[url "file:///nowhere/"]\n insteadOf = file:///\n[http]\n proxy = http://127.0.0.1:9\n')
        self.commit("RUSTSEC-2020-0001")
        poison = {"HOME": str(home), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "url.file:///nowhere/.insteadOf",
                  "GIT_CONFIG_VALUE_0": "file:///", "GIT_DIR": "/nowhere", "https_proxy": "http://127.0.0.1:9"}
        with mock.patch.dict(os.environ, poison), mock.patch("subprocess.run", wraps=subprocess.run) as run:
            self.assertTrue(self.run_source(self.item), self.errors)
        for call in run.call_args_list:
            self.assertEqual(set(call.kwargs["env"]), {"PATH", "HOME", "LC_ALL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT",
                                                        "GIT_CEILING_DIRECTORIES"})

    def test_ghsa(self):
        item = source("ghsa", git=self.item["git"], baseline={"records": 1})
        path = "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json"
        self.commit("x", path, '{"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2026-01-01T00:00:00Z", "withdrawn": "2026-01-01T00:00:00Z"}')
        self.commit("y", "advisories/unreviewed/2021/a.json", "읽지 않음")
        self.assertTrue(self.run_source(item), self.errors)
        self.commit("z", path.replace("5v3q", "5v3r"), '{"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2026-01-01T00:00:00Z"}')
        self.assertFails(item, "id가 다름")
        self.assertEqual(self.run_state("ghsa")["counts"], {"records": 1, "withdrawn": 1})


# ── KISA ──────────────────────────────────────────────────────────────────

class KisaTest(Base):
    def setUp(self):
        super().setUp()
        self.item = source("kisa", boards=[{"id": "B0000133", "name": "보안공지", "menuNo": "205020"}], maxMissing=2, maxBodyFailed=2,
                           baseline={"B0000133": 1})
        self.posts, self.broken, self.views, self.image = {}, {}, 0, b"PNG"
        self.web.open = self.answer
        self.extra = {}

    def add(self, *numbers, day="2020-01-01", **fields):
        for number in numbers:
            self.posts[str(number)] = {"title": f"공지 {number}", "date": day, "body": f"본문 {number}", "files": ""} | fields

    def list_html(self, page):
        chosen = list(self.posts.items())[(page - 1) * 2:page * 2]
        rows = "".join(f'<tr><td class="num">1</td><td class="sbj tal"><a href="/kr/bbs/view.do?searchCnd=&amp;nttId={ident}">\n '
                       f'{post["title"]}\n</a></td><td class="date">{post["date"]}</td></tr>' for ident, post in chosen)
        return f"<span>총 게시물 <strong>{len(self.posts) + self.extra.get('total', 0):,} </strong>건</span><table>{rows}</table>"

    def view_html(self, ident):
        self.views += 1
        post = self.posts.get(ident) or self.extra.get(ident) or {"title": "", "date": "", "body": "", "files": ""}
        number = ident if ident in self.posts or ident in self.extra else "0"
        return (f'<input type="hidden"\n name="nttId"\n value="{number}" /><input type="hidden" name="bbsId" value="B0000133" />'
                f'<div class="b_title"><h2>{post["title"]}</h2><span>{post["date"]}</span></div>{post["files"]}'
                f'<div class="content_html">{post["body"]}</div>\n<!-- SNS 공유 --><nav></nav><!-- 조회수 {self.views} -->')

    def answer(self, request, timeout):
        url = request.full_url
        self.web.requests.append(url)
        query = dict(part.split("=") for part in url.partition("?")[2].split("&"))
        if "list.do" in url:
            return Response(self.list_html(int(query["pageIndex"])).encode(), "text/html;charset=utf-8")
        if "view.do" in url:
            if query["nttId"] in self.broken:
                return Response("<!-- 시스템 에러 -->".encode(), "text/html")
            return Response(self.view_html(query["nttId"]).encode(), "text/html")
        if self.image is None:
            raise urllib.error.HTTPError(url, 404, "x", Message(), io.BytesIO())
        return Response(self.image, "image/png")

    def index(self, number):
        return self.store.read("kisa-index")["posts"][f"B0000133/{number}"]

    def viewed(self):
        found = [url.rpartition("=")[2] for url in self.web.requests if "view.do" in url]
        self.web.requests.clear()
        return sorted(found)

    def later(self, **delta):
        self.now += timedelta(**delta)
        self.web.requests.clear()

    def test_collect_and_recheck(self):
        self.add(1, 2, 3)
        self.add(4, day="2026-12-20", title="A &lt;b&gt; &amp;  C")
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.viewed(), ["1", "2", "3", "4"])
        self.assertEqual(self.index(4)["title"], "A <b> & C")
        self.assertEqual(self.run_state("kisa")["counts"]["records"], 4)
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.viewed(), ["4"])                  # 최근 글만 다시 확인
        self.assertEqual(len(self.index(4)["originals"]), 1)    # 조회수만 바뀐 글은 새로 저장하지 않음
        self.posts["4"]["body"] = "고친 본문"
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(len(self.index(4)["originals"]), 2)
        self.later(days=31)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.viewed(), ["1", "2", "3", "4"])

    def test_title_change_forces_recheck(self):
        self.add(1, 2)
        self.run_source(self.item)
        self.posts["1"]["title"] = "바뀐 제목"
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual((self.viewed(), self.index(1)["title"]), (["1"], "바뀐 제목"))

    def test_temporary_gap_is_not_deletion(self):
        self.add(1, 2, 3)
        self.run_source(self.item)
        kept = self.posts.pop("2")
        self.extra["2"] = kept
        self.later(hours=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual((self.index(2)["state"], self.viewed()), ("missing", []))
        self.posts["2"] = self.extra.pop("2")
        self.later(days=2)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual((self.index(2)["state"], self.viewed()), ("present", ["2"]))
        self.assertNotIn("missingSince", self.index(2))

    def test_unlisted_then_deleted(self):
        self.add(1, 2, 3)
        self.run_source(self.item)
        original = self.index(2)["originals"]
        self.extra["2"] = self.posts.pop("2")
        self.later(days=1)
        self.run_source(self.item)
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.index(2)["state"], "unlisted")
        del self.extra["2"]
        self.later(days=31)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual((self.index(2)["state"], self.index(2)["originals"]), ("deleted", original))
        self.assertIn(original[0]["sha256"], self.objects())
        self.add(2)
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.index(2)["state"], "present")

    def test_mass_disappearance_is_not_recorded(self):
        self.add(*range(1, 7))
        self.run_source(self.item)
        for number in ("1", "2", "3"):
            del self.posts[number]
        self.later(days=1)
        before = (self.root / "state/kisa-index.json").read_bytes()
        self.assertFails(self.item, "목록에서 빠진 글이 3건")
        self.assertEqual(before, (self.root / "state/kisa-index.json").read_bytes())
        accepted = {"kisa": {"kisa_missing": {"B0000133/1"}}}
        self.assertTrue(self.run_source(self.item, accepted=accepted), self.errors)

    def test_incomplete_list_changes_nothing(self):
        self.add(1, 2, 3)
        self.run_source(self.item)
        self.extra["total"] = 1
        self.later(days=1)
        self.assertFails(self.item, "총 게시물 4건인데 목록에서 3건")
        self.assertEqual(self.index(1)["state"], "present")

    def test_failed_posts(self):
        self.add(*range(1, 8))
        self.broken = {"2", "3"}
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn("본문을 받지 못함: B0000133/2", self.output)
        self.assertEqual(self.index(2)["bodyError"]["since"], "2026-12-23T15:00:00+00:00")
        self.broken = {"2", "3", "4"}
        self.posts["4"]["title"] = "바뀜"
        self.later(days=1)
        self.assertFails(self.item, "본문을 받지 못한 글이 3건")
        self.assertEqual(self.index(2)["bodyError"]["since"], "2026-12-23T15:00:00+00:00")
        self.assertEqual(len(self.index(4)["originals"]), 1)
        accepted = {"kisa": {"kisa_body_failed": {"B0000133/2"}}}
        self.assertTrue(self.run_source(self.item, accepted=accepted), self.errors)
        self.broken = set()
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertNotIn("bodyError", self.index(2))

    def test_errors_of_delisted_posts_do_not_stop_collection(self):
        self.item["maxMissing"] = 9
        self.add(*range(1, 10))
        self.assertTrue(self.run_source(self.item), self.errors)
        for number in range(1, 7):
            self.extra[str(number)] = self.posts.pop(str(number))
        self.broken = {str(number) for number in range(1, 7)}
        for _ in range(4):
            self.later(days=1)
            self.assertTrue(self.run_source(self.item), self.errors)
        self.assertIn("목록에서 빠짐(missing): B0000133/1: 상세 화면 형식이 다름", self.output)
        self.broken = set()
        self.later(days=1)
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual((self.index(1)["state"], "bodyError" in self.index(1)), ("unlisted", False))

    def test_listed_post_is_never_deleted(self):
        self.add(1, 2)
        self.run_source(self.item)
        self.posts["1"]["title"] = "바뀜"
        real = self.view_html
        self.view_html = lambda ident: real("없음" if ident == "1" else ident)
        self.later(days=1)
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.index(1)["state"], "present")
        self.assertIn("없는 글이라고 답함", self.output)

    def test_known_bad_posts_do_not_look_like_an_outage(self):
        self.item["maxBodyFailed"] = 9
        self.add(*range(1, 12))
        for bad in ({"1", "2", "3", "4"}, {"1", "2", "3", "4", "5", "6", "7"}):     # 네 건씩 나뉘어 알려진 뒤
            self.broken = bad
            self.later(days=31)
            self.assertTrue(self.run_source(self.item), self.errors)
        self.later(days=1)
        self.assertTrue(self.run_source(self.item), self.errors)

    def test_list_that_changes_while_reading_is_read_again(self):
        self.add(1, 2, 3)
        real, calls = self.list_html, []

        def moving(page):
            calls.append(page)
            if len(calls) == 2:
                self.add(4)
            return real(page)
        self.list_html = moving
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual((calls, self.run_state("kisa")["counts"]["records"]), ([1, 2, 1, 2], 4))

    def test_progress_is_saved_and_unseen_posts_come_first(self):
        self.add(*range(100, 250))
        self.run_source(self.item)
        self.add(1, 300)
        self.later(days=31)
        with mock.patch.object(self.store, "write", wraps=self.store.write) as write:
            self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(sum(call.args[0] == "kisa-index" for call in write.call_args_list), 4)      # 처음, 100건째, 받기 끝, 원본 확인 뒤
        viewed = [url.rpartition("=")[2] for url in self.web.requests if "view.do" in url]
        self.assertEqual(viewed[:2], ["1", "300"])

    def test_attachment_change_is_a_change(self):
        self.add(1, day="2026-12-20")
        self.run_source(self.item)
        self.posts["1"]["files"] = """<a onclick="fileDown('a','1','B0000133')" title="x.pdf 파일 다운로드">x</a>"""
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(len(self.index(1)["originals"]), 2)

    def test_list_is_read_again_after_a_transient_error(self):
        self.add(1, 2, 3)
        real, count = self.list_html, []
        self.list_html = lambda page: (count.append(page), "<!-- 시스템 에러 -->" if len(count) == 2 else real(page))[1]
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(count, [1, 2, 2])
        self.list_html = lambda page: "<!-- 시스템 에러 -->"
        self.later(days=1)
        self.assertFails(self.item, "총 게시물 수가 없음")
        self.assertTrue(list((self.root / "raw/quarantine/kisa").glob("*/*")))

    def test_first_run_has_a_floor(self):
        self.add(1, 2, 3)
        self.item["baseline"] = {"B0000133": 6}
        self.assertFails(self.item, "첫 수집 기준보다 적음")
        folder = self.root / "kisa/B0000133"
        folder.mkdir(parents=True)
        (folder / "index.json").write_text(json.dumps({"notices": [{"nttId": "9", "noticeDate": "2019-01-01", "title": "지워진 글"}]}))
        self.item["baseline"] = {"B0000133": 5}
        self.assertFails(self.item, "기존 추출본이 없음", legacy=self.root / "kisa")

    def test_clock_that_was_ahead(self):
        self.add(1, 2, 3)
        self.now += timedelta(days=365)
        self.run_source(self.item)
        self.extra["3"] = self.posts.pop("3")
        self.run_source(self.item)
        self.now = NOW
        self.web.requests.clear()
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(self.viewed(), ["1", "2", "3"])

    def test_images_are_recovered_and_kept(self):
        self.add(1, body='글<img src="/utl/web/imageSrc.do?path=가"><img src="/utl/web/imageSrc.do?path=b">')
        self.add(2)
        self.assertTrue(self.run_source(self.item), self.errors)
        images = self.index(1)["images"]
        self.assertTrue(images[0]["url"].endswith("?path=%EA%B0%80"))
        self.store.object(images[0]["sha256"]).unlink()
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.viewed(), ["1"])                          # 이미지를 잃은 글만 다시 확인
        self.assertTrue(self.store.good(images[0]["sha256"]))
        self.posts["1"] |= {"body": "그림을 뺀 본문", "title": "고침"}
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual([image["former"] for image in self.index(1)["images"]], [True, True])
        self.assertIn(images[0]["sha256"], self.store.referenced(self.store.runs()))

    def test_lost_image_is_recorded_and_restored(self):
        for image in (None, b"OTHER"):
            with self.subTest(image=image):
                self.image = b"PNG"
                self.add(1, body=f'글<img src="/utl/web/imageSrc.do?path={image}">')
                self.assertTrue(self.run_source(self.item), self.errors)
                self.later(days=31)
                self.assertTrue(self.run_source(self.item), self.errors)
                digest = sha(b"PNG")
                backup = self.store.object(digest).rename(self.root / "backup")
                self.image = image
                self.later(minutes=1)
                self.assertTrue(self.run_source(self.item, force=False), self.errors)
                old = next(item for item in self.index(1)["images"] if item.get("sha256") == digest)
                self.assertTrue(old["former"] and old["lost"])
                self.assertIn("손상되어 잃은 원본", self.output)
                backup.rename(self.store.object(digest))                # 백업에서 되돌림
                self.later(minutes=1)
                self.assertTrue(self.run_source(self.item), self.errors)
                self.assertNotIn("잃은 원본", self.output)
                self.assertIn(digest, self.store.referenced(self.store.runs()))

    def test_lost_original_of_a_deleted_post_is_settled(self):
        self.add(1, 2, 3)
        self.run_source(self.item)
        del self.posts["3"]
        for _ in range(2):
            self.later(days=1, minutes=1)
            self.run_source(self.item)
        self.assertEqual(self.index(3)["state"], "deleted")
        self.store.object(self.index(3)["originals"][0]["sha256"]).unlink()
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False), self.errors)
        self.assertIn("손상되어 잃은 원본: B0000133/3", self.output)
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.web.requests, [])                         # 확정됐으므로 다시 건너뛴다

    def test_lost_original_is_recorded_once(self):
        self.add(1)
        self.run_source(self.item)
        digest = self.index(1)["originals"][0]["sha256"]
        self.store.object(digest).unlink()
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertIn("lost", self.index(1)["originals"][0])
        self.assertIn(f"손상되어 잃은 원본: B0000133/1: {digest}", self.output)
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 0)
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.viewed(), [])
        (self.root / "state/kisa-index.json").unlink()
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)

    def test_outage_stops_early_and_resumes(self):
        self.add(*range(1, 20))
        self.broken = {str(number) for number in range(5, 20)}
        self.assertFails(self.item, "연달아 실패")
        self.assertLess(len(set(self.viewed())), 12)
        saved = {number for number in range(1, 20) if self.index(number)["originals"]}
        self.assertTrue(saved)
        self.broken = set()
        self.later(minutes=5)
        self.assertTrue(self.run_source(self.item), self.errors)
        self.assertEqual(set(self.viewed()), {str(number) for number in range(1, 20)} - {str(number) for number in saved})

    def test_lost_original_is_fetched_again(self):
        self.add(1, 2)
        self.run_source(self.item)
        path = self.store.object(self.index(1)["originals"][0]["sha256"])
        path.chmod(0o644)
        path.write_bytes(b"broken")
        with self.store.lock(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(collect.verify(self.store), 1)
        self.later(minutes=1)
        self.assertTrue(self.run_source(self.item, force=False))
        self.assertEqual(self.viewed(), ["1"])
        self.assertTrue(self.store.good(self.index(1)["originals"][-1]["sha256"]))

    def test_legacy_extract(self):
        folder = self.root / "kisa/B0000133"
        folder.mkdir(parents=True)
        (folder / "index.json").write_text(json.dumps({"notices": [
            {"nttId": "1", "noticeDate": "2020-01-01", "title": "공지 1"}, {"nttId": "9", "noticeDate": "2019-01-01", "title": "지워진 글"}]}))
        for name in ("1", "9"):
            (folder / f"{name}.html").write_text("추출본")
        self.add(1, 2)
        self.assertTrue(self.run_source(self.item, legacy=self.root / "kisa"), self.errors)
        self.assertEqual((self.index(9)["state"], self.index(9)["originals"][0]["form"]), ("missing", "extract"))
        self.assertNotIn("form", self.index(1)["originals"][0])
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.index(9)["state"], "deleted")

    def test_index_is_restored_from_last_run(self):
        self.add(1, 2)
        self.run_source(self.item)
        (self.root / "state/kisa-index.json").unlink()
        self.later(days=1)
        self.assertTrue(self.run_source(self.item))
        self.assertEqual(self.viewed(), [])

    def test_images_and_attachments(self):
        call = """<a onclick="fileDown('Elqw4-x','691','B0000133')" href="javascript:void(0)" title="보고서.pdf 파일 다운로드"><span>보고서.pdf</span></a>"""
        self.add(1, body='<img src="data:image/png;base64,AA"><img src="/utl/web/imageSrc.do?path=a&amp;b=c">'
                         '<img src="http://192.168.103.46:9000/x.jpg"></div></div>', files=f'<div class="attach">{call}</div>')
        self.assertTrue(self.run_source(self.item), self.errors)
        post = self.index(1)
        self.assertEqual(post["attachments"], [{"atchFileId": "Elqw4-x", "fileSn": "691", "name": "보고서.pdf"}])
        self.assertEqual([image["url"] for image in post["images"]],
                         ["https://www.boho.or.kr/utl/web/imageSrc.do?path=a&b=c", "http://192.168.103.46:9000/x.jpg"])
        self.assertIn(post["images"][0]["sha256"], self.objects())
        self.assertIn("허용되지 않은 주소", post["images"][1]["error"])
        self.assertFalse([url for url in self.web.requests if "FileDown" in url or "192.168" in url])

    def test_view_is_strict(self):
        self.add(1)
        good = self.view_html("1")
        read = lambda text: collect.read_view(text, "B0000133", "1", "공지 1", "2020-01-01")
        self.assertEqual(read(good)["attachments"], [])
        for old, new in (('value="1"', 'value="2"'), ("공지 1", "다른 제목"), ("2020-01-01", "2020-01-02"),
                         ("본문 1", " &nbsp; "), ("B0000133", "B0000302"), ("<!-- SNS 공유 -->", ""), ('value="1"', 'value="0"')):
            self.assertIn(old, good)
            with self.assertRaises(collect.Fail, msg=new):
                read(good.replace(old, new))
        self.assertIsNone(read(self.view_html("없음")))

    def test_list_is_strict(self):
        self.add(1, 2)
        total, rows = collect.list_page(self.list_html(1))
        self.assertEqual((total, rows["1"]), (2, ("공지 1", "2020-01-01")))
        other = ('<td class="date" data-label="심각도 :"><span> High </span></td><td class="date" data-label="CVSS :"> 8.4 </td>'
                 '<td class="date" data-label="게시일 :">\n 2020-01-01 </td>')      # 취약점 정보 게시판의 표
        self.assertEqual(collect.list_page(self.list_html(1).replace('<td class="date">2020-01-01</td>', other)), (total, rows))
        for old, new in (("총 게시물", "합계"), ('<td class="date">2020-01-01</td></tr></table>', "</tr></table>")):
            with self.assertRaises(collect.Fail):
                collect.list_page(self.list_html(1).replace(old, new))


if __name__ == "__main__":
    unittest.main()
