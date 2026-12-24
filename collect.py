#!/usr/bin/env python3
"""취약점 자료 수집기 (설계서 6절 L0 수집, 9.1절 수집 검증). 표준 라이브러리만 쓴다.

  python3 collect.py [출처 …] [--force]   수집. 출처를 적지 않으면 전부
  python3 collect.py --status             출처별 기준일, 경과일, 마지막 실패
  python3 collect.py --verify             보관 중인 원본 전체의 해시 점검
  python3 collect.py --backup 폴더        다른 디스크의 폴더에 백업하고 다시 읽어 확인

종료 코드: 0 성공, 1 실패·오래된 출처나 손상된 원본이 있음, 2 실행하지 못함
"""
from __future__ import annotations

import argparse
import bz2
import codecs
import csv
import fcntl
import gzip
import hashlib
import html as htmllib
import http.client
import json
import os
import re
import shutil
import string
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

ROOT = Path(__file__).resolve().parent
CHUNK = 1 << 20
KEEP_RUNS = 3
MAX_DROP = 0.005            # 건수 급감과 첫 수집 기준의 허용 비율
MAX_SECONDS = 3600          # 요청 하나(또는 git 명령 하나)의 전체 시간 상한
MIN_FREE_BYTES = 10 * 10**9
BACKUP_DAYS = 7
WORKERS = min(6, os.cpu_count() or 1)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
DSA = re.compile(r"DSA-[0-9]+-[0-9]+")
SHA256 = re.compile(r"[0-9a-f]{64}")


class Fail(Exception):
    """검사 실패. 그 출처의 이전 원본과 상태는 그대로 남는다."""


class NotFound(Fail):
    """HTTP 404."""


def need(condition, message):
    if not condition:
        raise Fail(message)


def utc(text: str) -> str:
    """시각을 UTC 초 단위 글자로 바꾼다. 같은 형식이라 글자 순서가 시간 순서와 같다."""
    value = datetime.fromisoformat(text)
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="seconds")


def age(then: str, now: datetime) -> timedelta:
    return now - datetime.fromisoformat(then)


def file_sha(path: Path) -> str:
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def saved_items(post: dict) -> list[dict]:
    """KISA 글에서 원본이 있어야 하는 항목. 손상되어 잃은 것(lost)은 뺀다."""
    return [item for item in post["originals"] + post.get("images", []) if "sha256" in item and "lost" not in item]


# ── 저장소 ────────────────────────────────────────────────────────────────

class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.state, self.raw = self.root / "state", self.root / "raw"
        self.tmp = self.raw / "tmp"
        self.count = 0

    @contextmanager
    def lock(self):
        with open(self.root / ".collector.lock", "a") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Fail("다른 수집·점검이 실행 중입니다") from None
            shutil.rmtree(self.tmp, ignore_errors=True)
            for folder in (self.state, self.tmp, self.raw / "objects"):
                folder.mkdir(parents=True, exist_ok=True)
            try:
                yield
            finally:
                shutil.rmtree(self.tmp, ignore_errors=True)
                self.trim()

    def temp(self) -> Path:
        self.count += 1
        return self.tmp / str(self.count)

    def object(self, sha: str) -> Path:
        need(SHA256.fullmatch(sha), f"SHA-256이 아님: {sha!r}")
        return self.raw / "objects" / sha[:2] / sha

    def good(self, sha: str) -> bool:
        try:
            return file_sha(self.object(sha)) == sha
        except OSError:         # 없거나 읽지 못하면 손상된 것과 같다
            return False

    def put(self, path: Path, sha: str):
        """검사를 통과한 파일을 옮긴다. 같은 내용이 멀쩡하게 있으면 버린다."""
        target = self.object(sha)
        if target.exists():
            if self.good(sha):
                path.unlink()
                return
            self.quarantine("objects", [target])
        target.parent.mkdir(exist_ok=True)
        with open(path, "rb") as file:
            os.fsync(file.fileno())
        path.chmod(0o444)
        path.replace(target)

    def quarantine(self, name: str, paths: list[Path]):
        """실행마다 폴더 하나. 손상된 객체(objects)는 원래 이름으로 옮기고 지우지 않는다."""
        folder = self.raw / "quarantine" / name / datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        folder.mkdir(parents=True)
        for path in paths:
            path.replace(folder / (path.name if name == "objects" else file_sha(path)))

    def scan(self) -> tuple[set[str], list[str]]:
        """객체를 모두 다시 읽어 멀쩡한 것과 손상된 것으로 나눈다. 손상된 것은 격리 폴더로 옮긴다."""
        good, damaged = set(), []
        for path in sorted((self.raw / "objects").glob("*/*")):
            if SHA256.fullmatch(path.name):
                if self.good(path.name):
                    good.add(path.name)
                else:
                    damaged.append(path)
        if damaged:
            self.quarantine("objects", damaged)
        return good, [path.name for path in damaged]

    def trim(self):
        """검사에 실패한 받은 파일은 출처마다 최근 2회분, 최대 30일만 둔다."""
        old = (datetime.now(UTC) - timedelta(days=30)).strftime("%Y%m%d")
        for base in (self.raw / "quarantine").glob("*/"):
            folders = sorted(item for item in base.iterdir() if item.is_dir()) if base.name != "objects" else []
            for item in folders:
                if item not in folders[-2:] or item.name < old:
                    shutil.rmtree(item, ignore_errors=True)

    def read(self, name: str):
        """상태를 읽는다. 없으면 None. 깨졌으면 실패하고 덮어쓰지 않는다."""
        try:
            data = json.loads((self.state / f"{name}.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError as error:
            raise Fail(f"state/{name}.json을 읽지 못함: {error}") from None
        need(isinstance(data, dict) and data.get("formatVersion") == 1, f"state/{name}.json 형식이 다름")
        return data

    def write(self, name: str, data: dict):
        part = self.temp()
        with open(part, "w", encoding="utf-8") as file:
            json.dump({"formatVersion": 1} | data, file, ensure_ascii=False, sort_keys=True, indent=1)
            file.flush()
            os.fsync(file.fileno())
        part.replace(self.state / f"{name}.json")

    def source(self, name: str):
        """출처 하나의 실행 기록. 없으면 None."""
        data = self.read(name)
        need(data is None or isinstance(data.get("runs"), list) and data["runs"] and isinstance(data.get("max"), dict),
             f"state/{name}.json 형식이 다름")
        return data

    def runs(self) -> dict[str, dict]:
        """모든 출처의 실행 기록."""
        return {name: data for name in COLLECT if (data := self.source(name))}

    def posts(self) -> dict[str, dict] | None:
        """KISA 글별 상태. 없으면 None."""
        data = self.read("kisa-index")
        need(data is None or isinstance(data.get("posts"), dict), "state/kisa-index.json 형식이 다름")
        return data and data["posts"]

    def referenced(self, runs: dict[str, dict], posts=True) -> set[str]:
        """상태가 가리키는 객체. posts는 KISA 글 원본을 포함할지."""
        found = {sha for data in runs.values() for run in data["runs"]
                 for sha in [run.get("ids"), *(file["sha256"] for file in run["files"])] if sha}
        for post in (posts and self.posts() or {}).values():
            found.update(item["sha256"] for item in saved_items(post))
        return found

    def clean(self):
        """상태에서 밀려난 실행의 객체만 지운다. 모르는 객체는 지우지 않는다."""
        # ponytail: 빌더(3단계)가 없어 빌드 보호 규칙도 없다. 빌드가 생기면 지우지 않고 멈춘다
        if (self.root / "build").exists() or (self.root / "shipped.json").exists():
            return
        runs = self.runs()
        keep = self.referenced(runs)
        for name, data in runs.items():
            retired = data.pop("retired", [])
            for sha in set(retired) - keep:
                self.object(sha).unlink(missing_ok=True)
            if retired:
                self.write(name, data)

    def log(self, **entry):
        """기록에 실패해도(디스크가 찼을 때) 나머지 출처는 계속한다."""
        try:
            with open(self.state / "log.jsonl", "a", encoding="utf-8", errors="backslashreplace") as file:
                file.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError as error:
            print(f"실행 기록을 쓰지 못함: {error}", file=sys.stderr, flush=True)


# ── 받기 ──────────────────────────────────────────────────────────────────

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def allowed(url: str, source: dict) -> bool:
    """커밋된 sources.json의 호스트와 경로 접두사만 허용한다."""
    try:
        parts = urlsplit(url)
        plain = (parts.scheme == "https" and parts.port in (None, 443) and parts.username is None
                 and parts.password is None and not parts.fragment)
    except ValueError:
        return False
    path = unquote(parts.path)
    return plain and ".." not in path.split("/") and "\\" not in path and any(
        parts.hostname == item["host"] and parts.path.startswith(item["pathPrefix"]) for item in source["allow"])


class Context:
    """출처 하나를 한 번 수집하는 동안 쓰는 값."""

    def __init__(self, store: Store, source: dict, http_config: dict, now: datetime,
                 accepted=None, rebaseline=(), legacy: Path | None = None):
        self.store, self.source, self.http, self.now = store, source, http_config, now
        self.accepted, self.legacy = accepted or {}, legacy
        self.received: dict[Path, dict] = {}    # 받았지만 아직 통과하지 않은 파일
        self.last_request = 0.0
        self.state = store.source(source["id"])
        self.max = dict(self.state["max"]) if self.state else {}
        for item in rebaseline:
            if item["source"] == source["id"] and self.max.get(item["key"]) == item["from"]:
                self.max[item["key"]] = item["to"]

    @property
    def previous(self) -> dict | None:
        return self.state["runs"][-1] if self.state else None

    def previous_file(self, name: str) -> dict | None:
        return next((file for file in (self.previous or {"files": []})["files"] if file["name"] == name), None)

    def fetch(self, url: str, name: str, *, html=False, limit=None) -> Path:
        """한 파일을 받는다. 전송 오류는 다시 시도하고, 응답이 틀리면 저장하지 않는다."""
        path, error = self.store.temp(), None
        for attempt in range(self.http["retries"]):
            if attempt:
                time.sleep(5 * 3 ** (attempt - 1))
            try:
                self.received[path] = {"name": name} | self._fetch(url, path, html, limit or self.source["maxBytes"])
                return path
            except Fail:
                path.unlink(missing_ok=True)
                raise
            except (OSError, http.client.HTTPException) as problem:
                path.unlink(missing_ok=True)
                error = problem
        raise Fail(f"받지 못함: {url}: {error!r}")

    def _fetch(self, url: str, path: Path, html: bool, limit: int) -> dict:
        start, target, chain = time.monotonic(), url, []
        for _ in range(self.http["maxRedirects"] + 1):
            need(allowed(target, self.source), f"허용되지 않은 주소: {target.split('?')[0]}")
            # 리다이렉트 대상의 질의에는 임시 서명 값이 들어 있어 기록하지 않는다.
            chain.append(target if target is url else target.split("?")[0])
            time.sleep(max(0, self.last_request + self.source.get("minIntervalSeconds", 0) - time.monotonic()))
            self.last_request = time.monotonic()
            request = urllib.request.Request(target, headers={
                "User-Agent": self.http["userAgent"], "Accept-Encoding": "identity"})
            try:
                response = OPENER.open(request, timeout=self.http["timeoutSeconds"])
            except urllib.error.HTTPError as error:
                with error:
                    if error.code in (301, 302, 303, 307, 308) and error.headers.get("Location"):
                        target = urljoin(target, error.headers["Location"])
                        continue
                    if error.code in (408, 429) or error.code >= 500:
                        raise
                    raise (NotFound if error.code == 404 else Fail)(f"HTTP {error.code}: {url}") from None
            with response:
                kind, encoding = response.headers.get_content_type(), response.headers.get("Content-Encoding")
                need(response.status == 200, f"HTTP {response.status}: {url}")
                need(encoding in (None, "", "identity"), f"예상하지 않은 Content-Encoding {encoding}: {url}")
                need((kind == "text/html") == html, f"예상하지 않은 형식 {kind}: {url}")
                digest, size = hashlib.sha256(), 0
                with open(path, "wb") as file:
                    while block := response.read1(CHUNK):     # read는 CHUNK가 찰 때까지 시간 상한을 못 본다
                        size += len(block)
                        need(size <= limit, f"크기 상한 {limit}을 넘음: {url}")
                        need(time.monotonic() - start < MAX_SECONDS, f"시간 상한을 넘음: {url}")
                        digest.update(block)
                        file.write(block)
                length = response.headers.get("Content-Length")
                if size == 0 or length is not None and int(length) != size:
                    raise OSError(f"잘린 응답: {size}/{length}바이트")
            return {"sha256": digest.hexdigest(), "size": size, "url": url, "chain": chain,
                    "receivedAt": datetime.now(UTC).isoformat(timespec="seconds")}
        raise Fail(f"리다이렉트가 너무 많음: {url}")

    def new_file(self, data: bytes, name: str) -> Path:
        """수집기가 만든 파일(ID 목록, KISA 목록 사본)."""
        path = self.store.temp()
        path.write_bytes(data)
        self.received[path] = {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        return path

    def keep(self, path: Path) -> dict:
        """받은 파일을 원본으로 확정한다."""
        info = self.received.pop(path)
        self.store.put(path, info["sha256"])
        return info


# ── 통과 판정과 기록 ──────────────────────────────────────────────────────

def read_ids(store: Store, sha: str | None) -> dict[str, str] | None:
    if not sha or not store.good(sha):
        return None
    return dict(line.split("\t") for line in store.object(sha).read_text(encoding="utf-8").splitlines())


def accept(context: Context, result: dict, commit: str) -> dict:
    """설계서 9.1절의 이전 기록 비교를 하고, 통과하면 원본과 상태를 기록한다.

    result: files(받은 경로 또는 이전 파일 항목), counts, dataDate와
    signal{}, ids{ID: 수정 시각}, git{}, warnings[] 중 있는 것
    """
    store, name, best = context.store, context.source["id"], context.max
    counts, signal, ids = result["counts"], result.get("signal", {}), result.get("ids")
    warnings, records = result.setdefault("warnings", []), counts["records"]

    for key, value in signal.items():
        need(value >= best.get(key, value), f"{key}가 과거로 돌아감: {best.get(key)} → {value}")
        # 미래 시각을 받아들이면 그 뒤의 정상 자료가 모두 "과거로 돌아감"이 된다
        need(value[:10] <= (context.now + timedelta(days=1)).date().isoformat(), f"{key}가 미래임: {value}")
    # 한 배포판의 손실을 다른 배포판의 증가가 가리지 않게 따로 비교한다
    parts = {f"records.{key}": value for key, value in counts.items() if key != "records"} if name in ("debian", "alpine") else {}
    past = context.previous["counts"] if context.previous else {}       # 이 비교가 생기기 전의 상태에는 배포판별 최고 기록이 없다
    for key, value in parts.items():
        top = best.get(key, past.get(key.removeprefix("records."), 0))
        need(value >= top * (1 - MAX_DROP), f"{key} 건수 급감: {top} → {value}")
    if name != "kisa":
        if context.state is None:
            base = context.source["baseline"]["records"]
            floor = base if name in ("cvelist", "nvd") else base * (1 - MAX_DROP)
            need(records >= floor, f"첫 수집 기준보다 적음: {records} < {base}")
        elif ids is None:
            need(records >= best["records"] * (1 - MAX_DROP), f"건수 급감: {best['records']} → {records}")
    if ids is not None and context.state:
        saved = [found for run in reversed(context.state["runs"]) if (found := read_ids(store, run.get("ids")))]
        old, allowed_gone = saved[0] if saved else None, context.accepted.get("id_removed", set())
        if not store.good(context.previous["ids"]):
            warnings.append("직전 ID 목록이 손상되어 " + ("그 전 목록과 비교함" if saved else "건수로만 비교함"))
        if old is None:     # 어느 ID가 빠졌는지 알 수 없으므로 허용 기록도 쓰지 않는다
            need(records >= context.previous["counts"]["records"], "이전보다 건수가 적음")
        else:
            gone = sorted(old.keys() - ids.keys() - allowed_gone)
            need(not gone, f"사라진 ID {len(gone)}건: {', '.join(gone)}")
            need(store.good(context.previous["ids"]) or records >= context.previous["counts"]["records"], "이전보다 건수가 적음")
            back = sorted(key for key in old.keys() & ids.keys() if ids[key] < old[key])
            if back:
                warnings.append(f"수정 시각이 이전보다 이른 레코드 {len(back)}건: {', '.join(back[:5])}")
    if ids is not None and context.state is None and name in ("cvelist", "nvd"):
        other = store.source("nvd" if name == "cvelist" else "cvelist")
        near = other and abs(age(other["runs"][-1]["checkedAt"], context.now)) <= timedelta(days=3)
        other_ids = read_ids(store, other["runs"][-1]["ids"]) if near else None
        if other and not other_ids:
            warnings.append("cvelist와 NVD의 CVE 목록을 맞춰 보지 못함(3일 안에 받은 멀쩡한 목록이 없음)")
        if other_ids:
            apart = len(ids.keys() ^ other_ids.keys())
            need(apart <= MAX_DROP * len(ids.keys() | other_ids.keys()), f"cvelist와 NVD의 CVE가 {apart}건 다름")

    run = {"checkedAt": context.now.isoformat(timespec="seconds"), "dataDate": result["dataDate"],
           "counts": counts, "warnings": warnings, "configCommit": commit}
    if "git" in result:
        run["git"] = result["git"]
    if ids is not None:
        text = "".join(f"{key}\t{ids[key]}\n" for key in sorted(ids))
        run["ids"] = context.keep(context.new_file(text.encode(), "ids"))["sha256"]
    run["files"] = [context.keep(item) if isinstance(item, Path) else item for item in result["files"]]

    runs, retired = list(context.state["runs"]) if context.state else [], []
    if runs and [file["sha256"] for file in runs[-1]["files"]] == [file["sha256"] for file in run["files"]] \
            and runs[-1].get("git") == run.get("git"):
        run["files"] = runs.pop()["files"]
    runs.append(run)
    if context.state:
        retired = context.state.get("retired", [])
    for dropped in runs[:-KEEP_RUNS]:
        retired += [sha for sha in [dropped.get("ids"), *(file["sha256"] for file in dropped["files"])] if sha]
    best = best | signal | {key: max(value, best.get(key, 0)) for key, value in ({"records": records} | parts).items()}  # signal은 위에서 이전 이상임을 확인함
    if "git" in result:
        best["commit"] = result["git"]["commit"]
    store.write(name, {"runs": runs[-KEEP_RUNS:], "max": best, "retired": retired})
    return run


# ── 출처별 받기와 내용 검사 ───────────────────────────────────────────────

def split_paths(paths: list[str], source: dict, pattern="recordPath") -> list[str]:
    """레코드 경로만 돌려준다. 중복이나 모르는 파일이 있으면 실패."""
    need(len(set(paths)) == len(paths), "같은 경로가 두 번 있음")
    record, ignored = re.compile(source[pattern]), source.get("ignoredPaths", [])
    chosen, unknown = [], []
    for path in paths:
        if record.search(path):
            chosen.append(path)
        elif not path.endswith("/") and not any(
                path.startswith(item) if item.endswith("/") else path == item for item in ignored):
            unknown.append(path)
    need(not unknown, f"모르는 파일 {len(unknown)}개: {', '.join(unknown[:5])}")
    return chosen


def open_zip(path: Path, source: dict) -> zipfile.ZipFile:
    archive = zipfile.ZipFile(path)
    need(sum(item.file_size for item in archive.infolist()) <= source["maxUnpackedBytes"], "압축을 푼 크기가 상한을 넘음")
    return archive


def scan_cves(path: str, names: list[str], limit: int) -> list[tuple[str, str, bool]]:
    found = []
    with zipfile.ZipFile(path) as archive:
        for name in names:
            need(archive.getinfo(name).file_size <= limit, f"레코드가 너무 큼: {name}")
            data = json.loads(archive.read(name))
            meta, cve = data["cveMetadata"], name.rpartition("/")[2].removesuffix(".json")
            need(data["dataType"] == "CVE_RECORD" and meta["cveId"] == cve
                 and meta["state"] in ("PUBLISHED", "REJECTED") and isinstance(data["containers"]["cna"], dict),
                 f"레코드 형식이 다름: {name}")
            found.append((cve, utc(meta["dateUpdated"]) if meta.get("dateUpdated") else "", meta["state"] == "REJECTED"))
    return found


def cvelist(context: Context) -> dict:
    source = context.source
    listing = context.fetch(source["discover"], "releases", limit=32 * CHUNK)
    releases = json.loads(listing.read_bytes())
    assets = [asset for release in releases if not release["draft"] and not release["prerelease"]
              for asset in release["assets"] if re.search(source["assetPattern"], asset["name"])]
    need(assets, "최근 릴리스에 기준본이 없음")
    asset = max(assets, key=lambda item: item["name"])      # 날짜가 같으면 가장 새 릴리스
    kind, _, sha = (asset.get("digest") or "").partition(":")
    need(kind == "sha256" and SHA256.fullmatch(sha), f"자산 digest가 없음: {asset['name']}")
    context.received.pop(listing)
    old = context.previous_file(asset["name"])
    if old and old["sha256"] == sha and context.store.good(sha):
        path, file = context.store.object(sha), old
    else:
        path = file = context.fetch(asset["browser_download_url"], asset["name"])
        need(context.received[path]["sha256"] == sha and context.received[path]["size"] == asset["size"],
             "자산 digest나 크기가 다름")
    with open_zip(path, source) as outer:
        inner_names = split_paths(outer.namelist(), source | {"ignoredPaths": []}, "outerPath")
        need(len(inner_names) == 1, "바깥 zip에 안쪽 zip이 하나가 아님")
        inner = context.store.temp()
        with outer.open(inner_names[0]) as packed, open(inner, "wb") as unpacked:
            shutil.copyfileobj(packed, unpacked, CHUNK)
    with open_zip(inner, source) as archive:
        names = split_paths(archive.namelist(), source)
    parts = [names[index::WORKERS] for index in range(WORKERS)]
    with ProcessPoolExecutor(WORKERS) as pool:
        found = [row for rows in pool.map(scan_cves, [str(inner)] * WORKERS, parts, [source["maxRecordBytes"]] * WORKERS)
                 for row in rows]
    inner.unlink()
    ids, day = {cve: updated for cve, updated, _ in found}, asset["name"][:10]
    need(len(ids) == len(found), "CVE ID가 겹침")
    rejected = sum(row[2] for row in found)
    return {"files": [file], "ids": ids, "dataDate": day, "signal": {"signal": day},
            "counts": {"records": len(ids), "published": len(ids) - rejected, "rejected": rejected}}


NVD_LIST = re.compile(r'"vulnerabilities"\s*:\s*\[')
SPACE = re.compile(r"[ \t\r\n]*")


def scan_nvd(path: str, year: int, sha: str, size: int, limit: int) -> list[tuple[str, str, bool]]:
    """NVD 연도 피드를 레코드 하나씩 읽는다(가장 큰 해는 700MB라 통째로 풀지 않는다)."""
    decoder, text, digest = json.JSONDecoder(), codecs.getincrementaldecoder("utf-8")(), hashlib.sha256()
    buffer, position, total, found = "", 0, 0, []
    with gzip.open(path) as file:
        def more() -> bool:
            nonlocal buffer, total
            block = file.read(4 * CHUNK)
            total += len(block)
            need(total <= size, "압축을 푼 크기가 .meta와 다름")
            digest.update(block)
            buffer += text.decode(block, final=not block)
            return bool(block)

        def peek() -> str:
            nonlocal position
            while True:
                position = SPACE.match(buffer, position).end()
                if position < len(buffer) or not more():
                    return buffer[position:position + 1]

        while not (match := NVD_LIST.search(buffer)):
            need(len(buffer) < CHUNK and more(), "vulnerabilities 목록이 없음")
        head = json.loads(buffer[:match.start()] + '"vulnerabilities":[]}')
        position = match.end()
        while peek() != "]":
            if found:
                need(peek() == ",", "목록 형식이 다름")
                position += 1
                peek()
            while True:
                try:
                    item, end = decoder.raw_decode(buffer, position)
                    break
                except json.JSONDecodeError:
                    if len(buffer) - position > limit or not more():
                        raise
            position = end
            cve = item["cve"]
            need(CVE.fullmatch(cve["id"]) and max(2002, int(cve["id"][4:8])) == year, f"{year}년 피드에 {cve['id']}")
            found.append((cve["id"], utc(cve["lastModified"]), cve["vulnStatus"] == "Rejected"))
            if position > 4 * CHUNK:
                buffer, position = buffer[position:], 0
        while more():
            need(len(buffer) - position < CHUNK, "목록 뒤에 다른 내용이 있음")
        need("list" in (tail := json.loads('{"list":[' + buffer[position:])) and "vulnerabilities" not in tail,
             "목록 뒤의 형식이 다름")
    need(total == size and digest.hexdigest() == sha, "압축을 푼 내용이 .meta의 sha256·크기와 다름")
    need(head["format"] == "NVD_CVE" and head["version"] == "2.0" and head["totalResults"] == len(found),
         f"totalResults {head['totalResults']}와 목록 {len(found)}건이 다름")
    return found


def nvd(context: Context) -> dict:
    source, year_now = context.source, context.now.year
    files, signal, warnings, metas = [], {}, [], {}

    def meta(year: int) -> dict:
        path = context.fetch(source["meta"].format(year=year), "meta", limit=4096)
        values = dict(line.split(":", 1) for line in path.read_text(encoding="ascii").split())
        context.received.pop(path)
        path.unlink()
        need(int(values["size"]) <= source["maxUnpackedBytes"], f"{year}년 압축을 푼 크기가 상한을 넘음")
        return {"sha": values["sha256"].lower(), "size": int(values["size"]), "at": utc(values["lastModifiedDate"])}

    for year in range(source["firstYear"], year_now + 1):
        try:
            before = meta(year)
        except NotFound:
            # 새 연도의 피드는 언제 생기는지 공지가 없다. 받은 적 없는 올해 것만, 1월에만 넘어간다.
            if year == year_now and f"signal.{year}" not in context.max \
                    and context.now.strftime("%m-%d") <= source["newYearGraceUntil"]:
                warnings.append(f"NVD {year}년 피드가 아직 없음")
                continue
            raise
        name = source["url"].format(year=year).rpartition("/")[2]
        old = context.previous_file(name)
        if old and old["contentSha256"] == before["sha"] and context.store.good(old["sha256"]):
            files.append(old)
        else:
            for _ in range(3):
                path = context.fetch(source["url"].format(year=year), name)
                after = meta(year)
                if after == before:
                    break
                before = after          # 받는 동안 새로 발행됨
                context.received.pop(path)
                path.unlink()
            else:
                raise Fail(f"{year}년 .meta가 받을 때마다 바뀜")
            context.received[path]["contentSha256"] = before["sha"]
            files.append(path)
        signal[f"signal.{year}"], metas[year] = before["at"], before

    with ProcessPoolExecutor(WORKERS) as pool:
        jobs = [pool.submit(scan_nvd, str(file if isinstance(file, Path) else context.store.object(file["sha256"])),
                            year, item["sha"], item["size"], source["maxRecordBytes"])
                for file, (year, item) in sorted(zip(files, metas.items(), strict=True), key=lambda pair: -pair[1][1]["size"])]
        found = [row for job in jobs for row in job.result()]
    ids = {cve: updated for cve, updated, _ in found}
    need(len(ids) == len(found), "CVE ID가 겹침")
    return {"files": files, "ids": ids, "signal": signal, "dataDate": max(signal.values()), "warnings": warnings,
            "counts": {"records": len(ids), "rejected": sum(row[2] for row in found)}}


KEV_FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
              "requiredAction", "dueDate")


def kev(context: Context) -> dict:
    path = context.fetch(context.source["url"], "known_exploited_vulnerabilities.json")
    data = json.loads(path.read_bytes())
    items = data["vulnerabilities"]
    need(data["count"] == len(items), f"count {data['count']}와 목록 {len(items)}건이 다름")
    for item in items:
        need(all(isinstance(item[field], str) and item[field] for field in KEV_FIELDS) and CVE.fullmatch(item["cveID"]),
             f"필수 필드가 없음: {item.get('cveID')}")
    ids = {item["cveID"]: "" for item in items}
    need(len(ids) == len(items), "CVE ID가 겹침")
    released = utc(data["dateReleased"])
    return {"files": [path], "ids": ids, "signal": {"signal": released}, "dataDate": released,
            "counts": {"records": len(ids)}}


def epss(context: Context) -> dict:
    path = context.fetch(context.source["url"], "epss_scores-current.csv.gz")
    limit = context.source["maxUnpackedBytes"]
    with gzip.open(path) as file:
        raw = file.read(limit + 1)
    need(len(raw) <= limit, "압축을 푼 크기가 상한을 넘음")
    lines = raw.decode("utf-8").splitlines()
    first = re.fullmatch(r"#model_version:[^,]+,score_date:(\S+)", lines[0])
    need(first and lines[1] == "cve,epss,percentile", "첫 줄이나 머리줄이 다름")
    named = re.search(r"epss_scores-(\d{4}-\d\d-\d\d)\.csv\.gz$", context.received[path]["chain"][-1])
    scored = utc(first[1])
    need(named and named[1] == scored[:10], "파일 이름의 날짜와 score_date가 다름")
    seen = set()
    for cve, score, percentile in csv.reader(lines[2:]):
        need(CVE.fullmatch(cve) and 0 <= float(score) <= 1 and 0 <= float(percentile) <= 1, f"값이 범위 밖: {cve}")
        seen.add(cve)
    need(len(seen) == len(lines) - 2, "CVE ID가 겹침")
    return {"files": [path], "signal": {"signal": scored}, "dataDate": scored, "counts": {"records": len(seen)}}


def parse_xml(raw: bytes, root_name: str) -> ET.Element:
    text = raw.decode("utf-8")
    need("\0" not in text and "<!DOCTYPE" not in text and "<!ENTITY" not in text, "DTD나 엔터티 선언이 있음")
    root = ET.fromstring(raw)
    need(root.tag.rpartition("}")[2] == root_name, f"최상위 요소가 다름: {root.tag}")
    return root


def catalog(raw: bytes, root_name: str, groups: dict[str, tuple[str, str]]) -> tuple[ET.Element, dict]:
    root, counts = parse_xml(raw, root_name), {}
    for key, (group, item) in groups.items():
        found = [element.attrib["ID"] for element in root.findall(f"{{*}}{group}/{{*}}{item}")]
        need(found, f"{group}/{item} 요소가 없음(스키마가 바뀌었는지 확인)")
        need(len(set(found)) == len(found), f"{item} ID가 겹침")
        counts[key] = len(found)
    return root, counts


def cwe(context: Context) -> dict:
    path = context.fetch(context.source["url"], "cwec_latest.xml.zip")
    with open_zip(path, context.source) as archive:
        names = split_paths(archive.namelist(), context.source)
        need(len(names) == 1, "zip 안에 XML이 하나가 아님")
        root, counts = catalog(archive.read(names[0]), "Weakness_Catalog", {
            "records": ("Weaknesses", "Weakness"), "categories": ("Groupings", "Grouping"), "views": ("Views", "View")})
    need(names[0] == f"cwec_v{root.attrib['Version']}.xml", "파일 이름과 Version이 다름")
    day = utc(root.attrib["Date"])
    return {"files": [path], "signal": {"signal": day}, "dataDate": day, "counts": counts}


def capec(context: Context) -> dict:
    path = context.fetch(context.source["url"], "capec_latest.xml")
    root, counts = catalog(path.read_bytes(), "Attack_Pattern_Catalog",
                           {"records": ("Attack_Patterns", "Attack_Pattern")})
    day = utc(root.attrib["Date"])
    return {"files": [path], "signal": {"signal": day}, "dataDate": day, "counts": counts}


def go(context: Context) -> dict:
    path = context.fetch(context.source["url"], "vulndb.zip")
    with open_zip(path, context.source) as archive:
        bodies, reviewed = {}, 0
        for name in split_paths(archive.namelist(), context.source):
            need(archive.getinfo(name).file_size <= context.source["maxRecordBytes"], f"레코드가 너무 큼: {name}")
            data = json.loads(archive.read(name))
            need(name == f"ID/{data['id']}.json", f"파일 이름과 id가 다름: {name}")
            bodies[data["id"]] = data["modified"]
            reviewed += data.get("database_specific", {}).get("review_status", "REVIEWED") == "REVIEWED"
        index = json.loads(archive.read("index/vulns.json"))
        modified = utc(json.loads(archive.read("index/db.json"))["modified"])
    need(len(index) == len(bodies) and {item["id"]: item["modified"] for item in index} == bodies,
         "색인과 보고서의 ID·수정 시각이 다름")
    return {"files": [path], "signal": {"signal": modified}, "dataDate": modified,
            "counts": {"records": len(bodies), "reviewed": reviewed, "unreviewed": len(bodies) - reviewed}}


def debian(context: Context) -> dict:
    """배포판마다 OVAL 파일 하나. CVE와 원본 패키지의 짝마다, 그리고 보안 권고(DSA)마다 정의 하나."""
    source, files, counts, signal, warnings = context.source, [], {}, {}, []
    for release, number in source["releases"].items():
        path = context.fetch(source["url"].format(release=release), f"oval-definitions-{release}.xml.bz2")
        with bz2.open(path) as file:
            raw = file.read(source["maxUnpackedBytes"] + 1)
        need(len(raw) <= source["maxUnpackedBytes"], "압축을 푼 크기가 상한을 넘음")
        root, seen = parse_xml(raw, "oval_definitions"), {}
        # 생성기는 UTC 시각 뒤에 고정 글자 '.188-04:00'을 붙인다. 시간대로 읽으면 4시간이 어긋난다.
        made = re.fullmatch(r"(\S{19})\.188-04:00", root.findtext("{*}generator/{*}timestamp", ""))
        need(made, f"{release}: 만든 시각의 표기가 바뀜")
        for item in root.iterfind("{*}definitions/{*}definition"):
            title, kind = item.findtext("{*}metadata/{*}title", ""), item.get("class")
            need(item.findtext("{*}metadata/{*}affected/{*}platform") == f"Debian GNU/Linux {number}",
                 f"{release}: 배포판이 다름: {title}")
            ident, _, package = title.partition(" ")
            tests = [found for node in item.iterfind(".//{*}criterion")
                     if (found := re.fullmatch(r"(\S+) DPKG is earlier than \S+", node.get("comment", "")))]
            cves = [node.get("ref_id", "") for node in item.iterfind("{*}metadata/{*}reference")]
            need(kind in ("vulnerability", "patch") and (CVE if kind == "vulnerability" else DSA).fullmatch(ident) and package
                 and len(tests) == 1 and all(map(CVE.fullmatch, cves)), f"{release}: 정의의 모양이 다름: {title}")
            if tests[0][1] != package:      # 한 권고가 두 패키지를 고치면 생성기가 섞는다. 빌더는 검사 대상을 믿는다
                warnings.append(f"{release}: 제목과 검사 대상이 다른 정의: {title} / {tests[0][1]}")
            content = tests[0][0], cves     # 생성기가 같은 DSA를 두 번 적을 때가 있다. 내용까지 같아야 한다
            need(title not in seen or kind == "patch" and seen[title] == content, f"{release}: 정의가 겹침: {title}")
            seen[title] = content
        files.append(path)
        counts[f"{release}/DSA"] = sum(title.startswith("DSA-") for title in seen)
        counts[release], signal[release] = len(seen) - counts[f"{release}/DSA"], utc(made[1])
        need(counts[release], f"{release}: CVE 정의가 없음")
        if not counts[f"{release}/DSA"]:
            warnings.append(f"{release}: 보안 권고(DSA)가 하나도 없음")      # 갓 나온 배포판이면 정상
    need(any(counts[f"{release}/DSA"] for release in source["releases"]), "모든 배포판에 보안 권고(DSA)가 없음")
    return {"files": files, "signal": signal, "dataDate": min(signal.values()), "warnings": warnings,
            "counts": {"records": sum(counts.values())} | counts}


def alpine(context: Context) -> dict:
    """배포판과 저장소마다 파일 하나. 원본 패키지별로 고친 버전과 취약점 ID가 있다."""
    source, files, counts = context.source, [], {}

    def unique(pairs: list) -> dict:
        need(len(dict(pairs)) == len(pairs), "같은 키가 두 번 있음")
        return dict(pairs)

    def updated() -> tuple[Path, str]:
        path = context.fetch(source["url"] + "last-update", "last-update")
        text = path.read_text(encoding="ascii").strip()
        need(re.fullmatch(r"\d{10}", text), f"last-update의 모양이 다름: {text[:40]!r}")
        return path, datetime.fromtimestamp(int(text), UTC).isoformat(timespec="seconds")

    first, day = updated()
    for release in source["releases"]:
        for repository in source["repositories"]:
            name = f"{release}/{repository}"
            path = context.fetch(f"{source['url']}{name}.json", f"{release}-{repository}.json")
            data = json.loads(path.read_bytes(), object_pairs_hook=unique)
            need((data["distroversion"], data["reponame"]) == (release, repository), f"{name}: 배포판이나 저장소가 다름")
            fixes = {item["pkg"]["name"]: item["pkg"]["secfixes"] for item in data["packages"]}
            need(fixes and len(fixes) == len(data["packages"]), f"{name}: 패키지가 없거나 겹침")
            for package, versions in fixes.items():
                need(package and isinstance(package, str) and isinstance(versions, dict) and all(
                    version and isinstance(ids, list) and ids and all(isinstance(item, str) and item for item in ids)
                    for version, ids in versions.items()), f"{name}: 항목의 모양이 다름: {package}")
            files.append(path)
            counts[name] = sum(len(ids) for versions in fixes.values() for ids in versions.values())
    last, again = updated()
    need(again == day, "받는 동안 자료가 바뀜")
    context.received.pop(last)
    return {"files": [first, *files], "signal": {"signal": day}, "dataDate": day,
            "counts": {"records": sum(counts.values())} | counts}


# ── Git 출처 ──────────────────────────────────────────────────────────────

GIT_OPTIONS = ["-c", "http.proxy=", "-c", "http.followRedirects=false", "-c", "credential.helper=",
               "-c", "transfer.fsckObjects=true", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
               "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false"]


def git(folder: Path, *arguments: str, data: bytes | None = None, check=True) -> bytes:
    """사용자·시스템 설정과 프록시 환경 변수를 물려받지 않는 git."""
    environment = {"PATH": os.environ["PATH"], "HOME": "/var/empty", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                   "GIT_CEILING_DIRECTORIES": str(Path(folder).resolve().parent)}     # 깨진 저장소 대신 바깥 저장소를 건드리지 않는다
    try:
        done = subprocess.run(["git", *GIT_OPTIONS, "-C", str(folder), *arguments], input=data, env=environment,
                              capture_output=True, timeout=MAX_SECONDS)
    except subprocess.TimeoutExpired:
        raise Fail(f"git {arguments[0]} 시간 상한을 넘음") from None
    if check:
        need(done.returncode == 0, f"git {arguments[0]} 실패: {done.stderr.decode(errors='replace').strip()[-300:]}")
        return done.stdout
    return b"" if done.returncode else done.stdout or b"ok"


def git_records(repository: Path, commit: str, source: dict):
    """(경로, 내용)을 하나씩 돌려준다."""
    entries = {}
    for line in git(repository, "ls-tree", "-r", "-z", "--long", commit).split(b"\0")[:-1]:
        details, _, path = line.partition(b"\t")
        mode, _, sha, size = details.split()
        entries[path.decode()] = (mode, sha, size)
    paths = split_paths(list(entries), source)
    need(sum(int(entries[path][2]) for path in paths) <= source["maxBytes"], "레코드 크기의 합이 상한을 넘음")
    for path in paths:
        mode, _, size = entries[path]
        need(mode in (b"100644", b"100755") and int(size) <= source["maxRecordBytes"], f"일반 파일이 아니거나 너무 큼: {path}")
    output = git(repository, "cat-file", "--batch", data=b"\n".join(entries[path][1] for path in paths) + b"\n")
    position = 0
    for path in paths:
        header_end = output.index(b"\n", position)
        size = int(output[position:header_end].split()[2])
        yield path, output[header_end + 1:header_end + 1 + size]
        position = header_end + size + 2


def git_source(context: Context) -> dict:
    source, repository = context.source, context.store.raw / "git" / context.source["id"]
    need(allowed(source["git"], source), f"허용되지 않은 주소: {source['git']}")
    repository.mkdir(parents=True, exist_ok=True)
    for left in [*repository.rglob("*.lock"), *repository.glob("objects/pack/tmp_*")]:     # 강제로 끝난 git이 남긴 것
        left.unlink()
    git(repository, "init", "-q", "--bare")         # 이미 있으면 바꾸지 않는다
    branch, pinned = f"+refs/heads/{source['branch']}:refs/koda/candidate", context.max.get("commit")
    if pinned is None:
        git(repository, "fetch", "-q", "--no-tags", "--depth=1", source["git"], branch)
    else:
        pinned_at = datetime.fromisoformat(context.previous["dataDate"])
        for depth in (*(f"--shallow-since={(pinned_at - timedelta(days=days)).isoformat()}" for days in (2, 30)), "--depth=1"):
            try:
                git(repository, "fetch", "-q", "--no-tags", depth, source["git"], branch)
            except Fail as error:
                if not re.search("no commits selected|error processing shallow info", str(error)):     # file://, https://
                    raise
                continue            # 새 이력이 그 날짜보다 오래됨. 마지막은 rebaseline에 적은 커밋 그 자체인지만 본다
            if git(repository, "merge-base", "--is-ancestor", pinned, "refs/koda/candidate", check=False):
                break
        else:
            raise Fail(f"새 커밋이 이전 커밋 {pinned[:12]}에서 이어지지 않음")
    commit = git(repository, "rev-parse", "--verify", "refs/koda/candidate^{commit}").decode().strip()
    tree = git(repository, "rev-parse", "--verify", f"{commit}^{{tree}}").decode().strip()
    counts = GIT_CHECKS[source["id"]](git_records(repository, commit, source))
    git(repository, "update-ref", "refs/koda/pinned", commit)
    return {"files": [], "git": {"commit": commit, "tree": tree}, "counts": counts,
            "dataDate": utc(git(repository, "show", "-s", "--format=%cI", commit).decode().strip())}


def check_ghsa(records) -> dict:
    total = withdrawn = 0
    for path, raw in records:
        data = json.loads(raw)
        need(path.endswith(f"/{data['id']}.json") and utc(data["modified"]), f"파일 이름과 id가 다름: {path}")
        total, withdrawn = total + 1, withdrawn + bool(data.get("withdrawn"))
    return {"records": total, "withdrawn": withdrawn}


def check_rustsec(records) -> dict:
    counts = {"records": 0, "crates": 0, "rust": 0, "informational": 0, "withdrawn": 0}
    for path, raw in records:
        block = re.match(r"\s*```toml\s*\n(.*?)\n```", raw.decode("utf-8"), re.DOTALL)
        need(block, f"TOML 머리말이 없음: {path}")
        advisory = tomllib.loads(block[1])["advisory"]
        need(path.endswith(f"/{advisory['id']}.md"), f"파일 이름과 id가 다름: {path}")
        counts["records"] += 1
        counts[path.partition("/")[0]] += 1
        counts["informational"] += "informational" in advisory
        counts["withdrawn"] += "withdrawn" in advisory
    return counts


GIT_CHECKS = {"ghsa": check_ghsa, "rustsec": check_rustsec}


# ── KISA ──────────────────────────────────────────────────────────────────

def squash(text: str) -> str:
    """태그를 빼고 문자 참조를 푼 뒤 공백을 하나로 줄인다."""
    return " ".join(htmllib.unescape(re.sub(r"<[^>]+>", " ", text)).split())


def list_page(text: str) -> tuple[int, dict[str, tuple[str, str]]]:
    """목록 화면 → (총 게시물 수, {nttId: (제목, 게시일)})."""
    total = re.search(r"총 게시물\s*<strong>\s*([\d,]+)\s*</strong>", text)
    need(total, "목록 화면에 총 게시물 수가 없음")
    rows = {}
    for row in re.findall(r"<tr>(.*?)</tr>", text, re.DOTALL):
        link = re.search(r'<a [^>]*?nttId=(\d+)"[^>]*>(.*?)</a>', row, re.DOTALL)
        # 취약점 정보 게시판은 심각도·CVSS 칸도 class="date"라서 날짜 모양인 칸만 고른다.
        days = re.findall(r'<td class="date"[^>]*>\s*(\d{4}-\d\d-\d\d)\s*</td>', row)
        if link and len(days) == 1 and squash(link[2]):
            rows[link[1]] = (squash(link[2]), days[0])
    need(set(re.findall(r'href="/kr/bbs/view\.do\?[^"]*nttId=(\d+)"', text)) == rows.keys(), "목록에서 읽지 못한 줄이 있음")
    return int(total[1].replace(",", "")), rows


class ViewPage(HTMLParser):
    """상세 화면의 숨은 필드, 제목, 게시일, 첨부, 본문 이미지."""

    def __init__(self, text: str):
        super().__init__()
        self.hidden, self.title, self.day, self.files, self.images = {}, "", "", [], []
        self.where = None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag == "input" and values.get("name") in ("nttId", "bbsId"):
            self.hidden.setdefault(values["name"], values.get("value"))
        elif tag == "div" and values.get("class") == "b_title":
            self.where = "header"
        elif self.where and tag in ("h2", "span"):
            self.where = tag
        elif tag == "a" and (call := re.search(r"fileDown\('([^']+)','(\d+)','(\w+)'\)", values.get("onclick") or "")):
            self.files.append({"atchFileId": call[1], "fileSn": call[2],
                               "name": (values.get("title") or "").removesuffix("파일 다운로드").strip()})
        elif tag == "img" and self.where is None:
            self.images.append(values.get("src") or "")

    def handle_endtag(self, tag):
        if self.where and tag == "div":
            self.where = None
        elif self.where == tag:
            self.where = "header"

    def handle_data(self, data):
        if self.where == "h2":
            self.title += data
        elif self.where == "span":
            self.day += data


# 본문은 편집기로 쓴 HTML이라 태그 짝이 맞지 않을 수 있다. 끝은 화면 틀의 고정된 글자로 찾는다.
BODY = re.compile(r'<div class="content_html">(.*?)</div>\s*(?:<!-- SNS 공유 -->|<script src="https://t1\.kakaocdn\.net/)', re.DOTALL)


def read_view(text: str, board: str, ident: str, title: str, day: str) -> dict | None:
    """정상 글이면 내용, 없는 글이면 None. 그 밖은 모두 실패."""
    page, body = ViewPage(text), BODY.search(text)
    need(body and page.hidden.get("bbsId") == board, "상세 화면 형식이 다름")
    images = [src for src in ViewPage(body[1]).images if src]
    found_title, found_day, content = squash(htmllib.escape(page.title)), page.day.strip(), bool(squash(body[1]) or images)
    if page.hidden.get("nttId") == "0" and not found_title and not found_day and not content:
        return None
    need(page.hidden.get("nttId") == ident, f"숨은 nttId가 다름: {page.hidden.get('nttId')}")
    need(found_title == title and found_day == day, f"제목·게시일이 목록과 다름: {found_title} {found_day}")
    need(content, "본문이 비어 있음")
    core = [board, ident, title, day, body[1], [[item["atchFileId"], item["fileSn"], item["name"]] for item in page.files]]
    return {"contentHash": hashlib.sha256(json.dumps(core, ensure_ascii=False).encode()).hexdigest(),
            "attachments": page.files, "images": images}


def reconcile(posts: dict, listed: dict, now: str, accepted: set, limit: int):
    """전체 목록과 글별 상태를 맞춘다. 한꺼번에 많이 빠졌으면 실패(부르는 쪽은 저장하지 않는다)."""
    for key, (title, day) in listed.items():
        post = posts.setdefault(key, {"originals": []})
        if post.get("state") != "present" or (post["title"], post["date"]) != (title, day):
            post["recheck"] = True
        for field in ("missingSince", "deletedAt"):
            post.pop(field, None)
        post |= {"state": "present", "title": title, "date": day}
    for key, post in posts.items():
        if post["state"] == "present" and key not in listed:
            post |= {"state": "missing", "missingSince": now}
            post.pop("bodyError", None)         # 목록에 있을 때의 오류. 다시 확인하면 새로 적힌다
    missing = [key for key, post in posts.items() if post["state"] == "missing" and key not in accepted]
    need(len(missing) <= limit, f"목록에서 빠진 글이 {len(missing)}건: {', '.join(missing)}")


def due(post: dict, store: Store, source: dict, now: datetime) -> bool:
    def within(then: str, days: int) -> bool:       # 시계가 앞섰던 기록은 지난 것으로 본다
        return timedelta(0) <= age(then, now) <= timedelta(days=days)
    if post["state"] == "deleted":
        return False
    if post["state"] == "missing":
        return not timedelta(0) <= age(post["missingSince"], now) < timedelta(days=1)
    return bool(post.get("recheck") or post.get("bodyError") or not post["originals"]
                or any(not store.object(item["sha256"]).is_file() for item in saved_items(post))
                or not within(post["checkedAt"], source["recheckBodyDays"])
                or post["state"] == "present"
                and post["date"] >= (now - timedelta(days=source["recentDays"])).date().isoformat())


def kisa_listing(context: Context, board: dict) -> dict:
    """게시판 전체 목록. 받는 동안 글이 바뀌었으면 처음부터 한 번 더."""
    for _ in range(2):
        rows, total, page = {}, None, 0
        while total is None or len(rows) < total:
            page += 1
            url = context.source["list"].format(board=board["id"], menuNo=board["menuNo"], page=page)
            for attempt in range(context.http["retries"]):
                path = context.fetch(url, "list", html=True)
                try:
                    now_total, found = list_page(path.read_text(encoding="utf-8"))
                    break
                except (Fail, ValueError):          # 일시적인 오류 화면. 끝까지 틀리면 화면을 격리 폴더에 남긴다
                    if attempt == context.http["retries"] - 1:
                        raise
                    time.sleep(2 ** attempt)
            context.received.pop(path)
            path.unlink()
            total = now_total if total is None else total
            if now_total != total or not found.keys() - rows.keys():
                break
            rows |= found
        if len(rows) == total == now_total:
            return {f"{board['id']}/{ident}": row for ident, row in rows.items()}
    raise Fail(f"{board['name']} 총 게시물 {total}건인데 목록에서 {len(rows)}건을 찾음")


def kisa_images(context: Context, urls: list[str], page_url: str, known: list[dict]) -> list[dict]:
    """본문 이미지. 받지 못해도 공지 수집의 실패가 아니다. 지금 본문의 것이 아닌 이전 이미지는 former로 남긴다."""
    known = [item for item in known if "sha256" in item]
    saved, found = {item["url"]: item for item in reversed(known)}, []         # 같은 주소면 앞의 것(최근 것)
    for src in dict.fromkeys(urls):
        if src.startswith("data:"):     # 페이지 원본에 들어 있음
            continue
        url = src
        try:
            url = quote(urljoin(page_url, src.strip()).split("#")[0], safe=string.punctuation)      # 한글 주소
            if url in saved and context.store.object(saved[url]["sha256"]).is_file():
                found.append({key: value for key, value in saved[url].items() if key != "former"})
                continue
            info = context.keep(context.fetch(url, "image"))
            found.append({"url": url, "sha256": info["sha256"], "size": info["size"], "receivedAt": info["receivedAt"]})
        except (Fail, ValueError) as error:
            found.append({"url": url, "error": str(error)})
    now = {item.get("sha256") for item in found}
    return found + [item | {"former": True} for item in known if item["sha256"] not in now]


def kisa_post(context: Context, key: str, post: dict) -> str | None:
    """글 하나를 확인해 상태를 바꾼다. 정상 글이나 없는 글이면 None, 아니면 이유."""
    board_id, _, ident = key.partition("/")
    board = next(item for item in context.source["boards"] if item["id"] == board_id)
    url, now = context.source["view"].format(board=board_id, menuNo=board["menuNo"], nttId=ident), context.now
    stamp = now.isoformat(timespec="seconds")
    for attempt in range(context.http["retries"]):
        try:
            path = context.fetch(url, key, html=True)
        except Fail as problem:         # fetch가 이미 다시 시도했다
            error = str(problem)
            break
        try:
            view = read_view(path.read_text(encoding="utf-8"), board_id, ident, post["title"], post["date"])
            if view is None and post["state"] == "present":
                raise Fail("목록에는 있지만 없는 글이라고 답함")
        except (Fail, ValueError) as problem:       # 받은 화면은 실행이 실패하면 격리 폴더에 남는다
            error = str(problem)
            time.sleep(2 ** attempt)
            continue
        if view is None:
            context.received.pop(path)
            path.unlink()
            post |= {"state": "deleted", "deletedAt": stamp}
            post.pop("bodyError", None)
            return None
        last = post["originals"][-1] if post["originals"] else None
        if last and post.get("contentHash") == view["contentHash"] and context.store.good(last["sha256"]):
            context.received.pop(path)
            path.unlink()
        else:
            info = context.keep(path)
            post["originals"].append({field: info[field] for field in ("sha256", "size", "receivedAt")})
        post |= {"checkedAt": stamp, "contentHash": view["contentHash"], "attachments": view["attachments"],
                 "images": kisa_images(context, view["images"], url, post.get("images", []))}
        post.pop("recheck", None)
        post.pop("bodyError", None)
        if post["state"] == "missing":
            post["state"] = "unlisted"
            post.pop("missingSince")
        return None
    post["bodyError"] = {"since": post.get("bodyError", {}).get("since", stamp), "reason": error}
    return error


def kisa_legacy(context: Context, posts: dict, listed: dict):
    """첫 실행: 기존 추출본에는 있지만 목록에 없는 글을 추출본과 함께 등록한다."""
    for board in context.source["boards"]:
        index = context.legacy / board["id"] / "index.json" if context.legacy else None
        if index is None or not index.is_file():
            continue
        for notice in json.loads(index.read_text(encoding="utf-8"))["notices"]:
            key, body = f"{board['id']}/{notice['nttId']}", index.with_name(f"{notice['nttId']}.html")
            if key not in listed:
                need(body.is_file(), f"목록에서 빠진 글의 기존 추출본이 없음: {body}")
                info = context.keep(context.new_file(body.read_bytes(), key))
                posts[key] = {"state": "present", "title": squash(notice["title"]), "date": notice["noticeDate"],
                              "originals": [{"sha256": info["sha256"], "size": info["size"], "form": "extract"}]}


def kisa(context: Context) -> dict:
    store, source, stamp = context.store, context.source, context.now.isoformat(timespec="seconds")
    posts = store.posts()
    if posts is None and context.previous:      # 목록 파일만 잃었으면 마지막으로 통과한 사본에서 되살린다
        sha = context.previous["files"][0]["sha256"]
        need(store.good(sha), "kisa-index.json이 없고 사본도 손상됨")
        posts = json.loads(store.object(sha).read_text(encoding="utf-8"))["posts"]
    first = posts is None
    posts, listed = posts or {}, {}
    for board in source["boards"]:
        found = kisa_listing(context, board)
        need(not first or len(found) >= source["baseline"][board["id"]] - source["maxMissing"],
             f"{board['name']} 첫 수집 기준보다 적음: {len(found)} < {source['baseline'][board['id']]}")
        listed |= found
    if first:
        kisa_legacy(context, posts, listed)
    reconcile(posts, listed, stamp, context.accepted.get("kisa_missing", set()), source["maxMissing"])
    save = lambda: store.write("kisa-index", {"posts": posts})
    save()

    # 원본이 없는 글, 오래 확인하지 않은 글 순서. 계속 실패하던 글은 맨 뒤.
    todo = sorted((key for key, post in posts.items() if due(post, store, source, context.now)),
                  key=lambda key: ("bodyError" in posts[key], posts[key].get("checkedAt", ""), key))
    streak = 0
    try:
        for number, key in enumerate(todo, 1):
            known_bad = "bodyError" in posts[key]
            error = kisa_post(context, key, posts[key])
            if error is None:
                streak = 0
            elif not known_bad and posts[key]["state"] == "present":      # 목록에서 빠진 글의 오류는 접속 장애가 아니다
                streak += 1
                need(streak < 5, f"상세 화면 5건이 연달아 실패해 멈춤: {error}")
            if number % 100 == 0:
                save()
                print(f"  kisa: {number}/{len(todo)}", flush=True)
    finally:
        save()
    for post in posts.values():
        for item in post["originals"] + post.get("images", []):
            if "sha256" in item and store.object(item["sha256"]).is_file():
                item.pop("lost", None)              # 백업에서 되돌림
            elif "sha256" in item and "bodyError" not in post and post["state"] != "missing":
                item.setdefault("lost", stamp)      # 손상되어 옮겨졌고 같은 내용을 다시 받지 못함
    save()
    states = [post["state"] for post in posts.values()]
    failed = [key for key, post in posts.items() if "bodyError" in post and post["state"] == "present"]
    counted = [key for key in failed if key not in context.accepted.get("kisa_body_failed", set())]
    need(len(counted) <= source["maxBodyFailed"], f"본문을 받지 못한 글이 {len(counted)}건: {', '.join(counted)}")
    warnings = [f"본문을 받지 못함: {key}: {posts[key]['bodyError']['reason']}" for key in failed]
    warnings += [f"목록에서 빠짐({post['state']}): {key}" + (f": {post['bodyError']['reason']}" if "bodyError" in post else "")
                 for key, post in posts.items() if post["state"] in ("missing", "unlisted")]
    warnings += [f"손상되어 잃은 원본: {key}: {item['sha256']}" for key, post in posts.items()
                 for item in post["originals"] + post.get("images", []) if "lost" in item]
    text = (store.state / "kisa-index.json").read_bytes()
    return {"files": [context.new_file(text, "kisa-index.json")], "dataDate": max(day for _, day in listed.values()),
            "warnings": warnings,
            "counts": {"records": len(listed), "missing": states.count("missing"), "unlisted": states.count("unlisted"),
                       "deleted": states.count("deleted"), "bodyFailed": len(failed), "checked": len(todo),
                       "attachments": sum(len(post.get("attachments", [])) for post in posts.values())}}


COLLECT = {"cvelist": cvelist, "nvd": nvd, "kev": kev, "epss": epss, "cwe": cwe, "capec": capec, "go": go,
           "debian": debian, "alpine": alpine,
           "ghsa": git_source, "rustsec": git_source, "kisa": kisa}


# ── 실행 ──────────────────────────────────────────────────────────────────

def load_curation(root: Path) -> tuple[dict, list]:
    """허용 기록(설계서 9.5절). 형식이 틀리면 실행하지 않는다."""
    def entries(name: str, fields: tuple) -> list:
        path = root / "curation" / name
        items = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        need(isinstance(items, list), f"{name}은 목록이어야 함")
        for item in items:
            need(isinstance(item, dict) and all(item.get(field) not in (None, "", []) for field in (*fields, "reason", "url", "by", "date")),
                 f"{name}에 빠진 항목이 있음: {item}")
            need(all(isinstance(item[field], str) for field in fields[:2]) and item["source"] in COLLECT, f"{name}의 출처나 이름이 틀림: {item}")
        return items
    accepted = {}
    for item in entries("overrides.json", ("source", "check")):
        if "input" in item:         # 빌드 검사의 허용. 수집에서는 쓰지 않는다
            continue
        need(item["check"] in ("id_removed", "kisa_missing", "kisa_body_failed") and isinstance(item.get("ids"), list)
             and item["ids"] and all(isinstance(key, str) and (not item["check"].startswith("kisa_") or re.fullmatch(r"B\d{7}/\d+", key))
                     for key in item["ids"]), f"overrides.json 항목이 틀림(KISA 글은 게시판/nttId로 적음): {item}")
        accepted.setdefault(item["source"], {}).setdefault(item["check"], set()).update(item["ids"])
    return accepted, entries("rebaseline.json", ("source", "key", "from", "to"))


def committed(root: Path) -> str:
    """설정과 수집기가 커밋된 그대로인지 확인하고 커밋을 돌려준다."""
    changed = git(root, "status", "--porcelain", "--", "sources.json", "curation", "collect.py").decode().strip()
    need(not changed, f"커밋하지 않은 설정으로는 수집하지 않음:\n{changed}")
    return git(root, "rev-parse", "HEAD").decode().strip()


def fresh_enough(store: Store, source: dict, state: dict | None, now: datetime) -> bool:
    """최소 간격이 지나지 않았고 원본이 모두 있으면 건너뛴다."""
    if not state:
        return False
    passed = age(state["runs"][-1]["checkedAt"], now)
    if source["id"] == "kisa" and store.posts() is None or source.get("git") and not (store.raw / "git" / source["id"] / "refs/koda/pinned").is_file():
        return False
    return timedelta(0) <= passed < timedelta(hours=source["minIntervalHours"]) and all(
        store.object(sha).is_file() for sha in store.referenced({source["id"]: {"runs": state["runs"][-1:]}}, posts=source["id"] == "kisa"))


def collect_one(store: Store, source: dict, config: dict, commit: str, accepted: dict, rebaseline: list,
                *, force=False, now=None, legacy=None) -> bool:
    name, now, started = source["id"], now or datetime.now(UTC), time.monotonic()
    entry, context = {"at": now.isoformat(timespec="seconds"), "source": name, "result": "interrupted"}, None
    try:
        context = Context(store, source, config["http"], now, accepted.get(name), rebaseline, legacy)
        if not force and fresh_enough(store, source, context.state, now):
            entry |= {"result": "skipped", "reason": f"마지막 성공 {context.previous['checkedAt']}"}
            print(f"건너뜀 {name}: {entry['reason']}", flush=True)
            return True
        run = accept(context, COLLECT[name](context), commit)
        entry |= {"result": "ok", "dataDate": run["dataDate"], "counts": run["counts"], "warnings": run["warnings"]}
        print(f"성공 {name}: 기준일 {run['dataDate']} {run['counts']}", *run["warnings"], sep="\n  주의: ", flush=True)
        return True
    except Exception as error:      # 어떤 예외든 그 출처만 실패로 끝낸다
        reason = str(error) if isinstance(error, Fail) else f"{type(error).__name__}: {error}"
        entry |= {"result": "failed", "reason": reason[:2000]}
        print(f"실패 {name}: {reason}", file=sys.stderr, flush=True)
        left = [path for path in context.received if path.exists()] if context else []
        try:
            if left:
                store.quarantine(name, left)
        except OSError as problem:
            print(f"격리하지 못함 {name}: {problem}", file=sys.stderr, flush=True)
        return False
    finally:
        store.log(**entry, seconds=round(time.monotonic() - started, 1))


def status(store: Store, sources: list[dict], now: datetime) -> int:
    attempts, stale, log, entry = {}, 0, store.state / "log.jsonl", {}
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines() if log.exists() else []:
        try:
            entry = json.loads(line)
            attempts[entry["source"]] = entry
        except (ValueError, KeyError, TypeError):       # 쓰다가 끊긴 줄
            continue
    for source in sources:
        name, rule, last = source["id"], source["freshness"], attempts.get(source["id"], {})
        try:
            state = store.source(name)
        except Fail as error:
            stale += 1
            print(f"{name:8} 상태를 읽지 못함: {error}")
            continue
        if state:
            run = state["runs"][-1]
            old = age(utc(run[rule["basis"]]), now)
            late = old > timedelta(days=rule["maxAgeDays"])
            stale += late
            print(f"{name:8} {'오래됨' if late else '정상'}  기준일 {run['dataDate'][:10]}  확인 {run['checkedAt'][:16]}Z  "
                  f"{run['counts']['records']}건")
            for warning in run["warnings"]:
                print(f"         주의: {warning}")
        else:
            stale += 1
            print(f"{name:8} 받은 적 없음")
        if last.get("result") in ("failed", "interrupted"):
            print(f"         마지막 시도 {'실패' if last['result'] == 'failed' else '중단'}({last.get('at')}): {last.get('reason', '')}")
    try:
        saved = store.read("backup")
        print("백업     " + (f"{'오래됨' if age(saved['at'], now) > timedelta(days=BACKUP_DAYS) else '정상'}  {saved['at'][:16]}Z  {saved['folder']}"
                           if saved else "한 적 없음"))
    except (Fail, KeyError, TypeError, ValueError) as error:
        print(f"백업     기록을 읽지 못함: {error}")
    if attempts and entry is attempts.get("-"):
        print(f"마지막 명령을 실행하지 못함({entry.get('at')}): {entry.get('reason', '')}")
    return 1 if stale else 0


def verify(store: Store) -> int:
    """보관 중인 원본을 모두 다시 읽어 해시를 확인한다. 손상된 것은 옮겨 두고 다음 수집이 다시 받게 한다."""
    git(store.root, "version")          # git 자체의 문제를 저장소 손상으로 보지 않는다
    runs = store.runs()
    wanted, problems = store.referenced(runs), []
    present, bad = store.scan()
    if "kisa" in runs and store.posts() is None:
        problems.append("kisa: state/kisa-index.json이 없음")
    for name, data in runs.items():
        run, repository = data["runs"][-1], store.raw / "git" / name
        if run.get("git"):
            try:
                git(repository, "fsck", "--no-dangling", "--no-progress")
                tree = git(repository, "rev-parse", f"{run['git']['commit']}^{{tree}}").decode().strip()
                need(tree == run["git"]["tree"], f"{run['git']['commit']}의 트리가 기록과 다름")
            except Fail as error:       # 출처가 이력을 다시 썼으면 여기에만 남아 있을 수 있으므로 지우지 않는다
                problems.append(f"{name}: 격리 폴더로 옮기고 다음 수집에서 다시 받음: {error}")
                if repository.exists():
                    store.quarantine("objects", [repository])
    report = {"at": datetime.now(UTC).isoformat(timespec="seconds"), "objects": len(present), "bad": bad,
              "missing": sorted(wanted - present - set(bad)), "problems": problems, "unreferenced": len(present - wanted)}
    store.write("scrub", report)
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 1 if bad or report["missing"] or problems else 0


def backup(store: Store, folder: Path, now: datetime) -> int:
    """원본 전부와 state/, kisa/, raw/git을 더한다(설계서 6.7절). 전에 백업한 것은 지우거나 덮어쓰지 않는다."""
    # ponytail: 빌더(3단계)가 생기면 shipped.json과 반입한 빌드의 매니페스트·보고서도 넣는다
    there, missing, copied, runs = Store(folder), [], set(), store.runs()
    # 상태가 없으면 무엇이 빠졌는지 알 수 없어, 빈 백업이 끝난 백업처럼 보인다
    need(runs and store.posts(), "수집 기록(state/)이나 KISA 글 목록이 없음. 먼저 복원하거나 수집해야 함")
    problems = [f"{name}: 수집 기록이 없음" for name in COLLECT if name not in runs]
    problems += [f"{name}: git 작업 저장소가 없음" for name, data in runs.items()
                 if data["runs"][-1].get("git") and not (store.raw / "git" / name).is_dir()]
    need((folder / "snapshots").is_dir() or all(path.name.startswith(".") for path in folder.iterdir()),
         f"비어 있지 않고 백업 폴더도 아님: {folder}")
    shutil.rmtree(there.tmp, ignore_errors=True)
    for path in (folder / "snapshots", there.raw / "objects", there.tmp):
        path.mkdir(parents=True, exist_ok=True)
    try:
        good, bad = there.scan()
        here = {path.name for path in (store.raw / "objects").glob("*/*") if SHA256.fullmatch(path.name)}
        for sha in sorted((store.referenced(runs) | here) - good):
            if not store.good(sha):
                missing.append(sha)
                continue
            part = there.temp()
            shutil.copyfile(store.object(sha), part)
            need(file_sha(part) == sha, f"복사본이 원본과 다름: {sha}")
            there.put(part, sha)
            copied.add(sha)
        part = there.temp()
        with tarfile.open(part, "w:gz") as tar:
            for name in ("state", "kisa", "raw/git"):
                if (store.root / name).exists():
                    tar.add(store.root / name, name)
        with tarfile.open(part) as tar:
            for item in tar:
                need(item.isdir() or hashlib.file_digest(tar.extractfile(item), "sha256").hexdigest() == file_sha(store.root / item.name),
                     f"묶음의 파일이 원본과 다름: {item.name}")
        with open(part, "rb") as file:
            os.fsync(file.fileno())
        snapshot = folder / "snapshots" / f"{now.strftime('%Y%m%dT%H%M%SZ')}.tar.gz"
        need(not snapshot.exists(), f"이미 있는 백업: {snapshot}")
        part.replace(snapshot)
    finally:
        shutil.rmtree(there.tmp, ignore_errors=True)
    report = {"at": now.isoformat(timespec="seconds"), "folder": str(folder), "snapshot": snapshot.name,
              "objects": len(good | copied), "copied": len(copied), "bad": bad, "lost": sorted(set(bad) - copied),
              "missing": missing, "problems": problems}
    if not missing and not problems:    # 빠진 것이 있으면 끝난 백업으로 적지 않는다
        store.write("backup", report)
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 1 if bad or missing or problems else 0


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description="취약점 자료 수집기")
    parser.add_argument("source", nargs="*", help="수집할 출처(없으면 전부)")
    parser.add_argument("--force", action="store_true", help="최소 간격이 지나지 않아도 수집")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="출처별 상태만 표시")
    mode.add_argument("--verify", action="store_true", help="보관 중인 원본 전체 점검")
    mode.add_argument("--backup", type=Path, metavar="폴더", help="다른 디스크에 이미 있는 폴더에 백업")
    options = parser.parse_args(arguments)
    store = Store(ROOT)
    try:
        config = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
        sources = {source["id"]: source for source in config["sources"]}
        need(sources.keys() == COLLECT.keys(), "sources.json과 수집기의 출처가 다름")
        unknown = [name for name in options.source if name not in sources]
        need(not unknown, f"모르는 출처: {', '.join(unknown)}. 쓸 수 있는 출처: {', '.join(COLLECT)}")
        if options.status:
            return status(store, list(sources.values()), datetime.now(UTC))
        with store.lock():
            if options.verify:
                return verify(store)
            if options.backup:
                need(options.backup.is_dir(), f"백업 폴더가 없음(디스크가 연결됐는지 확인): {options.backup}")
                need(options.backup.stat().st_dev != ROOT.stat().st_dev, f"원본과 같은 볼륨에는 백업하지 않음: {options.backup}")
                return backup(store, options.backup.resolve(), datetime.now(UTC))
            commit = committed(ROOT)
            accepted, rebaseline = load_curation(ROOT)
            free = shutil.disk_usage(ROOT).free
            need(free >= MIN_FREE_BYTES, f"남은 공간이 부족함: {free / 10**9:.1f}GB")
            results = [collect_one(store, sources[name], config, commit, accepted, rebaseline,
                                   force=options.force, legacy=ROOT / "kisa")
                       for name in COLLECT if not options.source or name in options.source]
            try:
                store.clean()
            except (Fail, OSError) as error:
                results.append(False)
                print(f"정리하지 않음: {error}", file=sys.stderr)
            return 0 if all(results) else 1
    except (Fail, OSError, ValueError) as error:
        print(f"실행하지 못함: {error}", file=sys.stderr)
        if not options.status and store.state.is_dir():
            store.log(at=datetime.now(UTC).isoformat(timespec="seconds"), source="-", result="refused", reason=str(error)[:2000])
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
