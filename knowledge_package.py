"""빌드를 반입 파일로 묶고 두 가지로 서명하고 확인한다(설계서 11.1, 11.2, 11.4절).

    python3 knowledge_package.py keys <KEY_ID> <폴더>              키 두 쌍(RSA-3072, ML-DSA-87)을 만든다
    python3 knowledge_package.py make <빌드 ID> <KEY_ID> <키 폴더>   packages/에 반입 파일을 만든다
    python3 knowledge_package.py check <파일> <공개키 폴더>          서명과 해시를 확인한다

개인키 암호는 openssl이 터미널에서 직접 묻는다. 이 스크립트는 암호를 받지 않는다.
KEY_ID가 test-로 시작하면 시험용이다. 시험용 키만 암호 없이 쓸 수 있고, 파일 이름 끝에 -test가 붙는다.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import collect
import knowledge_build
from collect import Fail, need

ROOT = Path(__file__).resolve().parent
MANIFEST = "manifest.sha256"
SIGNATURES = {"rsa": "manifest.sha256.sig", "mldsa": "manifest.sha256.mldsa.sig"}
PAYLOAD = ("build-manifest.json", "quarantined-ids.json", "validation-report.json", "knowledge.db")
MEMBERS = (MANIFEST, *SIGNATURES.values(), "metadata.env", *PAYLOAD)      # 큰 knowledge.db를 풀지 않고 서명부터 보도록 작은 것이 앞
FIELDS = {"DATASET_TYPE", "KEY_ID", "BUILD_SEQUENCE", "BUILT_AT", "NOT_AFTER", "SCHEMA_VERSION", "COMPARATOR_VERSION"}
KEY_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
NEW_KEY = {"rsa": ("RSA", "-pkeyopt", "rsa_keygen_bits:3072"), "mldsa": ("ML-DSA-87",)}
KEY_TEXT = {"rsa": "Public-Key: (3072 bit)\nModulus:", "mldsa": "ML-DSA-87 Public-Key:"}      # openssl pkey -text의 첫머리
LOCK = ("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-iter", "600000")    # genpkey의 암호화는 반복이 2,048번뿐이라 쓰지 않는다
VALID, SKEW = timedelta(days=90), timedelta(days=1)                      # SKEW: 서명한 장비와 확인하는 장비의 시계 차이
NEED_BYTES = 2 * 10**9
SMALL = 65536


def openssl(*arguments, data=None):
    done = subprocess.run(["openssl", *map(str, arguments)], input=data, capture_output=True, text=True, check=False)
    need("Could not find private key" not in done.stderr, "개인키를 열지 못함(암호가 틀림). 남은 파일은 없으니 같은 명령을 다시 실행하면 됨")
    need(done.returncode == 0, f"openssl {arguments[0]} 실패(3.5 이상이어야 함): {done.stderr.strip()[-300:]}")
    return done.stdout


# ── 키 ────────────────────────────────────────────────

def key_path(folder, key_id, algorithm, kind):
    return folder / f"koda-knowledge-{key_id}.{algorithm}.{kind}.pem"


def is_test(key_id):
    return key_id.startswith("test-")


def is_locked(path):
    """개인키가 암호로 잠겼는지. 빈 암호로 열리면 잠기지 않은 것으로 본다."""
    return path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") and subprocess.run(
        ["openssl", "pkcs8", "-in", str(path), "-passin", "pass:", "-out", os.devnull], capture_output=True, check=False).returncode != 0


def key_folder(root, folder, key_id):
    need(KEY_ID.fullmatch(key_id), f"KEY_ID는 영어 소문자, 숫자, -만 32자까지: {key_id}")
    folder = Path(folder).resolve()
    need(folder.is_dir(), f"키 폴더가 없음: {folder}")
    need(not any(path.samefile(root) for path in (folder, *folder.parents)), "키는 저장소 밖에 두어야 함")
    return folder


def make_keys(root, key_id, folder):
    folder = key_folder(root, folder, key_id)
    paths = [key_path(folder, key_id, algorithm, kind) for algorithm in NEW_KEY for kind in ("key", "pub")]
    need(not any(path.exists() for path in paths), f"이미 있는 KEY_ID: {key_id}")
    try:
        for algorithm, kind in NEW_KEY.items():
            print(f"{kind[0]} 키를 만듦", flush=True)
            private = openssl("genpkey", "-algorithm", *kind, "-outpubkey", key_path(folder, key_id, algorithm, "pub"))
            openssl(*(("pkey",) if is_test(key_id) else LOCK), "-out", key_path(folder, key_id, algorithm, "key"), data=private)
            need(is_test(key_id) or is_locked(key_path(folder, key_id, algorithm, "key")), "빈 암호는 쓸 수 없음")
    except BaseException:
        for path in paths:
            path.unlink(missing_ok=True)
        raise
    return paths


def key_ids(folder):
    """공개키 폴더의 KEY_ID. 하나라도 짝이 없거나 알고리즘이 다르면 아무 키도 쓰지 않는다."""
    found = sorted({path.name.removeprefix("koda-knowledge-").partition(".")[0] for path in Path(folder).glob("koda-knowledge-*.pub.pem")})
    need(found, f"공개키가 없음: {folder}")
    for key_id in found:
        for algorithm, text in KEY_TEXT.items():
            path = key_path(Path(folder), key_id, algorithm, "pub")
            need(path.is_file(), f"공개키가 없음: {path.name}")
            need(openssl("pkey", "-pubin", "-in", path, "-noout", "-text").startswith(text), f"알고리즘이 다른 공개키: {path.name}")
    return found


# ── 서명 ──────────────────────────────────────────────

def sign(folder, key_id, keys):
    manifest = folder / MANIFEST
    rsa, mldsa = (key_path(keys, key_id, algorithm, "key") for algorithm in SIGNATURES)
    openssl("dgst", "-sha256", "-sign", rsa, "-out", folder / SIGNATURES["rsa"], manifest)
    openssl("pkeyutl", "-sign", "-rawin", "-inkey", mldsa, "-in", manifest, "-out", folder / SIGNATURES["mldsa"])


def is_signed(folder, key_id, keys):
    """두 서명이 모두 이 KEY_ID의 키와 맞는지."""
    manifest = folder / MANIFEST
    rsa, mldsa = (key_path(keys, key_id, algorithm, "pub") for algorithm in SIGNATURES)
    return all(subprocess.run(["openssl", *map(str, command)], capture_output=True, check=False).returncode == 0 for command in (
        ("dgst", "-sha256", "-verify", rsa, "-signature", folder / SIGNATURES["rsa"], manifest),
        ("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", mldsa, "-in", manifest, "-sigfile", folder / SIGNATURES["mldsa"])))


# ── 만들기 ────────────────────────────────────────────

def write_manifest(folder):
    hashes = {name: collect.file_sha(folder / name) for name in ("metadata.env", *PAYLOAD)}
    (folder / MANIFEST).write_text("".join(f"{sha}  {name}\n" for name, sha in hashes.items()), encoding="utf-8")
    return hashes


def archive(folder, package):
    # ponytail: 압축 1단계(약 1분 20초). 통합 파일이 1GB를 넘으면 단계를 올린다(설계서 11.1절)
    done = subprocess.run(["bsdtar", "-c", "-f", str(package), "--format", "7zip", "--options", "7zip:compression=lzma2,7zip:compression-level=1",
                           "--no-mac-metadata", "--no-xattrs", "--no-acls", "--no-fflags", "-C", str(folder), *MEMBERS],
                          capture_output=True, text=True, check=False)
    need(done.returncode == 0, f"압축 실패: {done.stderr.strip()[-300:]}")


def make(root, build, key_id, keys, now):
    """빌드 하나를 서명한 반입 파일로 만든다. 다 만든 파일을 다시 확인한 뒤에만 packages/에 남긴다."""
    keys, source = key_folder(root, keys, key_id), root / "build" / build
    need("/" not in build and (source / "build-manifest.json").is_file(), f"없는 빌드 ID: {build}")
    raw = (source / "build-manifest.json").read_bytes()
    built = json.loads(raw)
    need(set(built.get("files", ())) == set(PAYLOAD) - {"build-manifest.json"}, "빌드 매니페스트의 파일 목록이 다름")
    need(any(x["logical_hash"] == built["logical_hash"] for x in built.get("rebuilds", ())),
         f"다시 만들어 비교한 기록이 없음. 먼저 실행: python3 knowledge_build.py --rebuild {source.name}")
    for algorithm in SIGNATURES:
        path = key_path(keys, key_id, algorithm, "key")
        need(path.is_file(), f"개인키가 없음: {path.name}")
        need(is_test(key_id) or is_locked(path), f"암호가 없는 개인키: {path.name}")
    order = str(built["build_sequence"])
    target = root / "packages" / f"koda-vulnerability-knowledge-{order[:8]}-{order[8:]}{'-test' if is_test(key_id) else ''}.7z"
    need(not target.exists(), f"이미 있는 파일: {target.name}")
    target.parent.mkdir(exist_ok=True)
    with knowledge_build.workspace(root) as work:
        stage, public = work / "stage", work / "public"
        stage.mkdir()
        public.mkdir()
        for algorithm in SIGNATURES:                      # 서명한 뒤 키 매체를 분리해도 확인할 수 있게 옮겨 둔다
            shutil.copy(key_path(keys, key_id, algorithm, "pub"), public)
        key_ids(public)
        for name in PAYLOAD:
            os.link(source / name, stage / name)
        metadata = {"DATASET_TYPE": "knowledge", "KEY_ID": key_id, "BUILD_SEQUENCE": order, "BUILT_AT": built["built_at"],
                    "NOT_AFTER": (now + VALID).isoformat(timespec="seconds"), "SCHEMA_VERSION": built["schema_version"],
                    "COMPARATOR_VERSION": built["comparator_version"]}
        (stage / "metadata.env").write_text("".join(f"{key}={value}\n" for key, value in metadata.items()), encoding="utf-8")
        hashes = write_manifest(stage)
        for name, sha in (built["files"] | {"build-manifest.json": hashlib.sha256(raw).hexdigest()}).items():
            need(hashes[name] == sha, f"{name}이 빌드 매니페스트와 다름")
        sign(stage, key_id, keys)
        need(is_signed(stage, key_id, public), "개인키와 공개키가 짝이 아님")
        print("서명함. 키를 넣은 매체는 이제 분리해도 됨. 압축하고 확인하는 중", flush=True)
        package = work / target.name
        archive(stage, package)
        check(package, public, now)
        Path(f"{target}.sha256").write_text(f"{collect.file_sha(package)}  {target.name}\n", encoding="utf-8")
        package.rename(target)
    return target, metadata


# ── 확인 (설계서 11.4절 2~4, 7번) ─────────────────────

def member(package, name):
    """압축 안의 파일 하나를 디스크에 풀지 않고 stdout으로 읽는다. 읽다가 깨지면 서명이나 해시가 맞지 않게 된다."""
    return subprocess.Popen(["bsdtar", "-q", "-x", "-O", "-f", str(package), name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def small(package, name):
    with member(package, name) as process:
        data = process.stdout.read(SMALL + 1)
    need(len(data) <= SMALL, f"너무 큰 파일: {name}")
    return data


def check(package, keys, now):
    """서명 → 메타데이터 → 나머지 파일의 해시 순으로 본다. 앞의 것이 틀리면 뒤의 것은 읽지 않는다.

    보증하는 것은 안에 든 파일이다. 7z 뒤에 덧붙은 바이트처럼 압축 파일 자체가 바뀐 것은 함께 만든 .sha256으로 본다."""
    with open(package, "rb") as file:
        need(file.read(6) == b"7z\xbc\xaf\x27\x1c", "7z 파일이 아님")
    # bsdtar는 다른 형식도 읽고, tar와 zip에서는 ._로 시작하는 파일을 목록에서 숨긴다. !mac-ext는 숨기지 않게 한다
    listed = subprocess.run(["bsdtar", "--options", "!mac-ext", "-t", "-f", str(package)], capture_output=True, text=True, errors="replace", check=False)
    need(listed.returncode == 0, f"7z를 읽지 못함: {listed.stderr.strip()[-300:]}")
    need(sorted(listed.stdout.splitlines()) == sorted(MEMBERS), f"파일 목록이 다름: {listed.stdout.splitlines()[:20]}")
    known = key_ids(keys)
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for name in (MANIFEST, *SIGNATURES.values()):
            (folder / name).write_bytes(small(package, name))
        signer = next((key_id for key_id in known if is_signed(folder, key_id, Path(keys))), None)
        need(signer, "서명이 틀림. RSA와 ML-DSA 서명이 모두 같은 KEY_ID의 키와 맞아야 함")
        lines = [line.split("  ") for line in (folder / MANIFEST).read_text(encoding="utf-8").splitlines()]
    need(sorted(line[-1] for line in lines) == sorted(("metadata.env", *PAYLOAD)) and all(len(line) == 2 for line in lines), "매니페스트의 파일 목록이 다름")
    hashes = {name: sha for sha, name in lines}
    raw = small(package, "metadata.env")
    need(hashlib.sha256(raw).hexdigest() == hashes["metadata.env"], "metadata.env가 매니페스트와 다름")
    pairs = [line.partition("=")[::2] for line in raw.decode("utf-8").splitlines()]
    metadata = dict(pairs)
    need(len(pairs) == len(metadata) and set(metadata) == FIELDS, "metadata.env의 항목이 다름")
    need(metadata["DATASET_TYPE"] == "knowledge", f"자료 종류가 다름: {metadata['DATASET_TYPE']}")
    need(metadata["KEY_ID"] == signer, f"KEY_ID가 서명한 키와 다름: {metadata['KEY_ID']}, 서명한 키 {signer}")
    expiry = datetime.fromisoformat(collect.utc(metadata["NOT_AFTER"]))
    need(now < expiry, f"만료됨: {metadata['NOT_AFTER']}")
    need(expiry <= now + VALID + SKEW, f"만료일이 {VALID.days}일보다 뒤임: {metadata['NOT_AFTER']}")
    for name in PAYLOAD:
        with member(package, name) as process:
            sha = hashlib.file_digest(process.stdout, "sha256").hexdigest()
        need(sha == hashes[name], f"{name}이 매니페스트와 다름")
    return metadata


def main(arguments):
    parser = argparse.ArgumentParser(description="knowledge 반입 파일을 만들고 서명하고 확인")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text, fields in (("keys", "키 두 쌍을 만듦", ("key_id", "keys")), ("make", "빌드를 서명한 반입 파일로 만듦", ("build", "key_id", "keys")),
                               ("check", "반입 파일의 서명과 해시를 확인", ("package", "keys"))):
        command = commands.add_parser(name, help=text)
        for field in fields:
            command.add_argument(field, help={"key_id": "KEY_ID", "keys": "키 폴더", "build": "빌드 ID", "package": "반입 파일"}[field])
    options, now = parser.parse_args(arguments), datetime.now(UTC)
    try:
        if options.command == "keys":
            print("\n".join(map(str, make_keys(ROOT, options.key_id, options.keys))))
            return 0
        if options.command == "make":
            with collect.Store(ROOT).lock():
                free = shutil.disk_usage(ROOT).free
                need(free >= NEED_BYTES, f"남은 공간이 부족함: {free / 10**9:.1f}GB")
                package, metadata = make(ROOT, options.build, options.key_id, options.keys, now)
        else:
            package, metadata = Path(options.package), check(options.package, options.keys, now)
        print(f"{package} ({package.stat().st_size / 10**6:,.0f}MB): 서명 두 개와 파일 해시가 맞음")
        print("\n".join(f"  {key}={value}" for key, value in metadata.items()))
        return 0
    except (Fail, OSError, ValueError) as error:
        print(f"중단함: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
