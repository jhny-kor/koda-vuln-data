"""반입 파일: 만들기 → 확인, 그리고 거부해야 하는 경우. 키는 시험할 때마다 새로 만든다."""
import contextlib
import hashlib
import io
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import knowledge_package as kp
from collect import Fail

NOW = datetime(2026, 12, 24, 3, tzinfo=UTC)
BUILD = "20261224T010203Z-abcdef0"
HERE = Path(__file__).resolve().parent


class PackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        cls.keys, cls.others = cls.shared / "keys", cls.shared / "others"
        cls.keys.mkdir()
        cls.others.mkdir()
        cls.root = cls.repository(cls.shared / "repo")
        with contextlib.redirect_stdout(io.StringIO()):
            kp.make_keys(cls.root, "test-a", cls.keys)
            kp.make_keys(cls.root, "test-b", cls.others)
            cls.package, cls.metadata = kp.make(cls.root, BUILD, "test-a", cls.keys, NOW)

    @staticmethod
    def repository(root, **changes):
        folder = root / "build" / BUILD
        folder.mkdir(parents=True)
        files = {"knowledge.db": os.urandom(300_000), "quarantined-ids.json": b"[]\n", "validation-report.json": b'{"checks": []}\n'}
        for name, data in files.items():
            (folder / name).write_bytes(data)
        (folder / "build-manifest.json").write_text(json.dumps({
            "build_id": BUILD, "build_sequence": 20261224010203, "built_at": "2026-12-24T01:05:00+00:00", "schema_version": "1.0",
            "comparator_version": "1.0", "logical_hash": "a" * 64, "rebuilds": [{"logical_hash": "a" * 64}],
            "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}} | changes))
        return root

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def make(self, root, key_id="test-a", keys=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return kp.make(root, BUILD, key_id, keys or self.keys, NOW)

    def forge(self, change=lambda folder: None, *, signer=None):
        """정상 파일을 풀어 고친 뒤 다시 묶는다. signer가 있으면 매니페스트를 새로 쓰고 그 키로 다시 서명한다."""
        folder = Path(tempfile.mkdtemp(dir=self.work))
        subprocess.run(["bsdtar", "-x", "-f", self.package, "-C", folder], check=True)
        change(folder)
        if signer:
            kp.write_manifest(folder)
            kp.sign(folder, *signer)
        package = Path(f"{folder}.7z")
        subprocess.run(["bsdtar", "-c", "-f", package, "--format", "7zip", "-C", folder, *sorted(os.listdir(folder))], check=True)
        return package

    def refused(self, message, package, keys=None, now=NOW):
        with self.assertRaisesRegex(Fail, message):
            kp.check(package, keys or self.keys, now)

    @staticmethod
    def field(key, value):
        def change(folder):
            path = folder / "metadata.env"
            path.write_text("".join(f"{key}={value}\n" if line.startswith(f"{key}=") else line for line in path.read_text().splitlines(keepends=True)))
        return change

    # ── 만들기 ──

    def test_package_has_both_signatures_and_nothing_else(self):
        self.assertEqual(self.package, self.root / "packages/koda-vulnerability-knowledge-20261224-010203-test.7z")
        self.assertEqual(kp.check(self.package, self.keys, NOW), self.metadata)
        self.assertEqual(self.metadata, {
            "DATASET_TYPE": "knowledge", "KEY_ID": "test-a", "BUILD_SEQUENCE": "20261224010203", "BUILT_AT": "2026-12-24T01:05:00+00:00",
            "NOT_AFTER": "2027-03-24T03:00:00+00:00", "SCHEMA_VERSION": "1.0", "COMPARATOR_VERSION": "1.0"})
        listed = subprocess.run(["bsdtar", "-t", "-f", self.package], capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(listed, list(kp.MEMBERS))
        self.assertEqual(Path(f"{self.package}.sha256").read_text(), f"{hashlib.sha256(self.package.read_bytes()).hexdigest()}  {self.package.name}\n")
        self.assertEqual(sorted(path.name for path in (self.root / "build").iterdir()), [BUILD])           # 작업 폴더를 남기지 않음
        for name in kp.PAYLOAD:
            with kp.member(self.package, name) as process:
                self.assertEqual(process.stdout.read(), (self.root / "build" / BUILD / name).read_bytes())

    def test_unchecked_or_changed_build_is_not_signed(self):
        for name, changes, message in (("never", {"rebuilds": []}, "--rebuild"), ("differs", {"rebuilds": [{"logical_hash": "b" * 64}]}, "--rebuild"),
                                       ("files", {"files": {}}, "파일 목록이 다름"), ("other", {"rebuilds": [], "files": {"a": "b"}}, "파일 목록이 다름")):
            with self.subTest(name), self.assertRaisesRegex(Fail, message):
                self.make(self.repository(self.work / name, **changes))
        for name in ("knowledge.db", "quarantined-ids.json", "validation-report.json"):
            root = self.repository(self.work / f"changed-{name}")
            with open(root / "build" / BUILD / name, "ab") as file:
                file.write(b" ")
            with self.subTest(name), self.assertRaisesRegex(Fail, f"{name}이 빌드 매니페스트와 다름"):
                self.make(root)
            self.assertEqual(list((root / "packages").iterdir()), [])
        for name in ("20260101T000000Z-0000000", f"build/{BUILD}", f"/elsewhere/{BUILD}", f"../build/{BUILD}"):
            with self.subTest(name), self.assertRaisesRegex(Fail, "없는 빌드 ID"):
                kp.make(self.root, name, "test-a", self.keys, NOW)
        with self.assertRaisesRegex(Fail, "이미 있는 파일"):
            self.make(self.root)

    def test_package_that_fails_its_own_check_is_not_kept(self):
        root = self.repository(self.work / "repo")
        with mock.patch.object(kp, "check", side_effect=Fail("틀림")), self.assertRaisesRegex(Fail, "틀림"):
            self.make(root)
        self.assertEqual(list((root / "packages").iterdir()), [])

    def test_build_manifest_changed_while_making_is_caught(self):
        root = self.repository(self.work / "repo")
        path = root / "build" / BUILD / "build-manifest.json"

        def meanwhile(folder, write=kp.write_manifest):
            path.write_text(path.read_text() + " ")
            return write(folder)
        with mock.patch.object(kp, "write_manifest", meanwhile), self.assertRaisesRegex(Fail, "build-manifest.json이 빌드 매니페스트와 다름"):
            self.make(root)

    def test_wrong_keys_are_caught_before_the_key_medium_may_be_removed(self):
        """짝이 아닌 키는 서명 직후에, 종류가 다른 키는 서명하기 전에 멈춘다. '분리해도 됨'을 알린 뒤가 아니다."""
        root = self.repository(self.work / "repo")
        for name, source, message, signs in (("pair", (self.others, "test-b", "mldsa"), "짝이 아님", 1), ("kind", (self.keys, "test-a", "rsa"), "알고리즘이 다른", 0)):
            keys = self.work / name
            shutil.copytree(self.keys, keys)
            shutil.copy(kp.key_path(*source, "pub"), kp.key_path(keys, "test-a", "mldsa", "pub"))
            with (self.subTest(name), contextlib.redirect_stdout(io.StringIO()) as shown, mock.patch.object(kp, "sign", side_effect=kp.sign) as sign,
                  self.assertRaisesRegex(Fail, message)):
                kp.make(root, BUILD, "test-a", keys, NOW)
            self.assertEqual((shown.getvalue(), sign.call_count), ("", signs))
        self.assertEqual(list((root / "packages").iterdir()), [])

    # ── 확인 ──

    def test_altered_content_is_refused(self):
        def append(name):
            def change(folder):
                with open(folder / name, "ab") as file:
                    file.write(b"\n")
            return change
        for name in kp.PAYLOAD:
            with self.subTest(name):
                self.refused(f"{name}이 매니페스트와 다름", self.forge(append(name)))
        self.refused("metadata.env가 매니페스트와 다름", self.forge(append("metadata.env")))
        self.refused("서명이 틀림", self.forge(append(kp.MANIFEST)))
        self.refused("너무 큰 파일", self.forge(lambda folder: (folder / kp.MANIFEST).write_bytes(bytes(kp.SMALL + 1))))

    def test_both_signatures_are_required_from_one_key_id(self):
        both = self.work / "both"
        shutil.copytree(self.keys, both)
        shutil.copytree(self.others, both, dirs_exist_ok=True)
        self.assertEqual(kp.check(self.package, both, NOW)["KEY_ID"], "test-a")
        for algorithm, name in kp.SIGNATURES.items():
            def mix(folder, name=name):
                mine = {other: (folder / other).read_bytes() for other in kp.SIGNATURES.values() if other != name}
                kp.sign(folder, "test-b", self.others)
                for other, data in mine.items():
                    (folder / other).write_bytes(data)
            with self.subTest(algorithm):
                self.refused("서명이 틀림", self.forge(mix), keys=both)
                self.refused("서명이 틀림", self.forge(lambda folder, name=name: (folder / name).write_bytes(b"")))
                self.refused("파일 목록이 다름", self.forge(lambda folder, name=name: (folder / name).unlink()))

    def test_unknown_or_claimed_key_is_refused(self):
        self.refused("서명이 틀림", self.package, keys=self.others)
        self.refused("KEY_ID가 서명한 키와 다름", self.forge(self.field("KEY_ID", "test-b"), signer=("test-a", self.keys)))

    def test_signed_but_wrong_metadata_is_refused(self):
        signer = ("test-a", self.keys)
        self.refused("자료 종류가 다름", self.forge(self.field("DATASET_TYPE", "unified"), signer=signer))
        for text in ("EXTRA=1\n", "KEY_ID=test-a\n"):
            def add(folder, text=text):
                with open(folder / "metadata.env", "a") as file:
                    file.write(text)
            with self.subTest(text):
                self.refused("metadata.env의 항목이 다름", self.forge(add, signer=signer))

    def test_signed_manifest_must_list_exactly_the_files(self):
        def rewrite(change):
            def apply(folder):
                lines = (folder / kp.MANIFEST).read_text().splitlines(keepends=True)
                (folder / kp.MANIFEST).write_text("".join(change(lines)))
                kp.sign(folder, "test-a", self.keys)
            return apply
        for name, change in (("missing", lambda lines: lines[:-1]), ("extra", lambda lines: [*lines, f"{'0' * 64}  other\n"]),
                             ("twice", lambda lines: [*lines, lines[-1]]), ("three parts", lambda lines: ["x  " + lines[0], *lines[1:]])):
            with self.subTest(name):
                self.refused("매니페스트의 파일 목록이 다름", self.forge(rewrite(change)))

    def test_nothing_is_read_before_the_signature_is_checked(self):
        read = []

        def spy(package, name, member=kp.member):
            read.append(name)
            return member(package, name)
        signed = [kp.MANIFEST, *kp.SIGNATURES.values()]
        with mock.patch.object(kp, "member", spy):
            self.refused("서명이 틀림", self.package, keys=self.others)
            self.assertEqual(read, signed)
            read.clear()
            self.refused("만료됨", self.package, now=NOW + timedelta(days=91))
            self.assertEqual(read, [*signed, "metadata.env"])

    def test_only_a_real_7z_is_read(self):
        """bsdtar는 tar와 zip도 읽고 그 안의 ._ 파일은 목록에서 숨긴다. 서명하지 않은 파일이 묻어 들어오면 안 된다."""
        folder = self.work / "files"
        folder.mkdir()
        subprocess.run(["bsdtar", "-x", "-f", self.package, "-C", folder], check=True)
        hidden = b"\0\5\x16\7" + bytes(9000)
        for name, mode in (("plain", "w"), ("gz", "w:gz")):
            with tarfile.open(self.work / name, mode) as tar:
                for member in kp.MEMBERS:
                    tar.add(folder / member, member)
        with zipfile.ZipFile(self.work / "zip", "w") as pack:
            for member in kp.MEMBERS:
                pack.write(folder / member, member)
            pack.writestr("__MACOSX/._knowledge.db", hidden)
        for name in ("plain", "gz", "zip"):
            with self.subTest(name):
                self.refused("7z 파일이 아님", self.work / name)
        with tarfile.open(self.work / "disguised", "w", format=tarfile.GNU_FORMAT, encoding="latin-1") as tar:       # 첫 6바이트가 7z와 같은 tar
            info = tarfile.TarInfo("7z\xbc\xaf\x27\x1c/._" + kp.MANIFEST)
            info.size = len(hidden)
            tar.addfile(info, io.BytesIO(hidden))
            for member in kp.MEMBERS:
                tar.add(folder / member, member)
        self.assertTrue((self.work / "disguised").read_bytes().startswith(b"7z\xbc\xaf\x27\x1c"))
        self.refused("파일 목록이 다름", self.work / "disguised")

    def test_expiry(self):
        self.assertTrue(kp.check(self.package, self.keys, NOW + timedelta(days=90, seconds=-1)))
        self.refused("만료됨", self.package, now=NOW + timedelta(days=90))
        self.assertTrue(kp.check(self.package, self.keys, NOW - timedelta(days=1)))                       # 확인하는 장비의 시계가 하루 늦어도 됨
        self.refused("90일보다 뒤", self.package, now=NOW - timedelta(days=1, seconds=1))
        signer = ("test-a", self.keys)
        self.refused("90일보다 뒤", self.forge(self.field("NOT_AFTER", "9999-01-01T00:00:00+00:00"), signer=signer))
        self.assertTrue(kp.check(self.forge(self.field("NOT_AFTER", "2027-03-01"), signer=signer), self.keys, NOW))      # 시간대가 없으면 UTC

    def test_other_files_and_links_are_refused(self):
        self.refused("파일 목록이 다름", self.forge(lambda folder: (folder / "note.txt").write_text("x")))
        self.refused("파일 목록이 다름", self.forge(lambda folder: (folder / "sub").mkdir()))

        def link(folder):
            (folder / "knowledge.db").unlink()
            (folder / "knowledge.db").symlink_to("/etc/hosts")
        self.refused("knowledge.db이 매니페스트와 다름", self.forge(link))
        broken = self.work / "broken.7z"
        broken.write_bytes(self.package.read_bytes()[:1000])
        self.refused("7z를 읽지 못함", broken)

    # ── 키 ──

    def test_key_set_must_be_complete_and_of_the_right_kind(self):
        for name, change, message in (
                ("missing", lambda keys: kp.key_path(keys, "test-a", "mldsa", "pub").unlink(), "공개키가 없음"),
                ("rsa twice", lambda keys: shutil.copy(kp.key_path(keys, "test-a", "rsa", "pub"), kp.key_path(keys, "test-a", "mldsa", "pub")), "알고리즘이 다른"),
                ("mldsa twice", lambda keys: shutil.copy(kp.key_path(keys, "test-a", "mldsa", "pub"), kp.key_path(keys, "test-a", "rsa", "pub")), "알고리즘이 다른")):
            keys = self.work / name
            shutil.copytree(self.keys, keys)
            change(keys)
            with self.subTest(name):
                self.refused(message, self.package, keys=keys)
        (self.work / "empty").mkdir()
        self.refused("공개키가 없음", self.package, keys=self.work / "empty")

    def test_keys_are_kept_outside_the_repository_and_never_overwritten(self):
        inside = self.root / "keys"
        inside.mkdir(exist_ok=True)
        other_case = inside.parent.parent / inside.parent.name.upper() / inside.name          # macOS 디스크는 대소문자를 구분하지 않는다
        for folder in (self.root, inside, *([other_case] if other_case.exists() else [])):
            with self.assertRaisesRegex(Fail, "저장소 밖"):
                kp.make_keys(self.root, "test-c", folder)
        with self.assertRaisesRegex(Fail, "이미 있는 KEY_ID"):
            kp.make_keys(self.root, "test-a", self.keys)
        for name in ("", "A", "a.b", "../a", "a" * 33):
            with self.subTest(name), self.assertRaisesRegex(Fail, "KEY_ID는"):
                kp.make_keys(self.root, name, self.work)
        for algorithm in kp.SIGNATURES:
            self.assertEqual(kp.key_path(self.keys, "test-a", algorithm, "key").stat().st_mode & 0o077, 0)

    def test_failed_key_making_leaves_nothing(self):
        with mock.patch.dict(kp.NEW_KEY, {"mldsa": ("NO-SUCH-KEY",)}), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(Fail, "genpkey 실패"):
            kp.make_keys(self.root, "test-c", self.work)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_real_key_must_have_a_passphrase(self):
        keys = self.work / "keys"
        keys.mkdir()
        for path in self.keys.iterdir():
            shutil.copy(path, keys / path.name.replace("test-a", "k2027"))
        root = self.repository(self.work / "repo")
        with self.assertRaisesRegex(Fail, "암호가 없는 개인키"):
            self.make(root, "k2027", keys)
        for path in keys.glob("*.key.pem"):               # 빈 암호로 잠근 키도 암호가 없는 것과 같다
            kp.openssl("pkcs8", "-topk8", "-in", path, "-passout", "pass:", "-out", f"{path}.new")
            os.replace(f"{path}.new", path)
            self.assertIn("ENCRYPTED", path.read_text())
        with self.assertRaisesRegex(Fail, "암호가 없는 개인키"):
            self.make(root, "k2027", keys)

    def test_passphrase_is_asked_on_the_terminal(self):
        """실제 키의 경로: openssl이 터미널에서 암호를 묻는다. 만들 때 키마다 두 번, 서명할 때 키마다 한 번."""
        keys, root = self.work / "keys", self.repository(self.work / "repo")
        keys.mkdir()
        shown = self.terminal(f"kp.make_keys(root, 'k2027', {str(keys)!r})", root, 2, answer=b"\n", code=1)
        self.assertIn("빈 암호는 쓸 수 없음", shown.decode())
        self.assertEqual(list(keys.iterdir()), [])
        shown = self.terminal(f"kp.make_keys(root, 'k2027', {str(keys)!r})", root, 4)
        self.assertEqual({path.read_bytes().splitlines()[0] for path in keys.glob("*.key.pem")}, {b"-----BEGIN ENCRYPTED PRIVATE KEY-----"}, shown)
        for path in keys.glob("*.key.pem"):
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            self.assertIn(f":{600_000:06X}\n", subprocess.run(["openssl", "asn1parse", "-in", path], capture_output=True, text=True, check=True).stdout)
        shown = self.terminal(f"kp.make(root, {BUILD!r}, 'k2027', {str(keys)!r}, datetime.now(UTC))", root, 1, answer=b"not-the-one\n", code=1)
        self.assertIn("암호가 틀림", shown.decode())
        self.assertEqual(list((root / "packages").iterdir()), [])
        shown = self.terminal(f"kp.make(root, {BUILD!r}, 'k2027', {str(keys)!r}, datetime.now(UTC))", root, 2)
        package = root / "packages/koda-vulnerability-knowledge-20261224-010203.7z"
        self.assertTrue(package.exists(), shown)
        self.assertEqual(kp.check(package, keys, datetime.now(UTC))["KEY_ID"], "k2027")

    def terminal(self, script, root, prompts, *, answer=b"only-for-this-test\n", code=0):
        """가짜 터미널에서 실행하고, 암호를 물을 때마다 시험용 암호를 넣는다. 화면에 나온 글자를 돌려준다."""
        child, terminal = pty.fork()
        if child == 0:
            os.chdir(HERE)
            os.execv(sys.executable, [sys.executable, "-B", "-c", "import knowledge_package as kp; from pathlib import Path; "
                                      f"from datetime import UTC, datetime; root = Path({str(root)!r}); {script}"])
        shown, answered = b"", 0
        with contextlib.suppress(OSError):                # 자식이 끝나면 읽기가 오류로 끝난다
            while data := os.read(terminal, 4096):
                shown += data
                while len(re.findall(rb"(?i)(?:pass phrase|password)[^\r\n]*:", shown)) > answered:
                    os.write(terminal, answer)
                    answered += 1
        os.close(terminal)
        self.assertEqual((os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), answered), (code, prompts), shown)
        return shown

    # ── 명령 ──

    def test_command_line(self):
        def run(*arguments):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                code = kp.main([str(x) for x in arguments])
            return code, out.getvalue() + err.getvalue()
        root = self.repository(self.work / "repo")
        with mock.patch.object(kp, "ROOT", root):
            code, text = run("make", BUILD, "test-a", self.keys)
            self.assertEqual(code, 0, text)
            package = next((root / "packages").glob("*.7z"))
            package.unlink()
            with kp.collect.Store(root).lock():
                code, text = run("make", BUILD, "test-a", self.keys)
            self.assertEqual((code, "실행 중" in text, package.exists()), (2, True, False), text)
            self.assertEqual(run("make", BUILD, "test-a", self.keys)[0], 0)
            code, text = run("check", package, self.keys)
            self.assertEqual((code, "KEY_ID=test-a" in text), (0, True), text)
            code, text = run("check", package, self.others)
            self.assertEqual((code, "서명이 틀림" in text), (2, True), text)
            code, text = run("keys", "test-c", self.work)
            self.assertEqual((code, len(list(self.work.glob("*test-c*.pem")))), (0, 4), text)


if __name__ == "__main__":
    unittest.main()
