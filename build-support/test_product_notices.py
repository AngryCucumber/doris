# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Exercise distribution checks against the actual UI build and isolated packages."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import socket
import sys
import tarfile
import io

SCRIPT = Path(__file__).with_name("prepare-product-notices.py")
SPEC = importlib.util.spec_from_file_location("product_notices", SCRIPT)
notices = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(notices)
HEADER_SPEC = importlib.util.spec_from_file_location("source_headers", SCRIPT.with_name("check-source-headers.py"))
headers = importlib.util.module_from_spec(HEADER_SPEC)
HEADER_SPEC.loader.exec_module(headers)


class ProductNoticesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="massdb-notice-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ui = self.root / "ui"
        shutil.copytree(notices.ROOT / "ui/dist", self.ui)

    def test_missing_license_is_rejected(self):
        (self.ui / "legal/licenses/LICENSE-LGPL.txt").unlink()
        with self.assertRaisesRegex(ValueError, "Missing or unsafe resource"):
            notices.check_ui(self.ui)

    def test_company_license_is_required_even_if_removed_from_the_manifest(self):
        (self.ui / "legal/LICENSE-MASSDB.txt").unlink()
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["files"] = [row for row in manifest["files"] if row["path"] != "legal/LICENSE-MASSDB.txt"]
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Missing legal resources.*LICENSE-MASSDB"):
            notices.check_ui(self.ui)

    def test_html_fallback_is_rejected_even_with_matching_hash(self):
        body = b"<html><body>Application shell</body></html>"
        (self.ui / "legal/NOTICE.txt").write_bytes(body)
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        next(row for row in manifest["files"] if row["path"] == "legal/NOTICE.txt")["sha256"] = notices.digest(body)
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "HTML fallback"):
            notices.check_ui(self.ui)

    def test_altered_repository_notice_is_rejected(self):
        file = self.ui / "legal/MARIADB-NOTICE.txt"
        file.write_text(file.read_text() + "\nUnreviewed attribution change\n")
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        next(row for row in manifest["files"] if row["path"] == "legal/MARIADB-NOTICE.txt")["sha256"] = notices.digest(file.read_bytes())
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Stale or omitted repository notice"):
            notices.check_ui(self.ui)

    def test_removed_company_attribution_is_rejected_even_with_matching_hash(self):
        file = self.ui / "legal/NOTICE.txt"
        company = notices.company_notice(notices.metadata())
        self.assertTrue(company)
        file.write_text(file.read_text().replace(company, ""), encoding="utf-8")
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        next(row for row in manifest["files"] if row["path"] == "legal/NOTICE.txt")["sha256"] = notices.digest(file.read_bytes())
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Stale or omitted repository notice: NOTICE.txt"):
            notices.check_ui(self.ui)

    def test_company_metadata_and_source_notice_must_agree(self):
        data = notices.metadata()
        text = (notices.ROOT / "NOTICE.txt").read_text(encoding="utf-8")
        source = self.root / "NOTICE.txt"
        source.write_text(text, encoding="utf-8")
        with patch.object(notices, "ROOT", self.root):
            notices.check_company_notice(data)
            for key, value in (("companyZh", "Different owner"), ("companyEn", "Different owner"),
                               ("copyrightYears", "1900"), ("companyCopyrightConfirmed", False)):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Company NOTICE differs"):
                    notices.check_company_notice(dict(data, **{key: value}))
            source.write_text(text + "\n" + notices.company_notice(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Company NOTICE differs"):
                notices.check_company_notice(data)

    def test_custom_ui_with_unlisted_asset_is_rejected(self):
        (self.ui / "unlisted.js").write_text("window.unlisted = true;")
        with self.assertRaisesRegex(ValueError, "UI assets differ"):
            notices.check_ui(self.ui)

    def test_empty_component_inventory_is_rejected(self):
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["components"] = []
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Missing bundled component"):
            notices.check_ui(self.ui)

    def test_omitted_component_entry_is_rejected(self):
        path = self.ui / "legal/manifest.json"
        manifest = json.loads(path.read_text())
        manifest["components"].pop()
        path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Component inventory differs"):
            notices.check_ui(self.ui)

    def test_stale_product_metadata_is_rejected(self):
        path = self.ui / "legal/manifest.json"
        original = path.read_text()
        for key, value in (("mariadb", {"version": "3.0.4"}),
                           ("companyEn", "Incorrect company"),
                           ("copyrightYears", "1900"),
                           ("upstream", {"sourceCommit": "0" * 40})):
            with self.subTest(key=key):
                manifest = json.loads(original)
                manifest["metadata"][key] = value
                path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, "Stale product notices: " + key):
                    notices.check_ui(self.ui)

    def test_static_resources_survive_jar_packaging(self):
        jar = self.root / "doris-fe.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            for file in self.ui.rglob("*"):
                if file.is_file():
                    archive.write(file, "static/" + file.relative_to(self.ui).as_posix())
        result = subprocess.run(["python3", str(SCRIPT), "--check-fe-jar", str(jar)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_customer_jar_omits_audit_but_checks_all_runtime_notices(self):
        jar = self.root / "customer-fe.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr("org/example/Runtime.class", b"unchanged class bytes")
            for file in self.ui.rglob("*"):
                if file.is_file():
                    archive.write(file, "static/" + file.relative_to(self.ui).as_posix())
        notices.customer_fe_jar(jar)
        notices.check_fe_jar(jar, self.ui)
        with zipfile.ZipFile(jar) as archive:
            self.assertEqual(archive.read("org/example/Runtime.class"), b"unchanged class bytes")
            self.assertTrue(all("static/" + name not in archive.namelist() for name in notices.UI_AUDIT_FILES))
            self.assertIn("static/legal/NOTICE.txt", archive.namelist())
            self.assertEqual(archive.read("static/legal/LICENSE-MASSDB.txt"),
                             (notices.ROOT / "LICENSE-MASSDB.txt").read_bytes())
            entries = {entry.filename: archive.read(entry) for entry in archive.infolist()}
        with self.assertRaisesRegex(ValueError, "requires --ui-dist"):
            notices.check_fe_jar(jar)
        del entries["static/legal/licenses/LICENSE-LGPL.txt"]
        with zipfile.ZipFile(jar, "w") as archive:
            for name, contents in entries.items():
                archive.writestr(name, contents)
        with self.assertRaisesRegex(ValueError, "differs from the reviewed runtime"):
            notices.check_fe_jar(jar, self.ui)

    def test_package_separates_audit_and_symbols_without_changing_input(self):
        source = self.root / "components"
        required = ["fe/lib/doris-fe.jar", "be/lib/doris_be", "ms/lib/doris_cloud",
                    "tools/fdb/fdb_ctl.sh", "extensions/apache_hdfs_broker/lib/apache_hdfs_broker.jar",
                    "extensions/hive-udf/lib/hive-udf.jar"]
        for name in required:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix == ".jar":
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("META-INF/LICENSE", "Fixture license")
                    if name.startswith("fe/"):
                        for file in self.ui.rglob("*"):
                            if file.is_file():
                                archive.write(file, "static/" + file.relative_to(self.ui).as_posix())
            else:
                path.write_bytes(b"unchanged runtime")
        jdbc = source / "fe/lib/mariadb-java-client-3.0.9.jar"
        with zipfile.ZipFile(jdbc, "w") as archive:
            archive.writestr("META-INF/LICENSE", "Fixture JDBC license")
        data = notices.metadata()
        data["mariadb"]["jarSha256"] = notices.file_digest(jdbc)
        (source / "BUILD-STATUS.md").write_text("Internal discussion")
        (source / "be/NOTICE.txt").write_text("Old notice")
        (source / "be/LICENSE-MASSDB.txt").write_text("Old company notice")
        symbols = source / "be/lib/debug_info/doris_be.dbg"
        symbols.parent.mkdir()
        symbols.write_bytes(b"private symbols")
        before = {path.relative_to(source).as_posix(): notices.file_digest(path)
                  for path in source.rglob("*") if path.is_file()}
        package, audit = self.root / "package", self.root / "audit"
        # Package metadata must match the existing UI fixture; override only the binary input check.
        actual_install = notices.install_fe
        def install(destination, ui_dist):
            with patch.object(notices, "metadata", return_value=data), patch.object(notices, "check_ui"):
                actual_install(destination, ui_dist)
        with patch.object(notices, "install_fe", side_effect=install):
            notices.assemble_package(source, package, audit, self.ui)
        self.assertEqual({path.name for path in package.iterdir()},
                         {"README.txt", "LICENSE.txt", "NOTICE.txt", "fe", "be", "ms", "tools", "extensions"})
        self.assertEqual((package / "be/lib/doris_be").read_bytes(), b"unchanged runtime")
        self.assertEqual((audit / "symbols/be/doris_be.dbg").read_bytes(), b"private symbols")
        self.assertFalse((package / "be/lib/debug_info").exists())
        self.assertFalse((package / "be/NOTICE.txt").exists())
        self.assertFalse((package / "fe/legal/manifest.json").exists())
        self.assertEqual((package / "fe/legal/LICENSE-MASSDB.txt").read_bytes(),
                         (notices.ROOT / "LICENSE-MASSDB.txt").read_bytes())
        self.assertIn("fe/legal/LICENSE-MASSDB.txt", (package / "LICENSE.txt").read_text())
        self.assertFalse((package / "be/LICENSE-MASSDB.txt").exists())
        self.assertTrue((package / "fe/legal/licenses/LICENSE-LGPL.txt").is_file())
        self.assertTrue((package / "fe/legal/sources/mariadb-connector-j-3.0.9.tar.gz").is_file())
        self.assertTrue((audit / "SHA256SUMS").is_file())
        after = {path.relative_to(source).as_posix(): notices.file_digest(path)
                 for path in source.rglob("*") if path.is_file()}
        self.assertEqual(before, after)
        (source / "fe/doris-meta").mkdir()
        (source / "fe/doris-meta/meta").write_text("Live data")
        with self.assertRaisesRegex(ValueError, "runtime state"):
            notices.assemble_package(source, self.root / "rejected", self.root / "rejected-audit", self.ui)
        self.assertFalse((self.root / "rejected").exists())

    def test_fe_materials_are_separate_and_bound_to_the_binary(self):
        data = notices.metadata()
        data["mariadb"]["jarSha256"] = notices.digest(b"test JDBC binary")
        data["mariadb"]["sourceSha256"] = notices.digest(b"test corresponding source")
        source = self.root / "jdbc-source.tar.gz"
        source.write_bytes(b"test corresponding source")
        fe = self.root / "fe"
        (fe / "lib").mkdir(parents=True)
        jar = fe / "lib" / f"mariadb-java-client-{data['mariadb']['version']}.jar"
        jar.write_bytes(b"test JDBC binary")
        with patch.object(notices, "metadata", return_value=data), patch.dict(os.environ, {"MASSDB_MARIADB_SOURCE_ARCHIVE": str(source)}):
            notices.install_fe(fe)
            self.assertTrue((fe / "legal/FE-SOURCE-ACCESS.txt").is_file())
            self.assertEqual(len(list((fe / "legal/sources").glob("*.tar.gz"))), 1)
            self.assertFalse(any((self.ui / "legal").glob("*.tar.gz")))
            jar.write_bytes(b"changed JDBC binary")
            with self.assertRaisesRegex(ValueError, "differs from reviewed artifact"):
                notices.install_fe(fe)

    def test_vendored_source_assembly_uses_no_network(self):
        data = notices.metadata()
        data["mariadb"]["jarSha256"] = notices.digest(b"test JDBC binary")
        fe = self.root / "offline-fe"
        (fe / "lib").mkdir(parents=True)
        (fe / "lib/mariadb-java-client-3.0.9.jar").write_bytes(b"test JDBC binary")
        with patch.dict(os.environ), patch.object(notices, "metadata", return_value=data), \
                patch.object(socket, "create_connection", side_effect=AssertionError("Unexpected network access")):
            os.environ.pop("MASSDB_MARIADB_SOURCE_ARCHIVE", None)
            notices.install_fe(fe)
        source = fe / "legal/sources/mariadb-connector-j-3.0.9.tar.gz"
        self.assertEqual(notices.digest(source.read_bytes()), data["mariadb"]["sourceSha256"])

    def test_missing_source_reports_local_recovery(self):
        with patch.dict(os.environ, {"MASSDB_MARIADB_SOURCE_ARCHIVE": str(self.root / "missing.tar.gz")}):
            with self.assertRaisesRegex(ValueError, "MASSDB_MARIADB_SOURCE_ARCHIVE.*does not download"):
                notices.mariadb_source(notices.metadata())

    def test_source_archive_provenance_without_git(self):
        with patch.object(notices, "ROOT", self.root), patch.dict(os.environ), \
                patch.object(notices.subprocess, "check_output", side_effect=AssertionError("Git should not run")):
            os.environ.pop("MASSDB_SOURCE_COMMIT", None)
            self.assertEqual(notices.source_identity(), {"sourceCommit": "unknown", "sourceModified": None})
            (self.root / "dist").mkdir()
            info = self.root / "dist/source-version.json"
            info.write_text(json.dumps({"sourceCommit": "a" * 40, "sourceModified": False}))
            self.assertEqual(notices.source_identity(), {"sourceCommit": "a" * 40, "sourceModified": False})
            info.write_text(json.dumps({"sourceCommit": "$Format:%H$", "sourceModified": False}))
            self.assertEqual(notices.source_identity()["sourceCommit"], "unknown")
            os.environ["MASSDB_SOURCE_COMMIT"] = "b" * 40
            self.assertEqual(notices.source_identity()["sourceCommit"], "b" * 40)

    def test_release_requires_clean_known_source(self):
        for commit, modified, valid in [("a" * 40, False, True), ("a" * 40, True, False),
                                        ("a" * 40, None, False), ("unknown", False, False)]:
            with self.subTest(commit=commit, modified=modified), patch.object(
                    notices, "source_identity", return_value={"sourceCommit": commit, "sourceModified": modified}):
                if valid:
                    notices.check_release_provenance()
                else:
                    with self.assertRaisesRegex(ValueError, "Release requires"):
                        notices.check_release_provenance()

    def test_release_propagates_version_before_its_existing_gate(self):
        checker = self.root / "blocked-checker"
        recorded = self.root / "version.json"
        checker.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                           "from pathlib import Path\n"
                           f"Path({str(recorded)!r}).write_text(json.dumps(dict(os.environ)))\n"
                           "sys.exit(23)\n")
        checker.chmod(0o755)
        command = ["bash", str(notices.ROOT / "build-for-release.sh"), "--version"]
        env = dict(os.environ, MASSDB_NOTICE_PYTHON=str(checker))
        result = subprocess.run(command + ["2.0.5-rc01"], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
        values = json.loads(recorded.read_text())
        expected = {"PREFIX": "massdb-sql", "MAJOR": "2", "MINOR": "0", "PATCH": "5",
                    "HOTFIX": "0", "RC_VERSION": "rc01"}
        for name, value in expected.items():
            self.assertEqual(values["DORIS_BUILD_VERSION_" + name], value)
        recorded.unlink()
        result = subprocess.run(command + ["../../output"], env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid product version", result.stdout)
        self.assertFalse(recorded.exists())

    def release_layout_fixture(self, name):
        checkout = self.root / name
        checkout.mkdir()
        shutil.copy2(notices.ROOT / "build-for-release.sh", checkout)
        udf = checkout / "fe/hive-udf/target/hive-udf.jar"
        udf.parent.mkdir(parents=True)
        udf.write_bytes(b"fixture udf")
        (checkout / "build.sh").write_text('''#!/usr/bin/env bash
set -e
printf '%s\\n' "$*" >> "$(dirname "$0")/build-calls.txt"
while [[ "$#" -gt 0 ]]; do
    if [[ "$1" == "--output" ]]; then
        mkdir -p "$2"
        printf 'partial build input' > "$2/partial.txt"
        if [[ "${MASSDB_TEST_FAIL_BUILD:-0}" == "1" ]]; then exit 37; fi
        break
    fi
    shift
done
''')
        checker = checkout / "fixture-checker"
        checker.write_text(f"#!{sys.executable}\n" + '''import sys
from pathlib import Path
if '--assemble-package' in sys.argv:
    destination = Path(sys.argv[sys.argv.index('--destination') + 1])
    audit = Path(sys.argv[sys.argv.index('--audit-directory') + 1])
    destination.mkdir(parents=True)
    (destination / 'README.txt').write_text('runtime fixture')
    (audit / 'symbols').mkdir(parents=True)
    (audit / 'symbols/runtime.dbg').write_bytes(b'recoverable symbols')
''')
        checker.chmod(0o755)
        return checkout, dict(os.environ, MASSDB_NOTICE_PYTHON=str(checker), MASSDB_TEST_FAIL_BUILD="0")

    def test_release_publishes_only_program_and_optional_archive(self):
        for with_tar in (False, True):
            with self.subTest(with_tar=with_tar):
                checkout, env = self.release_layout_fixture("release-" + str(with_tar))
                command = ["bash", str(checkout / "build-for-release.sh"), "--version", "2.0.5-rc01"]
                if with_tar:
                    command.append("--tar")
                result = subprocess.run(command, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                output = checkout / "output"
                package = next(path for path in output.iterdir() if path.is_dir())
                expected = {package.name}
                if with_tar:
                    expected.update({package.name + ".tar.gz", package.name + ".tar.gz.sha256"})
                    with tarfile.open(output / (package.name + ".tar.gz")) as archive:
                        self.assertEqual(archive.extractfile(package.name + "/README.txt").read(), b"runtime fixture")
                        self.assertFalse(any("symbols" in path for path in archive.getnames()))
                self.assertEqual({path.name for path in output.iterdir()}, expected)
                work, = (checkout / ".build-records").iterdir()
                self.assertEqual({path.name for path in work.iterdir()}, {"audit.tar.gz", "audit.tar.gz.sha256"})
                with tarfile.open(work / "audit.tar.gz") as archive:
                    self.assertEqual(archive.extractfile("audit/symbols/runtime.dbg").read(), b"recoverable symbols")
                checksum = (work / "audit.tar.gz.sha256").read_text().split()[0]
                self.assertEqual(checksum, notices.file_digest(work / "audit.tar.gz"))

                state = package / "fe/doris-meta/database"
                state.parent.mkdir(parents=True)
                state.write_bytes(b"preserve database")
                calls = (checkout / "build-calls.txt").read_bytes()
                blocked = subprocess.run(command, env=env, capture_output=True, text=True)
                self.assertNotEqual(blocked.returncode, 0)
                self.assertIn("Output already exists", blocked.stderr)
                self.assertEqual(state.read_bytes(), b"preserve database")
                self.assertEqual((checkout / "build-calls.txt").read_bytes(), calls)

    def test_release_build_failure_preserves_inputs_without_publishing(self):
        checkout, env = self.release_layout_fixture("failed-release")
        env["MASSDB_TEST_FAIL_BUILD"] = "1"
        result = subprocess.run(["bash", str(checkout / "build-for-release.sh"),
                                 "--version", "2.0.5-rc01", "--tar"],
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 37, result.stdout + result.stderr)
        self.assertEqual(list((checkout / "output").iterdir()), [])
        work, = (checkout / ".build-records").iterdir()
        self.assertEqual((work / "components/partial.txt").read_text(), "partial build input")
        self.assertFalse((work / "audit.tar.gz").exists())
        self.assertEqual(len((checkout / "build-calls.txt").read_text().splitlines()), 2)

    def test_source_identity_detects_changes_outside_fe_be(self):
        checkout = self.root / "source-checkout"
        (checkout / "cloud").mkdir(parents=True)
        (checkout / "cloud/config.txt").write_text("committed\n")
        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Source fixture",
                                            "-c", "user.email=fixture@example.invalid",
                                            "-c", "core.hooksPath=/dev/null", *args], cwd=checkout)
        git("init", "-q")
        git("add", "cloud/config.txt")
        git("commit", "-qm", "source fixture")
        with patch.object(notices, "ROOT", checkout), patch.dict(os.environ):
            os.environ.pop("MASSDB_SOURCE_COMMIT", None)
            self.assertFalse(notices.source_identity()["sourceModified"])
            (checkout / "cloud/config.txt").write_text("modified\n")
            self.assertTrue(notices.source_identity()["sourceModified"])
            (checkout / "cloud/config.txt").write_text("committed\n")
            (checkout / "release-input.txt").write_text("untracked\n")
            self.assertTrue(notices.source_identity()["sourceModified"])

    def test_java_inventory_includes_nested_jars_and_original_notices(self):
        package = self.root / "package"
        (package / "be").mkdir(parents=True)
        (package / "fe").mkdir()
        child = io.BytesIO()
        with zipfile.ZipFile(child, "w") as jar:
            jar.writestr("META-INF/LICENSE", "Original library license text\n")
            jar.writestr("META-INF/maven/example/library/pom.properties", "groupId=example\nartifactId=library\nversion=1.0\n")
            jar.writestr("META-INF/maven/example/library/pom.xml", "<project><licenses><license><name>Fixture License</name></license></licenses></project>")
        outer = package / "be/cdc-client.jar"
        with zipfile.ZipFile(outer, "w") as jar:
            jar.writestr("BOOT-INF/lib/library.jar", child.getvalue())
        shutil.copyfile(outer, package / "fe/copied.jar")
        destination = self.root / "inventory"
        with patch.object(socket, "create_connection", side_effect=AssertionError("Unexpected network access")):
            notices.inventory_java_package(package, destination)
        inventory = json.loads((destination / "java-inventory.json").read_text())
        self.assertEqual(inventory["outerJarCounts"], {"be": 1, "fe": 1})
        self.assertEqual(inventory["uniqueArchives"], 2)
        self.assertEqual(len(inventory["occurrences"]), 4)
        self.assertFalse(inventory["licenseReviewComplete"])
        item = next(row for row in inventory["archives"] if row["coordinates"])
        self.assertEqual(item["declaredLicenses"][0]["name"], "Fixture License")
        self.assertEqual((destination / item["notices"][0]["file"]).read_text(), "Original library license text\n")
        bom = json.loads((destination / "java-sbom.cdx.json").read_text())
        self.assertEqual(len(bom["components"]), 2)
        self.assertTrue(any(row["dependsOn"] for row in bom["dependencies"]))

    def test_old_python_reports_requirement(self):
        command = "import sys, runpy; sys.version_info = (3, 8); runpy.run_path(sys.argv[1], run_name='__main__')"
        result = subprocess.run([sys.executable, "-c", command, str(SCRIPT)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Python 3.9+", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_node_npm_version_bounds(self):
        for node, npm, valid in [("v22.23.2", "10.9.9", True), ("v16.3.0", "10.9.9", False),
                                 ("v22.23.1", "10.9.9", False), ("v24.0.0", "10.9.9", False),
                                 ("v22.23.2", "11.0.0", False)]:
            with self.subTest(node=node, npm=npm), \
                    patch.object(notices.subprocess, "check_output", side_effect=[node, npm]):
                if valid:
                    notices.check_ui_toolchain()
                else:
                    with self.assertRaisesRegex(ValueError, "UI build requires"):
                        notices.check_ui_toolchain()

    def test_git_archive_exports_source_identity(self):
        archive_root = self.root / "archive"
        (archive_root / "dist").mkdir(parents=True)
        for name in (".gitattributes", "dist/source-version.json"):
            shutil.copyfile(notices.ROOT / name, archive_root / name)
        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Archive fixture",
                                            "-c", "user.email=fixture@example.invalid",
                                            "-c", "core.hooksPath=/dev/null", *args], cwd=archive_root)
        git("init", "-q")
        git("add", ".gitattributes", "dist/source-version.json")
        git("commit", "-qm", "archive fixture")
        commit = git("rev-parse", "HEAD").decode().strip()
        with tarfile.open(fileobj=io.BytesIO(git("archive", "HEAD"))) as archive:
            source = json.load(archive.extractfile("dist/source-version.json"))
        self.assertEqual(source, {"sourceCommit": commit, "sourceModified": False})

    def test_build_preflight_skips_node_for_custom_or_headless_ui(self):
        root = self.root / "preflight"
        root.mkdir()
        for name in ("build-support/prepare-product-notices.py", "dist/product-provenance.json",
                     "dist/sources/mariadb-connector-j-3.0.9.tar.gz", "ui/package.json",
                     "gensrc/script/gen_build_version.sh", "fe/pom.xml"):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(notices.ROOT / name, target)
        # Exercise the real argument parsing and preflight, stopping before database compilation.
        build = (notices.ROOT / "build.sh").read_text().split("# build thirdparty libraries if necessary.")[0]
        (root / "build.sh").write_text(build + "\nexit 0\n")
        (root / "env.sh").write_text('export MASSDB_NOTICE_PYTHON="' + sys.executable + '"\n')
        binaries = root / "bin"
        binaries.mkdir()
        marker = root / "node-called"
        for name, version in (("node", "v16.3.0"), ("npm", "7.15.1")):
            executable = binaries / name
            executable.write_text('#!/bin/sh\necho called >> "' + str(marker) + '"\necho ' + version + '\n')
            executable.chmod(0o755)
        for extra, expected in [({}, 1), ({"CUSTOM_UI_DIST": "/prebuilt"}, 0),
                                ({"DISABLE_BUILD_UI": "ON"}, 0)]:
            with self.subTest(extra=extra):
                env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"])
                for key in ("CUSTOM_UI_DIST", "DISABLE_BUILD_UI", "MASSDB_SOURCE_COMMIT", "MASSDB_MARIADB_SOURCE_ARCHIVE"):
                    env.pop(key, None)
                env.update(extra)
                marker.unlink(missing_ok=True)
                result = subprocess.run(["bash", "build.sh", "--fe"], cwd=root, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertEqual(marker.exists(), not bool(extra))

    def header_fixture(self):
        policy = json.loads((notices.ROOT / "dist/source-headers.json").read_text())
        files = policy["pending"] + policy["apache"] + policy["commercial"] + list(policy["modifiedUpstream"])
        files += ["dist/source-headers.json", "dist/product-provenance.json", ".licenserc.yaml", ".gitattributes",
                  "dist/headers/apache-2.0.txt", "dist/headers/massdb-commercial.txt",
                  "LICENSE-MASSDB.txt", "ui/LICENSE.txt", "ui/package.json", "ui/package-lock.json",
                  "fe/check/checkstyle/checkstyle.xml"]
        root = self.root / "headers"
        for name in set(files):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(notices.ROOT / name, target)
        return root, policy

    def test_pending_headers_allow_review_but_block_release(self):
        root, policy = self.header_fixture()
        self.assertEqual(headers.check(root, release=True)[0], 0)
        name = policy["commercial"].pop(0)
        policy["pending"].append(name)
        (root / "dist/source-headers.json").write_text(json.dumps(policy))
        path = root / name
        path.write_text(headers.pending_header(path) + "// Test future undecided source\n")
        headers.check(root)
        with self.assertRaisesRegex(ValueError, "Release blocked: licensing decision A02"):
            headers.check(root, release=True)
        path.write_text("// Header removed\n")
        with self.assertRaisesRegex(ValueError, "Missing or changed pending-license header"):
            headers.check(root)

    def test_commercial_header_and_license_scope_cannot_be_omitted(self):
        root, policy = self.header_fixture()
        name = policy["commercial"][0]
        path = root / name
        original = path.read_text()
        for before in ["Copyright (c) 2026", "LicenseRef-MassDB-Commercial", "LICENSE-MASSDB.txt"]:
            with self.subTest(before=before):
                path.write_text(original.replace(before, "Removed", 1))
                with self.assertRaisesRegex(ValueError, "Invalid company commercial header"):
                    headers.check(root, release=True)
        path.write_text(original)
        for name, error in [("LICENSE-MASSDB.txt", "Company license text differs"),
                            ("ui/LICENSE.txt", "UI license text differs"),
                            ("ui/package.json", "UI package/lockfile license differs")]:
            with self.subTest(name=name):
                path = root / name
                original = path.read_text()
                if path.suffix == ".json":
                    data = json.loads(original)
                    data["license"] = "ISC"
                    path.write_text(json.dumps(data))
                else:
                    path.write_text("Removed\n")
                with self.assertRaisesRegex(ValueError, error):
                    headers.check(root, release=True)
                path.write_text(original)

    def test_commercial_registry_requires_matching_authorization_decision(self):
        root, policy = self.header_fixture()
        path = root / "dist/product-provenance.json"
        company = json.loads(path.read_text())
        company["newCodeLicense"] = None
        path.write_text(json.dumps(company))
        with self.assertRaisesRegex(ValueError, "differs from the A02 decision"):
            headers.check(root, release=True)

    def test_header_checks_respect_explicit_source_archive_exclusions(self):
        root, policy = self.header_fixture()
        name = next(name for name in policy["modifiedUpstream"] if name.startswith("regression-test/"))
        (root / name).unlink()
        self.assertEqual(headers.check(root)[3], len(policy["modifiedUpstream"]) - 1)
        (root / ".git").mkdir()
        with self.assertRaises(FileNotFoundError):
            headers.check(root)

    def test_original_header_and_upstream_notice_are_required(self):
        root, policy = self.header_fixture()
        name, record = next(iter(policy["modifiedUpstream"].items()))
        path = root / name
        original = path.read_text()
        for before, error in [("Licensed to the Apache Software Foundation", "Original upstream header"),
                              (record["notice"], "Missing modification/source notice")]:
            with self.subTest(before=before):
                path.write_text(original.replace(before, "Removed", 1))
                with self.assertRaisesRegex(ValueError, error):
                    headers.check(root)
        path.write_text(original)

    def test_plan_spdx_and_full_apache_headers(self):
        root, policy = self.header_fixture()
        data = json.loads((root / "dist/product-provenance.json").read_text())
        path = root / next(name for name in policy["apache"] if name.endswith(".java"))
        prefix = "// Copyright (c) 2026\n// " + data["companyZh"] + "\n// " + data["companyEn"] + "\n"
        full = path.read_text()
        for text in [full, prefix + full, prefix + "// SPDX-License-Identifier: Apache-2.0\nclass Example {}\n"]:
            path.write_text(text)
            headers.check(root)
        path.write_text(prefix + "class Example {}\n")
        with self.assertRaisesRegex(ValueError, "Invalid independently authored Apache header"):
            headers.check(root)
        path.write_text(full)
        future = root / "fe/example/src/main/java/example/massdb/NewFile.java"
        future.parent.mkdir(parents=True)
        future.write_text(full)
        with self.assertRaisesRegex(ValueError, "Register independent Java source"):
            headers.check(root)

    def test_native_evidence_rejects_extraction_report_path_traversal(self):
        source = self.root / "components-traversal"
        required = ["fe/lib/doris-fe.jar", "be/lib/doris_be", "ms/lib/doris_cloud",
                    "tools/fdb/fdb_ctl.sh", "extensions/apache_hdfs_broker/lib/apache_hdfs_broker.jar",
                    "extensions/hive-udf/lib/hive-udf.jar"]
        for name in required:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix == ".jar":
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("META-INF/LICENSE", "Fixture license")
                    if name.startswith("fe/"):
                        for file in self.ui.rglob("*"):
                            if file.is_file():
                                archive.write(file, "static/" + file.relative_to(self.ui).as_posix())
            else:
                path.write_bytes(b"unchanged runtime")
        jdbc = source / "fe/lib/mariadb-java-client-3.0.9.jar"
        with zipfile.ZipFile(jdbc, "w") as archive:
            archive.writestr("META-INF/LICENSE", "Fixture JDBC license")
        data = notices.metadata()
        data["mariadb"]["jarSha256"] = notices.file_digest(jdbc)
        report = source / "report.json"
        report.write_text("{}\n", encoding="utf-8")
        escaped_target = self.root / "escaped-report.json"
        for bad_report in (str(report), "../escaped-report.json"):
            with self.subTest(bad_report=bad_report):
                evidence_file = self.root / f"evidence-{abs(hash(bad_report))}.json"
                evidence_file.write_text(json.dumps({
                    "binaries": {
                        "be": {
                            "binary": "be/lib/doris_be",
                            "sha256": notices.file_digest(source / "be/lib/doris_be"),
                            "archiveExtractionReport": bad_report,
                            "archiveExtractionReportSha256": notices.file_digest(report),
                        }
                    }
                }), encoding="utf-8")
                actual_install = notices.install_fe
                def install(destination, ui_dist):
                    with patch.object(notices, "metadata", return_value=data), patch.object(notices, "check_ui"):
                        actual_install(destination, ui_dist)
                pkg = self.root / f"pkg-{abs(hash(bad_report))}"
                aud = self.root / f"aud-{abs(hash(bad_report))}"
                with patch.object(notices, "install_fe", side_effect=install):
                    with self.assertRaisesRegex(ValueError, "Unsafe native extraction report path"):
                        notices.assemble_package(source, pkg, aud, self.ui, native_evidence=evidence_file)
                self.assertFalse(escaped_target.exists())

    def test_check_source_headers_detects_unregistered_git_diff_files(self):
        root, _ = self.header_fixture()
        upstream_file = root / "fe/fe-core/src/main/java/org/apache/doris/ExampleUpstream.java"
        upstream_file.parent.mkdir(parents=True, exist_ok=True)
        upstream_file.write_text("class ExampleUpstream {}\n", encoding="utf-8")
        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "user.name=Header fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "core.hooksPath=/dev/null", *args], cwd=root, text=True
            )
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "upstream baseline")
        base_commit = git("rev-parse", "HEAD").strip()
        prov_path = root / "dist/product-provenance.json"
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        prov["upstream"]["sourceCommit"] = base_commit
        prov_path.write_text(json.dumps(prov, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        git("add", "dist/product-provenance.json")
        git("commit", "-qm", "point baseline at fixture commit")
        headers.check(root)

        # Unregistered modification to an upstream source file must fail.
        upstream_file.write_text("class ExampleUpstream { int x; }\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unregistered source changes.*ExampleUpstream\\.java"):
            headers.check(root)
        upstream_file.write_text("class ExampleUpstream {}\n", encoding="utf-8")

        # Unregistered newly added source file must fail.
        new_script = root / "tools/unregistered_tool.py"
        new_script.parent.mkdir(parents=True, exist_ok=True)
        new_script.write_text("print('hi')\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unregistered source changes.*unregistered_tool\\.py"):
            headers.check(root)

    def test_property_archive_extraction_report_rejects_randomized_path_traversals_50_seeds(self):
        import random

        base = self.root / "safe-base"
        base.mkdir(parents=True, exist_ok=True)
        outside = self.root / "outside-secret.json"
        outside.write_text("{}\n", encoding="utf-8")
        symlink_escape = base / "link_out.json"
        symlink_escape.symlink_to(outside)

        for seed in range(1, 51):
            rng = random.Random(seed * 0x94D049BB)
            kind = rng.randrange(5)
            if kind == 0:
                bad_rel = "/".join([".."] * rng.randint(1, 5)) + f"/escape_{seed}.json"
            elif kind == 1:
                bad_rel = f"/tmp/abs_escape_{seed}.json"
            elif kind == 2:
                bad_rel = f"sub_{seed}/../../escape_{seed}.json"
            elif kind == 3:
                bad_rel = f"sub_{seed}\x00/report.json"
            else:
                bad_rel = "link_out.json"
            with self.assertRaisesRegex(ValueError, "Unsafe native extraction report path"):
                notices.resolve_safe_relative_path(bad_rel, base)

            good_rel = f"sub_{seed}/report_{seed}.json"
            resolved = notices.resolve_safe_relative_path(good_rel, base)
            self.assertTrue(resolved.is_relative_to(base.resolve()))
            self.assertNotEqual(resolved, base.resolve())


if __name__ == "__main__":
    unittest.main()
