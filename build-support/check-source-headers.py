#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.
"""Validate explicitly registered non-ASF headers and upstream modification notices."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
TRACKED_SOURCE_EXTENSIONS = {
    ".java", ".cpp", ".cc", ".c", ".h", ".hpp",
    ".py", ".sh", ".ts", ".tsx", ".js", ".cjs", ".less", ".groovy", ".g4",
}
PENDING = (
    "MassDB SQL implementation.\n"
    "Licensing decision pending (A02); see dist/source-headers.json.\n"
    "This file does not assert an ASF contributor agreement.\n"
)


def comment_header(path, body):
    if path.suffix == ".less":
        return "/*\n" + "".join(" * " + line + "\n" for line in body.splitlines()) + " */\n"
    prefix = "# " if path.suffix in (".py", ".sh") or path.name.startswith("Dockerfile") else "// "
    return "".join(prefix + line + "\n" for line in body.splitlines())


def pending_header(path):
    return comment_header(path, PENDING)


def commercial_header(path, root=ROOT):
    company = json.loads((root / "dist/product-provenance.json").read_text())
    body = (root / "dist/headers/massdb-commercial.txt").read_text().format(**company)
    return comment_header(path, body)


def apache_pattern(root=ROOT):
    company = json.loads((root / "dist/product-provenance.json").read_text())
    copyright_block = (r"// Copyright \(c\) [0-9]{4}(?:-[0-9]{4})?\r?\n// "
                       + re.escape(company["companyZh"]) + r"\r?\n// "
                       + re.escape(company["companyEn"]) + r"\r?\n")
    spdx = r"// SPDX-License-Identifier: Apache-2\.0\r?\n"
    body = (root / "dist/headers/apache-2.0.txt").read_text().splitlines()
    generic = r"\r?\n".join(re.escape("// " + line if line else "//") for line in body) + r"\r?\n"
    return r"\A(?:" + copyright_block + spdx + "|(?:" + copyright_block + "(?:" + spdx + ")?)?" + generic + ")"


def independent_pattern(root=ROOT):
    lines = commercial_header(Path("Independent.java"), root).splitlines()
    commercial = r"\r?\n".join(re.escape(line) for line in lines) + r"\r?\n"
    return "(?:" + apache_pattern(root) + r"|\A" + commercial + ")"


def _is_tracked_source(rel_path):
    if rel_path.startswith(("ui/dist/", "gensrc/build/", "output/", ".build-records/")):
        return False
    path = Path(rel_path)
    return path.suffix in TRACKED_SOURCE_EXTENSIONS or path.name.startswith("Dockerfile")


def _check_git_diff_coverage(root, policy, company, registered):
    base = company.get("upstream", {}).get("sourceCommit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", base) or not (root / ".git").exists():
        return
    verify = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", base + "^{commit}"],
        cwd=root, capture_output=True, text=True,
    )
    if verify.returncode != 0:
        return
    registered_set = set(registered)
    modified_set = set(policy["modifiedUpstream"])
    unregistered_added = []
    unregistered_modified = []
    diff_out = subprocess.check_output(
        ["git", "diff", "--name-status", "-M", base], cwd=root, text=True,
    )
    for line in diff_out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status, rel_path = parts[0], parts[-1]
        if status.startswith("D") or status == "R100" or not _is_tracked_source(rel_path):
            continue
        if status == "A":
            if rel_path not in registered_set:
                unregistered_added.append(rel_path)
        elif rel_path not in modified_set and rel_path not in registered_set:
            unregistered_modified.append(rel_path)
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], cwd=root, text=True,
    )
    for rel_path in untracked.splitlines():
        if rel_path.strip() and _is_tracked_source(rel_path) and rel_path not in registered_set:
            unregistered_added.append(rel_path)
    problems = []
    if unregistered_added:
        problems.append("added: " + ", ".join(sorted(set(unregistered_added))))
    if unregistered_modified:
        problems.append("modified upstream: " + ", ".join(sorted(set(unregistered_modified))))
    if problems:
        raise ValueError(
            f"Unregistered source changes relative to upstream {base[:12]} "
            f"({'; '.join(problems)}); register them in dist/source-headers.json"
        )


def check(root=ROOT, release=False):
    policy = json.loads((root / "dist/source-headers.json").read_text())
    if policy["schemaVersion"] != 2:
        raise ValueError("Unsupported source-header registry version")
    attributes = root / ".gitattributes"
    archive_exclusions = re.findall(r"^([^*\s]+/)\s+export-ignore\s*$", attributes.read_text(), re.M) \
        if attributes.is_file() and not (root / ".git").exists() else []
    registered = policy["pending"] + policy["apache"] + policy["commercial"]
    if len(registered) != len(set(registered)):
        raise ValueError("Duplicate source-header registration")
    for name in registered:
        path = root / name
        text = path.read_text(encoding="utf-8")
        if text.startswith("#!"):
            text = text.split("\n", 1)[1]
        if name in policy["pending"]:
            if not text.startswith(pending_header(path)):
                raise ValueError(f"Missing or changed pending-license header: {name}")
        elif name in policy["commercial"]:
            if not text.startswith(commercial_header(path, root)):
                raise ValueError(f"Invalid company commercial header: {name}")
        else:
            # Existing Compose files and the independent test retain their prior Apache grant.
            if path.suffix == ".yml":
                text = "\n".join("//" + line[1:] if line.startswith("#") else line
                                 for line in text.split("\n"))
            if not re.match(apache_pattern(root), text):
                raise ValueError(f"Invalid independently authored Apache header: {name}")
            if "Licensed to the Apache Software Foundation" in text.split("\n\n", 1)[0]:
                raise ValueError(f"Unexpected ASF contributor statement: {name}")
    upstream_count = 0
    for name, record in policy["modifiedUpstream"].items():
        if not (root / name).exists() and any(name.startswith(prefix) for prefix in archive_exclusions):
            continue  # git archive intentionally omits these files; checkout CI still requires them.
        text = (root / name).read_text(encoding="utf-8")
        start = text.find("Licensed to the Apache Software Foundation")
        end = text.find("under the License.", start) + len("under the License.")
        if start < 0 or hashlib.sha256(text[start:end].encode()).hexdigest() != record["originalHeaderSha256"]:
            raise ValueError(f"Original upstream header removed or changed: {name}")
        if record["notice"] not in text[:end + 300]:
            raise ValueError(f"Missing modification/source notice: {name}")
        upstream_count += 1
    for path in (root / "fe").glob("**/src/*/java/**/massdb/**/*.java"):
        if path.relative_to(root).as_posix() not in policy["apache"] + policy["commercial"]:
            raise ValueError(f"Register independent Java source and its license: {path}")
    config = (root / ".licenserc.yaml").read_text()
    block = config.split("# BEGIN MassDB separately checked headers\n", 1)[1].split(
        "# END MassDB separately checked headers", 1)[0]
    expected = sorted(registered + ["fe/**/src/*/java/**/massdb/**/*.java"])
    if sorted(re.findall(r'- "([^"]+)"', block)) != expected:
        raise ValueError("License Eyes exceptions differ from the separately checked registry")
    checks = ET.parse(root / "fe/check/checkstyle/checkstyle.xml")
    independent = next(module for module in checks.getroot().findall("module")
                       if any(p.get("name") == "id" and p.get("value") == "independentHeader"
                              for p in module.findall("property")))
    if independent.find("property[@name='format']").get("value") != independent_pattern(root):
        raise ValueError("Checkstyle independent-header pattern differs from the reviewed templates")
    company = json.loads((root / "dist/product-provenance.json").read_text())
    _check_git_diff_coverage(root, policy, company, registered)
    if policy["commercial"]:
        if company["newCodeLicense"] != "LicenseRef-MassDB-Commercial":
            raise ValueError("Company commercial registry differs from the A02 decision")
        license_text = (root / "LICENSE-MASSDB.txt").read_bytes()
        if hashlib.sha256(license_text).hexdigest() != company["licenseDecision"]["textSha256"]:
            raise ValueError("Company license text differs from the recorded A02 decision")
        if (root / "ui/LICENSE.txt").read_bytes() != license_text:
            raise ValueError("UI license text differs from LICENSE-MASSDB.txt")
        package = json.loads((root / "ui/package.json").read_text())
        lock = json.loads((root / "ui/package-lock.json").read_text())
        if package["license"] != "SEE LICENSE IN LICENSE.txt" or lock["packages"][""]["license"] != package["license"]:
            raise ValueError("UI package/lockfile license differs from the A02 scope notice")
    if release and policy["pending"]:
        raise ValueError(f"Release blocked: licensing decision A02 is pending for {len(policy['pending'])} files. "
                         "Review headers pass only for development; select and apply the actual license first.")
    return len(policy["pending"]), len(policy["apache"]), len(policy["commercial"]), upstream_count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true", help="Reject any unresolved license status")
    args = parser.parse_args()
    try:
        pending, apache, commercial, upstream = check(release=args.release)
        print(f"Source headers verified: {pending} pending, {apache} independent Apache, "
              f"{commercial} company commercial, {upstream} upstream")
    except (ValueError, OSError, KeyError, IndexError, ET.ParseError) as exc:
        sys.exit(f"Source headers: {exc}")
