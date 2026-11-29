#!/usr/bin/env python3
"""Run the supply-chain lab cases with pinned tools and write evidence.

Every case in ``manifest.json`` runs a real tool (Syft, Grype, Cosign, zizmor
or actionlint) against the synthetic fixtures in ``fixtures/`` and compares
the exit code and parsed output with the manifest's expectation. The runner
then writes an evidence manifest: tool versions, input SHA-256 hashes, the
expected and observed result of each case, and an overall verdict. Exit status:

    0  every selected case matched and every input hash matched
    1  at least one mismatch, tool error, hash mismatch, tool version that
       differs from the pin, or (with --require-complete) a case not run
    2  usage error (bad manifest, evidence file already exists, ...)

Tool commands run inside a network namespace with no interfaces up
(``unshare -rn``) unless ``--isolate none`` is given. The ``isolation-probe``
case checks that, and the cases that would otherwise contact Sigstore's public
services only run when the probe passed. Nothing is uploaded to Rekor or
Fulcio. The Grype vulnerability database is downloaded by the workflow before
this runner starts; this runner never updates it.

Scope: tool behavior on small synthetic fixtures. It is not an assessment of
any real project, image, registry or pipeline.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
KINDS = ("isolation", "sbom", "vuln", "signing", "attestation", "lint")
TOOLS = ("syft", "grype", "cosign", "zizmor", "actionlint")
VERSION_ARGS = {
    "syft": (["version"], r"(?m)^Version:\s+v?(\S+)$"),
    "grype": (["version"], r"(?m)^Version:\s+v?(\S+)$"),
    "cosign": (["version"], r"(?m)^GitVersion:\s+v?(\S+)$"),
    "zizmor": (["--version"], r"^zizmor\s+v?(\S+)"),
    "actionlint": (["-version"], r"^v?(\d\S*)"),
}
QUIET_ENV = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "GRYPE_DB_AUTO_UPDATE": "false",
    "NO_COLOR": "1",
}
PROBE = (
    "import errno,socket,sys\n"
    "s=socket.socket(); s.settimeout(3)\n"
    "try:\n"
    "    s.connect(('192.0.2.1', 443))\n"
    "except OSError as e:\n"
    "    if e.errno == errno.ENETUNREACH:\n"
    "        print('isolated: ENETUNREACH'); sys.exit(0)\n"
    "    print('not isolated: %r' % (e,)); sys.exit(3)\n"
    "print('not isolated: connected'); sys.exit(3)\n"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def tail(text: str, lines: int = 12) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


# --------------------------------------------------------------------------
# Pure helpers (unit-tested offline in tools/tests/test_supply_chain_lab.py)
# --------------------------------------------------------------------------

def _tar_add(tf: tarfile.TarFile, name: str, data: bytes | None) -> None:
    info = tarfile.TarInfo(name)
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if data is None:
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tf.addfile(info)
    else:
        info.size = len(data)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(data))


def oci_layout(spec: dict) -> tuple[dict[str, bytes], str]:
    """Build a one-layer OCI image layout in memory from the manifest spec.

    Returns ({path: bytes}, manifest digest). Byte-for-byte deterministic.
    """
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, text in spec["layer_files"].items():
            _tar_add(tf, name, text.encode("utf-8"))
    layer = layer_buf.getvalue()
    files: dict[str, bytes] = {}

    def blob(data: bytes) -> tuple[str, int]:
        digest = sha256_bytes(data)
        files[f"blobs/sha256/{digest}"] = data
        return "sha256:" + digest, len(data)

    layer_digest, layer_size = blob(layer)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers", "diff_ids": [layer_digest]}},
                        sort_keys=True, separators=(",", ":")).encode()
    config_digest, config_size = blob(config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": config_digest, "size": config_size},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": layer_digest, "size": layer_size}]},
        sort_keys=True, separators=(",", ":")).encode()
    manifest_digest, manifest_size = blob(manifest)
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": manifest_digest, "size": manifest_size,
                       "annotations": {"org.opencontainers.image.ref.name": spec["ref_name"]}}]},
        sort_keys=True, separators=(",", ":")).encode()
    files["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    return files, manifest_digest


def oci_archive(spec: dict, dot_entry: bool = False) -> tuple[bytes, str]:
    """Pack the layout as an oci-archive tar with explicit member names.

    ``dot_entry=True`` adds a leading ``./`` directory member, which is what
    ``tar -C dir -cf x.tar .`` produces and what Syft refuses.
    """
    files, digest = oci_layout(spec)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        if dot_entry:
            _tar_add(tf, "./", None)
        prefix = "./" if dot_entry else ""
        for name in ("oci-layout", "index.json"):
            _tar_add(tf, prefix + name, files[name])
        for name in sorted(n for n in files if n.startswith("blobs/")):
            _tar_add(tf, prefix + name, files[name])
    return buf.getvalue(), digest


def check_output(expect: dict, observed: dict) -> list[str]:
    problems = []
    if "returncode" in expect and observed.get("returncode") != expect["returncode"]:
        problems.append(f"returncode {observed.get('returncode')} != {expect['returncode']}")
    output = observed.get("output", "")
    for needle in expect.get("output_contains", []):
        if needle not in output:
            problems.append(f"output lacks {needle!r}")
    return problems


def spdx_summary(doc: dict) -> dict:
    purls = sorted({ref["referenceLocator"] for pkg in doc.get("packages", [])
                    for ref in pkg.get("externalRefs", []) if ref.get("referenceType") == "purl"})
    return {"spdxVersion": doc.get("spdxVersion"), "dataLicense": doc.get("dataLicense"),
            "creators": doc.get("creationInfo", {}).get("creators", []), "purls": purls}


def cyclonedx_summary(doc: dict) -> dict:
    comps = doc.get("components", [])
    meta = doc.get("metadata", {}).get("component", {})
    return {"bomFormat": doc.get("bomFormat"), "specVersion": doc.get("specVersion"),
            "purls": sorted({c["purl"] for c in comps if c.get("purl")}),
            "metadata_component": {"type": meta.get("type"), "version": meta.get("version")}}


def check_sbom(expect: dict, spdx: dict | None, cdx: dict | None) -> list[str]:
    problems = []
    if "spdx" in expect:
        if spdx is None:
            problems.append("no SPDX document")
        else:
            for key in ("spdxVersion", "dataLicense"):
                if spdx[key] != expect["spdx"][key]:
                    problems.append(f"spdx {key} {spdx[key]!r} != {expect['spdx'][key]!r}")
            for creator in expect["spdx"].get("creators_include", []):
                if creator not in spdx["creators"]:
                    problems.append(f"spdx creators lack {creator!r}")
            want = sorted(expect["spdx"].get("purls", expect["purls"]))
            if spdx["purls"] != want:
                problems.append(f"spdx purls {spdx['purls']} != {want}")
    if "cyclonedx" in expect:
        if cdx is None:
            problems.append("no CycloneDX document")
        else:
            for key in ("bomFormat", "specVersion"):
                if cdx[key] != expect["cyclonedx"][key]:
                    problems.append(f"cyclonedx {key} {cdx[key]!r} != {expect['cyclonedx'][key]!r}")
            if cdx["purls"] != sorted(expect["purls"]):
                problems.append(f"cyclonedx purls {cdx['purls']} != {sorted(expect['purls'])}")
            meta = expect["cyclonedx"].get("metadata_component")
            if meta and cdx["metadata_component"] != meta:
                problems.append(f"metadata component {cdx['metadata_component']} != {meta}")
    return problems


def grype_matches(doc: dict) -> list[dict]:
    rows = []
    for m in doc.get("matches", []):
        vuln, art = m.get("vulnerability", {}), m.get("artifact", {})
        rows.append({"id": vuln.get("id"), "severity": vuln.get("severity"),
                     "related": sorted(r.get("id") for r in m.get("relatedVulnerabilities", [])),
                     "fix_versions": vuln.get("fix", {}).get("versions", []),
                     "package": art.get("name"), "version": art.get("version")})
    return rows


def advisory_hit(rows: list[dict], advisory: dict) -> list[dict]:
    ids = {advisory["ghsa"], advisory["cve"]}
    return [r for r in rows if r["id"] in ids or ids & set(r["related"])]


def check_vuln(expect: dict, observed: dict) -> list[str]:
    problems = check_output(expect, observed)
    hits = advisory_hit(observed.get("matches", []), expect["advisory"])
    if expect["advisory_reported"]:
        if not hits:
            problems.append(f"{expect['advisory']['ghsa']} not reported")
        for hit in hits:
            if hit["version"] != expect["advisory"]["package_version"]:
                problems.append(f"reported on version {hit['version']}")
    elif hits:
        problems.append(f"{expect['advisory']['ghsa']} reported on a patched version: {hits}")
    return problems


def zizmor_idents(doc: list) -> list[str]:
    return sorted({f.get("ident") for f in doc if not f.get("ignored")})


def bundle_summary(doc: dict) -> dict:
    summary = {"mediaType": doc.get("mediaType"), "keys": sorted(doc),
               "verificationMaterial": sorted(doc.get("verificationMaterial", {}))}
    env = doc.get("dsseEnvelope")
    if env:
        statement = json.loads(base64.b64decode(env["payload"]))
        summary["payloadType"] = env.get("payloadType")
        summary["statement"] = {"_type": statement.get("_type"),
                                "predicateType": statement.get("predicateType"),
                                "subject": statement.get("subject")}
    return summary


def compare_fields(expect: dict, observed: dict, prefix: str = "") -> list[str]:
    problems = []
    for key, want in expect.items():
        got = observed.get(key) if isinstance(observed, dict) else None
        if isinstance(want, dict) and isinstance(got, dict):
            problems += compare_fields(want, got, f"{prefix}{key}.")
        elif got != want:
            problems.append(f"{prefix}{key} {got!r} != {want!r}")
    return problems


def parse_version(tool: str, text: str) -> str | None:
    match = re.search(VERSION_ARGS[tool][1], text or "")
    return match.group(1) if match else None


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

class Lab:
    def __init__(self, manifest: dict, work: Path, bins: dict, isolate: str, grype_db: Path | None):
        self.m = manifest
        self.work = work
        self.bins = bins
        self.wrap = ["unshare", "-rn"] if isolate == "unshare" else []
        self.grype_db = grype_db
        self.isolated = False
        self.state: dict = {}
        self.env = {**os.environ, **QUIET_ENV, "HOME": str(work / "home")}
        if grype_db is not None:
            self.env["GRYPE_DB_CACHE_DIR"] = str(grype_db)
        (work / "home").mkdir(parents=True, exist_ok=True)

    def run(self, tool: str, args: list[str], env: dict | None = None, wrap: bool = True) -> dict:
        exe = self.bins.get(tool) or tool
        shown = [tool, *args]
        cmd = [*(self.wrap if wrap else []), exe, *args]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=self.work,
                                  env={**self.env, **(env or {})}, stdin=subprocess.DEVNULL, timeout=600)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"command": shown, "error": repr(exc)}
        out = proc.stdout + proc.stderr
        return {"command": shown, "returncode": proc.returncode, "stdout": proc.stdout,
                "output": out, "output_tail": tail(out)}

    def tool_versions(self) -> dict:
        found = {}
        for tool in TOOLS:
            args, _ = VERSION_ARGS[tool]
            obs = self.run(tool, args)
            found[tool] = parse_version(tool, obs.get("output", "")) if "error" not in obs else None
        return found

    def stage_fixtures(self) -> None:
        shutil.copytree(HERE / "fixtures", self.work / "fixtures")
        (self.work / "out").mkdir()

    # -- isolation ---------------------------------------------------------
    def isolation_probe(self, case):
        obs = self.run("python3", ["-I", "-c", PROBE])
        obs["command"] = ["python3", "-I", "-c", "<connect 192.0.2.1:443 probe>"]
        problems = check_output(case["expect"], obs) if "error" not in obs else [obs["error"]]
        self.isolated = not problems and bool(self.wrap)
        if not self.wrap:
            problems.append("runner started with --isolate none")
        return obs, problems

    # -- sbom ----------------------------------------------------------------
    def _sbom(self, case, source: str, stem: str):
        outs = []
        if "spdx" in case["expect"]:
            outs += ["-o", f"spdx-json=out/{stem}.spdx.json"]
        outs += ["-o", f"cyclonedx-json=out/{stem}.cdx.json"]
        obs = self.run("syft", ["scan", source, "-q", *outs])
        if "error" in obs:
            return obs, [obs["error"]]
        problems = check_output({"returncode": 0}, obs)
        spdx = cdx = None
        try:
            if "spdx" in case["expect"]:
                spdx = spdx_summary(json.loads((self.work / f"out/{stem}.spdx.json").read_text()))
            cdx = cyclonedx_summary(json.loads((self.work / f"out/{stem}.cdx.json").read_text()))
        except (OSError, ValueError) as exc:
            problems.append(f"cannot read SBOM: {exc!r}")
        obs.update({"spdx": spdx, "cyclonedx": cdx})
        problems += check_sbom(case["expect"], spdx, cdx)
        if not problems:
            self.state[f"sbom:{stem}"] = f"out/{stem}.cdx.json"
        return obs, problems

    def sbom_dir(self, case):
        return self._sbom(case, f"dir:{case['fixture']}", case["sbom_name"])

    def _write_archive(self, name: str, dot_entry: bool) -> tuple[str, str, str]:
        data, digest = oci_archive(self.m["oci_fixture"], dot_entry=dot_entry)
        (self.work / "out" / name).write_bytes(data)
        return f"out/{name}", digest, sha256_bytes(data)

    def sbom_oci(self, case):
        path, digest, archive_sha = self._write_archive("lab-image.oci.tar", False)
        fixture = self.m["oci_fixture"]
        problems = []
        if digest != fixture["manifest_digest"] or archive_sha != fixture["archive_sha256"]:
            problems.append(f"generated OCI fixture drifted: {digest} / {archive_sha}")
        expect = json.loads(json.dumps(case["expect"]).replace("@MANIFEST_DIGEST@", digest)
                            .replace("@MANIFEST_HEX@", digest.split(":", 1)[1]))
        obs, more = self._sbom({**case, "expect": expect}, f"oci-archive:{path}", case["sbom_name"])
        obs["generated"] = {"manifest_digest": digest, "archive_sha256": archive_sha}
        return obs, problems + more

    def negative_oci_dot(self, case):
        path, _, archive_sha = self._write_archive("lab-image-dot.oci.tar", True)
        # No -q here: quiet mode also suppresses the refusal message.
        obs = self.run("syft", ["scan", f"oci-archive:{path}", "-o", "cyclonedx-json"])
        if "error" in obs:
            return obs, [obs["error"]]
        obs["generated"] = {"archive_sha256": archive_sha}
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    # -- vuln ----------------------------------------------------------------
    def grype_db_status(self, case):
        obs = self.run("grype", ["db", "status", "-o", "json"])
        if "error" in obs:
            return obs, [obs["error"]]
        try:
            obs["status"] = json.loads(obs["stdout"])
        except ValueError:
            obs["status"] = None
        obs.pop("stdout", None)
        self.state["grype_db"] = obs["status"]
        problems = check_output(case["expect"], obs)
        if not isinstance(obs["status"], dict) or obs["status"].get("valid") is not True:
            problems.append("grype db status did not report valid: true")
        return obs, problems

    def grype_scan(self, case):
        sbom = self.state.get(f"sbom:{case['sbom']}")
        if sbom is None:
            return {"error": f"no passing SBOM {case['sbom']} in this run"}, ["missing SBOM"]
        obs = self.run("grype", [f"sbom:{sbom}", "-o", "json", "--fail-on", case["fail_on"]])
        if "error" in obs:
            return obs, [obs["error"]]
        try:
            obs["matches"] = grype_matches(json.loads(obs["stdout"]))
        except ValueError as exc:
            obs["matches"] = []
            return obs, [f"grype output is not JSON: {exc!r}"]
        return obs, check_vuln(case["expect"], obs)

    def grype_no_db(self, case):
        empty = self.work / "empty-grype-db"
        empty.mkdir(exist_ok=True)
        sbom = self.state.get(f"sbom:{case['sbom']}", "out/missing.cdx.json")
        obs = self.run("grype", [f"sbom:{sbom}", "-o", "json"],
                       env={"GRYPE_DB_CACHE_DIR": str(empty)})
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    # -- signing -------------------------------------------------------------
    def _keypair(self, name: str) -> dict:
        directory = self.work / "keys" / name
        directory.mkdir(parents=True, exist_ok=True)
        password = secrets.token_hex(16)
        obs = self.run("cosign", ["generate-key-pair"], env={"COSIGN_PASSWORD": password})
        for suffix in ("key", "pub"):
            src = self.work / f"cosign.{suffix}"
            if src.exists():
                src.replace(directory / f"cosign.{suffix}")
        self.state[f"key:{name}"] = {"dir": f"keys/{name}", "password": password}
        return obs

    def signing_config(self, case):
        obs = self.run("cosign", ["signing-config", "create", "--out", "out/no-tlog-signing-config.json"])
        if "error" in obs:
            return obs, [obs["error"]]
        problems = check_output(case["expect"], obs)
        try:
            doc = json.loads((self.work / "out/no-tlog-signing-config.json").read_text())
            obs["signing_config"] = doc
            problems += compare_fields(case["expect"]["document"], doc)
            if not problems:
                self.state["signing_config"] = "out/no-tlog-signing-config.json"
        except (OSError, ValueError) as exc:
            problems.append(f"cannot read signing config: {exc!r}")
        return obs, problems

    def generate_keys(self, case):
        obs = self._keypair("primary")
        other = self._keypair("other")
        if "error" in obs:
            return obs, [obs["error"]]
        problems = check_output(case["expect"], obs)
        if "error" in other or other.get("returncode") != 0:
            problems.append("second key pair failed")
        for name in ("primary", "other"):
            key = self.work / self.state[f"key:{name}"]["dir"] / "cosign.key"
            head = key.read_text().splitlines()[0] if key.exists() else None
            obs[f"{name}_private_key_header"] = head
            if head != case["expect"]["private_key_header"]:
                problems.append(f"{name} key header {head!r}")
            pub = self.work / self.state[f"key:{name}"]["dir"] / "cosign.pub"
            obs[f"{name}_public_key_sha256"] = sha256(pub) if pub.exists() else None
        obs.pop("stdout", None)
        return obs, problems

    def _key(self, name: str, part: str) -> str:
        return f"{self.state[f'key:{name}']['dir']}/cosign.{part}"

    def _need(self, *keys):
        missing = [k for k in keys if k not in self.state]
        return {"error": f"prerequisite missing in this run: {missing}"} if missing else None

    def _tampered(self) -> str:
        path = self.work / "out/artifact-tampered.txt"
        path.write_bytes((self.work / self.m["signing"]["artifact"]).read_bytes() + b"tampered\n")
        return "out/artifact-tampered.txt"

    def sign_blob(self, case):
        need = self._need("key:primary", "signing_config")
        if need:
            return need, [need["error"]]
        obs = self.run("cosign", ["sign-blob", "--yes", "--key", self._key("primary", "key"),
                                  "--signing-config", self.state["signing_config"],
                                  "--bundle", "out/artifact.bundle.json", self.m["signing"]["artifact"]],
                       env={"COSIGN_PASSWORD": self.state["key:primary"]["password"]})
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        problems = check_output(case["expect"], obs)
        try:
            obs["bundle"] = bundle_summary(json.loads((self.work / "out/artifact.bundle.json").read_text()))
            problems += compare_fields(case["expect"]["bundle"], obs["bundle"])
            if not problems:
                self.state["bundle"] = "out/artifact.bundle.json"
        except (OSError, ValueError) as exc:
            problems.append(f"cannot read bundle: {exc!r}")
        return obs, problems

    def sign_wrong_password(self, case):
        need = self._need("key:primary", "signing_config")
        if need:
            return need, [need["error"]]
        obs = self.run("cosign", ["sign-blob", "--yes", "--key", self._key("primary", "key"),
                                  "--signing-config", self.state["signing_config"],
                                  "--bundle", "out/wrong-password.bundle.json", self.m["signing"]["artifact"]],
                       env={"COSIGN_PASSWORD": "not-the-password"})
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    def sign_default(self, case):
        # Only reached when isolation-probe passed, so this cannot reach the
        # public Sigstore services. stdin is /dev/null and --yes is absent, so
        # cosign could not confirm an upload even if it got that far.
        need = self._need("key:primary")
        if need:
            return need, [need["error"]]
        obs = self.run("cosign", ["sign-blob", "--key", self._key("primary", "key"),
                                  "--bundle", "out/default.bundle.json", self.m["signing"]["artifact"]],
                       env={"COSIGN_PASSWORD": self.state["key:primary"]["password"]})
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    def _verify(self, case, key: str, artifact: str, ignore_tlog: bool = True):
        need = self._need("bundle", f"key:{key}")
        if need:
            return need, [need["error"]]
        args = ["verify-blob", "--key", self._key(key, "pub"), "--bundle", self.state["bundle"]]
        if ignore_tlog:
            args.append("--insecure-ignore-tlog=true")
        obs = self.run("cosign", [*args, artifact])
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    def verify_ok(self, case):
        return self._verify(case, "primary", self.m["signing"]["artifact"])

    def verify_tampered(self, case):
        return self._verify(case, "primary", self._tampered())

    def verify_wrong_key(self, case):
        return self._verify(case, "other", self.m["signing"]["artifact"])

    def verify_default_tlog(self, case):
        return self._verify(case, "primary", self.m["signing"]["artifact"], ignore_tlog=False)

    # -- attestation -----------------------------------------------------------
    def attest(self, case):
        need = self._need("key:primary", "signing_config")
        if need:
            return need, [need["error"]]
        obs = self.run("cosign", ["attest-blob", "--yes", "--key", self._key("primary", "key"),
                                  "--signing-config", self.state["signing_config"],
                                  "--type", "slsaprovenance1", "--predicate", self.m["signing"]["predicate"],
                                  "--bundle", "out/attestation.bundle.json", self.m["signing"]["artifact"]],
                       env={"COSIGN_PASSWORD": self.state["key:primary"]["password"]})
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        problems = check_output(case["expect"], obs)
        try:
            obs["bundle"] = bundle_summary(json.loads((self.work / "out/attestation.bundle.json").read_text()))
            want = json.loads(json.dumps(case["expect"]["bundle"]).replace(
                "@ARTIFACT_SHA256@", sha256(self.work / self.m["signing"]["artifact"])))
            problems += compare_fields(want, obs["bundle"])
            if not problems:
                self.state["attestation"] = "out/attestation.bundle.json"
        except (OSError, ValueError, KeyError) as exc:
            problems.append(f"cannot read attestation bundle: {exc!r}")
        return obs, problems

    def _verify_att(self, case, artifact: str, att_type: str):
        need = self._need("attestation", "key:primary")
        if need:
            return need, [need["error"]]
        obs = self.run("cosign", ["verify-blob-attestation", "--key", self._key("primary", "pub"),
                                  "--bundle", self.state["attestation"], "--insecure-ignore-tlog=true",
                                  "--type", att_type, artifact])
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)

    def verify_att_ok(self, case):
        return self._verify_att(case, self.m["signing"]["artifact"], "slsaprovenance1")

    def verify_att_wrong_type(self, case):
        return self._verify_att(case, self.m["signing"]["artifact"], "spdxjson")

    def verify_att_tampered(self, case):
        return self._verify_att(case, self._tampered(), "slsaprovenance1")

    # -- lint ----------------------------------------------------------------
    def zizmor(self, case):
        obs = self.run("zizmor", ["--offline", "--no-config", "--format", "json", case["workflow"]])
        if "error" in obs:
            return obs, [obs["error"]]
        problems = check_output({k: v for k, v in case["expect"].items() if k != "audits"}, obs)
        try:
            obs["audits"] = zizmor_idents(json.loads(obs["stdout"]))
        except ValueError as exc:
            return obs, problems + [f"zizmor output is not JSON: {exc!r}"]
        obs.pop("stdout", None)
        if obs["audits"] != sorted(case["expect"]["audits"]):
            problems.append(f"audits {obs['audits']} != {sorted(case['expect']['audits'])}")
        return obs, problems

    def actionlint(self, case):
        obs = self.run("actionlint", ["-no-color", "-shellcheck=", "-pyflakes=", case["workflow"]])
        if "error" in obs:
            return obs, [obs["error"]]
        obs.pop("stdout", None)
        return obs, check_output(case["expect"], obs)


ACTIONS = {
    "isolation-probe": Lab.isolation_probe,
    "syft-dir": Lab.sbom_dir,
    "syft-oci-archive": Lab.sbom_oci,
    "syft-oci-dot-entry": Lab.negative_oci_dot,
    "grype-db-status": Lab.grype_db_status,
    "grype-scan": Lab.grype_scan,
    "grype-no-db": Lab.grype_no_db,
    "cosign-signing-config": Lab.signing_config,
    "cosign-generate-keys": Lab.generate_keys,
    "cosign-sign-blob": Lab.sign_blob,
    "cosign-sign-wrong-password": Lab.sign_wrong_password,
    "cosign-sign-default": Lab.sign_default,
    "cosign-verify": Lab.verify_ok,
    "cosign-verify-tampered": Lab.verify_tampered,
    "cosign-verify-wrong-key": Lab.verify_wrong_key,
    "cosign-verify-default-tlog": Lab.verify_default_tlog,
    "cosign-attest": Lab.attest,
    "cosign-verify-attestation": Lab.verify_att_ok,
    "cosign-verify-attestation-wrong-type": Lab.verify_att_wrong_type,
    "cosign-verify-attestation-tampered": Lab.verify_att_tampered,
    "zizmor": Lab.zizmor,
    "actionlint": Lab.actionlint,
}


def tracked_inputs() -> list[str]:
    paths = {p.relative_to(HERE).as_posix() for p in (HERE / "fixtures").rglob("*") if p.is_file()}
    return sorted(paths | {"requirements-supply-chain.txt"})


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected, "match": actual == expected})
    return rows


def find_bins(bin_dir: Path | None, overrides: dict) -> dict:
    bins = {}
    for tool in TOOLS:
        if overrides.get(tool):
            bins[tool] = overrides[tool]
        elif bin_dir is not None and (bin_dir / tool).is_file():
            bins[tool] = str(bin_dir / tool)
        else:
            bins[tool] = shutil.which(tool) or str((bin_dir or Path(".")) / tool)
    bins["python3"] = sys.executable
    return bins


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        proc = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return None
    return proc.stdout.strip() or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, help="evidence manifest to write (must not already exist)")
    parser.add_argument("--bin-dir", type=Path, help="directory holding syft, grype, cosign and actionlint")
    for tool in TOOLS:
        parser.add_argument(f"--{tool}", help=f"{tool} executable (overrides --bin-dir and PATH)")
    parser.add_argument("--grype-db-dir", type=Path, help="GRYPE_DB_CACHE_DIR prepared by `grype db update`")
    parser.add_argument("--isolate", choices=("unshare", "none"), default="unshare",
                        help="run tools under `unshare -rn` (default) or without isolation")
    parser.add_argument("--kinds", default=",".join(KINDS), help=f"comma list from {','.join(KINDS)}")
    parser.add_argument("--require-complete", action="store_true", help="fail if any case was not run")
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    if args.evidence is None:
        print("--evidence is required", file=sys.stderr)
        return 2
    if args.evidence.exists():
        print(f"evidence output already exists: {args.evidence}", file=sys.stderr)
        return 2
    selected = {k.strip() for k in args.kinds.split(",") if k.strip()}
    if selected - set(KINDS):
        print(f"unknown kinds: {sorted(selected - set(KINDS))}", file=sys.stderr)
        return 2
    selected.add("isolation")  # the probe gates the network-sensitive cases

    hashes = input_hashes(manifest)
    bins = find_bins(args.bin_dir, {t: getattr(args, t) for t in TOOLS})
    results = []
    with tempfile.TemporaryDirectory(prefix="pnwc-supply-chain-") as tmp:
        lab = Lab(manifest, Path(tmp), bins, args.isolate, args.grype_db_dir)
        lab.stage_fixtures()
        installed = lab.tool_versions()
        for case in manifest["cases"]:
            row = {"id": case["id"], "kind": case["kind"], "action": case["action"],
                   "description": case["description"], "inputs": case.get("inputs", [])}
            if case["kind"] not in selected:
                results.append({**row, "expected": None, "observed": None, "status": "not-run", "problems": []})
                continue
            if case.get("requires_isolation") and not lab.isolated:
                results.append({**row, "expected": case["expect"], "observed": None, "status": "not-run",
                                "problems": ["skipped: isolation-probe did not pass"]})
                continue
            try:
                obs, problems = ACTIONS[case["action"]](lab, case)
            except Exception as exc:  # a crash in one case must not hide the rest
                obs, problems = {"error": repr(exc)}, [repr(exc)]
            obs.pop("output", None)
            obs.pop("stdout", None)  # parsed fields above; output_tail is kept
            status = "error" if "error" in obs else ("pass" if not problems else "fail")
            results.append({**row, "expected": case["expect"], "observed": obs,
                            "status": status, "problems": problems})
        grype_db = lab.state.get("grype_db")

    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    pins_match = installed == manifest["tool_versions"]
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok and pins_match
    if args.require_complete and counts["not-run"]:
        ok = False
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    evidence = {
        "schema_version": 1,
        "lab": manifest["lab"],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "evidence_origin": "ci-observed" if run_url else "local-observed",
        "scope_statement": manifest["scope_statement"],
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform(),
                   "isolation": " ".join(lab.wrap) or "none"},
        "tools": {"pinned": manifest["tool_versions"], "installed": installed,
                  "assets": {k: {"url": v["url"], "sha256": v["sha256"]} for k, v in manifest["tools"].items()}},
        "grype_db": grype_db,
        "kinds_selected": sorted(selected),
        "inputs": hashes,
        "results": results,
        "summary": {**counts, "total": len(results), "input_hashes_match": hash_ok,
                    "package_pins_match": pins_match, "complete": counts["not-run"] == 0,
                    "overall": "pass" if ok else "fail"},
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    for r in results:
        print(f"{r['status']:8} {r['kind']:11} {r['id']}"
              + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    for h in hashes:
        if not h["match"]:
            print(f"hash mismatch: {h['path']}")
    if not pins_match:
        print(f"tool versions {installed} != pins {manifest['tool_versions']}")
    print(f"summary: {evidence['summary']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
