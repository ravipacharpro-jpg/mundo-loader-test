#!/usr/bin/env python3
"""Parallax Ultra client-side protection frontend.

This tool deliberately exposes no restore/unpack command. The native packer
performs PVM4 transport diversification; this frontend adds strict ELF policy,
atomic output, optional size equalization, and signed provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
import zipfile

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    HAS_CRYPTOGRAPHY = True
except ModuleNotFoundError:
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    HAS_CRYPTOGRAPHY = False

# Keys, manifests and temporary protection products default to owner-only.
if os.name == "posix":
    os.umask(0o077)

SCHEMA = "parallax-ultra-manifest-v3"
PROFILE = "parallax-pvm4-arm64-v3"
MAX_LIB_SIZE = 1024 * 1024 * 1024
PT_LOAD = 1
PT_GNU_STACK = 0x6474E551
PF_X = 1
PF_W = 2
ET_DYN = 3
EM_AARCH64 = 183


class UltraError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_LIB_SIZE:
                raise UltraError("file exceeds 1 GiB policy limit")
            h.update(chunk)
    return h.hexdigest()


def read_exact(path: Path, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0:
        raise UltraError("invalid file range")
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(size)
    if len(data) != size:
        raise UltraError("truncated ELF")
    return data


def inspect_arm64_shared_elf(path: Path, *, is_packed: bool = False) -> dict:
    if path.is_symlink():
        raise UltraError("symlink inputs/outputs are not accepted")
    st = path.stat()
    if st.st_size <= 0 or st.st_size > MAX_LIB_SIZE:
        raise UltraError("ELF size outside policy")

    hdr = read_exact(path, 0, 64)
    if hdr[:4] != b"\x7fELF":
        raise UltraError("input is not ELF")
    if hdr[4] != 2 or hdr[5] != 1:
        raise UltraError("only little-endian ELF64 is supported")

    e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
    if e_type != ET_DYN:
        raise UltraError("input must be ET_DYN shared object")
    if e_machine != EM_AARCH64:
        raise UltraError("ultra profile currently supports ARM64/AArch64 only")

    e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
    e_phentsize = struct.unpack_from("<H", hdr, 54)[0]
    e_phnum = struct.unpack_from("<H", hdr, 56)[0]
    if e_phentsize != 56 or not (1 <= e_phnum <= 256):
        raise UltraError("invalid program-header table")
    table_size = e_phentsize * e_phnum
    if e_phoff > st.st_size or table_size > st.st_size - e_phoff:
        raise UltraError("program-header table outside file")

    phdrs = read_exact(path, e_phoff, table_size)
    load_count = 0
    stack_seen = False
    relro_safe = True
    for i in range(e_phnum):
        off = i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", phdrs, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<QQQQQQ", phdrs, off + 8
        )
        if (not is_packed or p_type == PT_LOAD) and p_filesz > 0 and (
            p_offset > st.st_size or p_filesz > st.st_size - p_offset
        ):
            raise UltraError("PT segment outside file")
        if p_memsz < p_filesz:
            raise UltraError("PT segment memsz smaller than filesz")
        if p_type == PT_LOAD:
            load_count += 1
            if (p_flags & PF_W) and (p_flags & PF_X):
                relro_safe = False
                raise UltraError("RWX PT_LOAD rejected")
        elif p_type == PT_GNU_STACK:
            stack_seen = True
            if p_flags & PF_X:
                raise UltraError("executable GNU_STACK rejected")

    if load_count == 0:
        raise UltraError("ELF contains no PT_LOAD")
    return {
        "elf_class": 64,
        "machine": "AArch64",
        "type": "ET_DYN",
        "program_headers": e_phnum,
        "load_segments": load_count,
        "gnu_stack_present": stack_seen,
        "rwx_load": not relro_safe,
    }


def write_new(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise


def publish_new_file(source: Path, destination: Path) -> None:
    """Publish source without ever replacing an existing destination."""
    if destination.exists() or destination.is_symlink():
        raise UltraError(f"destination already exists: {destination}")
    try:
        if os.name == "nt" or not hasattr(os, "link"):
            os.replace(source, destination)
        else:
            # POSIX rename replaces an existing path, so use same-filesystem
            # hard-link publication with O_EXCL-like no-clobber semantics.
            os.link(source, destination, follow_symlinks=False)
            source.unlink()
    except FileExistsError as exc:
        raise UltraError(f"destination already exists: {destination}") from exc


def ensure_private_key_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise UltraError("signing key must be a regular non-symlink file")
    if os.name == "posix":
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise UltraError("signing key permissions must not grant group/other access")


def require_cryptography() -> None:
    if not HAS_CRYPTOGRAPHY:
        raise UltraError(
            "cryptography package is required for keygen/signing/verification; "
            "install it or pass --unsigned-dev for development builds"
        )


def keygen(directory: Path) -> None:
    require_cryptography()
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    private = Ed25519PrivateKey.generate()
    write_new(directory / "signing.key", private.private_bytes_raw())
    write_new(directory / "verify.pub", private.public_key().public_bytes_raw())
    print(f"Created {directory / 'signing.key'}")
    print(f"Created {directory / 'verify.pub'}")


def read_raw_key(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != 32:
        raise UltraError(f"{path.name} must contain exactly 32 raw bytes")
    return data


def sign_manifest(manifest_bytes: bytes, signing_key: Path) -> bytes:
    require_cryptography()
    private = Ed25519PrivateKey.from_private_bytes(read_raw_key(signing_key))
    return private.sign(manifest_bytes)


def verify_manifest_signature(manifest_bytes: bytes, signature: bytes, public_key: Path) -> None:
    require_cryptography()
    if len(signature) != 64:
        raise UltraError("invalid Ed25519 signature length")
    public = Ed25519PublicKey.from_public_bytes(read_raw_key(public_key))
    try:
        public.verify(signature, manifest_bytes)
    except InvalidSignature as exc:
        raise UltraError("manifest signature invalid") from exc


def pad_to_size(path: Path, target: int) -> None:
    current = path.stat().st_size
    if current > target:
        raise UltraError(
            f"protected output ({current}) exceeds original size ({target}); "
            "cannot preserve exact size"
        )
    remaining = target - current
    if remaining == 0:
        return
    with path.open("ab", buffering=0) as out:
        while remaining:
            take = min(remaining, 1024 * 1024)
            out.write(secrets.token_bytes(take))
            remaining -= take
        os.fsync(out.fileno())


def find_android_build_tool(name: str) -> Path | None:
    """Locate zipalign or apksigner from PATH or ANDROID_HOME/ANDROID_SDK_ROOT."""
    direct = shutil.which(name)
    if direct:
        return Path(direct)
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk = os.environ.get(env_var)
        if not sdk:
            continue
        bt_dir = Path(sdk) / "build-tools"
        if bt_dir.is_dir():
            for ver_dir in sorted(bt_dir.iterdir(), reverse=True):
                candidate = ver_dir / name
                if candidate.is_file():
                    return candidate
    return None


def extract_keystore_cert_sha256(
    keystore: Path,
    ks_pass: str,
    ks_alias: str | None = None,
) -> str:
    """Extract X.509 DER SHA-256 fingerprint from a JKS/PKCS12 keystore via keytool."""
    keytool = shutil.which("keytool")
    if not keytool:
        raise UltraError("--auto-pin-cert requires keytool on PATH")
    cmd = [keytool, "-list", "-v", "-keystore", str(keystore), "-storepass", ks_pass]
    if ks_alias:
        cmd.extend(["-alias", ks_alias])
    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        raise UltraError("keytool failed to read keystore:\n" + proc.stdout[-2000:])
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("SHA256:"):
            return normalize_apk_cert_sha256(stripped.split("SHA256:", 1)[1]) or ""
    raise UltraError("could not find SHA256 certificate fingerprint in keytool output")


def align_and_sign_apk(
    apk_path: Path,
    keystore: Path,
    ks_pass: str,
    ks_alias: str | None = None,
    key_pass: str | None = None,
) -> None:
    """Run zipalign (if available) and apksigner on a repacked APK in place."""
    apksigner = find_android_build_tool("apksigner")
    if apksigner is None:
        raise UltraError("apksigner not found on PATH or ANDROID_HOME/build-tools")

    zipalign = find_android_build_tool("zipalign")
    if zipalign is not None:
        aligned = apk_path.with_suffix(".aligned.apk")
        proc = subprocess.run(
            [str(zipalign), "-f", "-p", "4", str(apk_path), str(aligned)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if proc.returncode != 0 or not aligned.is_file():
            raise UltraError("zipalign failed:\n" + proc.stdout[-2000:])
        os.replace(aligned, apk_path)

    sign_cmd = [
        str(apksigner),
        "sign",
        "--ks",
        str(keystore),
        "--ks-pass",
        f"pass:{ks_pass}",
    ]
    if ks_alias:
        sign_cmd.extend(["--ks-key-alias", ks_alias])
    if key_pass:
        sign_cmd.extend(["--key-pass", f"pass:{key_pass}"])
    sign_cmd.append(str(apk_path))

    proc = subprocess.run(sign_cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        raise UltraError("apksigner failed:\n" + proc.stdout[-2000:])


def normalize_apk_cert_sha256(value: str | None) -> str | None:
    """Pin SHA-256 of the APK signing X.509 certificate DER; not the keystore."""
    if not value:
        return None
    compact = "".join(ch for ch in value if ch not in ": \t")
    if len(compact) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in compact):
        raise UltraError("--apk-cert-sha256 requires exactly 32 bytes (64 hex digits)")
    return compact.lower()


def run_packer(packer: Path, source: Path, output: Path,
               apk_cert_sha256: str | None = None) -> None:
    if not packer.is_file():
        raise UltraError(f"packer not found: {packer}")
    command = [
        str(packer),
        "--parallax-ultra-lib",
        *([] if apk_cert_sha256 is None else ["--apk-cert-sha256", apk_cert_sha256]),
        "-o",
        str(output),
        str(source),
    ]
    clean_env = os.environ.copy()
    for name in ("PARALLAX", "UPX", "UPX_OPTIONS"):
        clean_env.pop(name, None)
    proc = subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=clean_env,
    )
    if proc.returncode != 0:
        raise UltraError("native packer failed:\n" + proc.stdout[-8000:])
    if not output.is_file() or output.stat().st_size <= 0:
        raise UltraError("native packer produced no output")


def detect_artifact_kind(path: Path, explicit_kind: str = "auto") -> str:
    if explicit_kind in ("so", "aar", "apk"):
        return explicit_kind
    suffix = path.suffix.lower()
    if suffix == ".aar":
        return "aar"
    if suffix == ".apk":
        return "apk"
    with path.open("rb") as f:
        magic = f.read(4)
    if magic == b"\x7fELF":
        return "so"
    if magic[:2] == b"PK":
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if any(n.startswith("lib/") and n.endswith(".so") for n in names) or "AndroidManifest.xml" in names and "classes.dex" in names:
                return "apk"
            return "aar"
    raise UltraError(
        f"cannot determine artifact type for {path.name}; pass --type so, --type aar, or --type apk"
    )


def _protect_single_so(
    source: Path,
    dest: Path,
    packer: Path,
    apk_cert_sha256: str | None,
    preserve_size: bool,
) -> dict:
    """Inspect, pack, optionally size-equalize, and re-inspect one ARM64 .so."""
    source_info = inspect_arm64_shared_elf(source)
    source_size = source.stat().st_size
    source_sha = sha256_file(source)

    run_packer(packer, source, dest, apk_cert_sha256)
    protected_info = inspect_arm64_shared_elf(dest, is_packed=True)

    if preserve_size:
        pad_to_size(dest, source_size)
        protected_info = inspect_arm64_shared_elf(dest, is_packed=True)

    protected_size = dest.stat().st_size
    protected_sha = sha256_file(dest)
    if protected_sha == source_sha:
        raise UltraError(f"protected output is byte-identical to input: {source.name}")

    return {
        "source_size": source_size,
        "source_sha256": source_sha,
        "source_elf": source_info,
        "protected_size": protected_size,
        "protected_sha256": protected_sha,
        "protected_elf": protected_info,
    }


def _build_protection_policy(apk_cert_sha256: str | None) -> dict:
    return {
        "pvm4_transport_layers": 4,
        "pvm4_lane_orders": 4,
        "per_file_program_id": True,
        "per_block_lane_tag": True,
        "standard_restore_command_exposed": False,
        "whole_payload_plaintext_disk_restore": False,
        "runtime_model": "block-local PVM4 decode then native decompression",
        "parallax_watchdog": True,
        "watchdog_interval_seconds": 1,
        "scope": "protected-library-only",
        "process_environment_scanning": False,
        "critical_import_target_prologue_scanning": True,
        "existing_startup_trampoline_policy": "accept slot-only baseline",
        "root_or_hook_framework_presence_is_failure": False,
        "dynamic_slot_baseline_guard": True,
        "dynamic_slot_scope": "relocations owned by protected library",
        "read_only_segment_integrity_guard": True,
        "url_string_memory_patch_detection": True,
        "tamper_response": "immediate exit_group(137) on confirmed tampering",
        "apk_signing_cert_sha256_pin": apk_cert_sha256,
        "apk_pin_policy": (
            "fail-closed startup direct APK signing block identity check"
            if apk_cert_sha256
            else "disabled"
        ),
    }


def _is_arm64_archive_so(entry_name: str, lib_root: str) -> bool:
    parts = Path(entry_name).parts
    return (
        len(parts) == 3
        and parts[0] == lib_root
        and parts[1] == "arm64-v8a"
        and parts[2].endswith(".so")
    )


def _run_r8_on_aar_classes(
    classes_jar_bytes: bytes,
    work_dir: Path,
    r8_jar: Path,
    proguard_rules: Path,
    android_jar: Path | None,
) -> bytes:
    """Optionally shrink/obfuscate an AAR's classes.jar with R8."""
    in_jar = work_dir / "classes_in.jar"
    out_jar = work_dir / "classes_out.jar"
    in_jar.write_bytes(classes_jar_bytes)

    cmd = [
        "java",
        "-cp",
        str(r8_jar),
        "com.android.tools.r8.R8",
        "--release",
        "--classfile",
        "--pg-conf",
        str(proguard_rules),
        "--output",
        str(out_jar),
    ]
    if android_jar is not None:
        cmd.extend(["--lib", str(android_jar)])
    cmd.append(str(in_jar))

    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0 or not out_jar.is_file():
        raise UltraError("R8 obfuscation failed:\n" + proc.stdout[-4000:])
    return out_jar.read_bytes()


def _protect_archive(
    source_archive: Path,
    temp_archive: Path,
    packer: Path,
    apk_cert_sha256: str | None,
    preserve_size: bool,
    abi_filter: str,
    kind: str,
    r8_jar: Path | None = None,
    proguard_rules: Path | None = None,
    android_jar: Path | None = None,
    skip_unpackable: bool = False,
) -> tuple[list[dict], list[str], bool]:
    """Repack an Android .aar or .apk archive, protecting all arm64-v8a/*.so entries."""
    lib_root = "jni" if kind == "aar" else "lib"
    protected_libs: list[dict] = []
    skipped_abis: set[str] = set()
    r8_applied = False

    with tempfile.TemporaryDirectory(prefix=f"parallax-{kind}-") as work_dir_str:
        work_dir = Path(work_dir_str)
        with zipfile.ZipFile(source_archive, "r") as zin, zipfile.ZipFile(
            temp_archive, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for info in zin.infolist():
                name = info.filename
                if name.startswith("/") or ".." in Path(name).parts:
                    raise UltraError(f"unsafe {kind.upper()} entry path: {name}")
                if kind == "apk" and name.startswith("META-INF/") and (
                    name.endswith(".SF") or name.endswith(".RSA") or name.endswith(".DSA") or name.endswith(".EC") or name == "META-INF/MANIFEST.MF"
                ):
                    # Modifying .so entries invalidates v1 signatures; drop stale META-INF sigs.
                    continue
                if info.is_dir():
                    zout.writestr(info, b"")
                    continue

                parts = Path(name).parts
                if len(parts) == 3 and parts[0] == lib_root and parts[2].endswith(".so") and parts[1] != "arm64-v8a":
                    skipped_abis.add(parts[1])
                    if abi_filter == "arm64-only":
                        continue
                    out_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    out_info.compress_type = info.compress_type
                    out_info.external_attr = info.external_attr
                    zout.writestr(out_info, zin.read(name))
                    continue

                if _is_arm64_archive_so(name, lib_root):
                    raw_so = zin.read(name)
                    if len(raw_so) > MAX_LIB_SIZE:
                        raise UltraError(f"{kind.upper()} entry exceeds 1 GiB limit: {name}")
                    src_so = work_dir / f"in_{len(protected_libs)}_{parts[2]}"
                    dst_so = work_dir / f"out_{len(protected_libs)}_{parts[2]}"
                    src_so.write_bytes(raw_so)
                    src_so.chmod(0o700)

                    try:
                        meta = _protect_single_so(
                            src_so, dst_so, packer, apk_cert_sha256, preserve_size
                        )
                        out_bytes = dst_so.read_bytes()
                        entry_record = {
                            "entry": name,
                            "status": "protected",
                            "input_size": meta["source_size"],
                            "input_sha256": meta["source_sha256"],
                            "output_size": meta["protected_size"],
                            "output_sha256": meta["protected_sha256"],
                            "same_size_as_input": meta["protected_size"] == meta["source_size"],
                        }
                    except UltraError as exc:
                        if not skip_unpackable or "CantPackException" not in str(exc):
                            raise
                        print(f"WARN: skipping unpackable {name}: {exc.args[0].splitlines()[-1]}")
                        out_bytes = raw_so
                        raw_sha = sha256_file(src_so)
                        entry_record = {
                            "entry": name,
                            "status": "skipped_unpackable",
                            "input_size": len(raw_so),
                            "input_sha256": raw_sha,
                            "output_size": len(raw_so),
                            "output_sha256": raw_sha,
                            "same_size_as_input": True,
                        }

                    out_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    out_info.compress_type = info.compress_type
                    out_info.external_attr = info.external_attr
                    zout.writestr(out_info, out_bytes)

                    protected_libs.append(entry_record)
                elif kind == "aar" and name == "classes.jar" and r8_jar is not None and proguard_rules is not None:
                    raw_jar = zin.read(name)
                    obf_jar = _run_r8_on_aar_classes(
                        raw_jar, work_dir, r8_jar, proguard_rules, android_jar
                    )
                    out_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    out_info.compress_type = info.compress_type
                    out_info.external_attr = info.external_attr
                    zout.writestr(out_info, obf_jar)
                    r8_applied = True
                else:
                    out_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
                    out_info.compress_type = info.compress_type
                    out_info.external_attr = info.external_attr
                    zout.writestr(out_info, zin.read(name))

            if not any(lib.get("status") == "protected" for lib in protected_libs):
                raise UltraError(f"{kind.upper()} had no packable {lib_root}/arm64-v8a/*.so libraries")
            return protected_libs, sorted(skipped_abis), r8_applied


def protect(args: argparse.Namespace) -> None:
    source = Path(args.input).resolve(strict=True)
    output = Path(args.output).absolute()
    packer = Path(args.packer).resolve(strict=True)
    apk_cert_sha256 = normalize_apk_cert_sha256(args.apk_cert_sha256)
    signing_key = None if args.unsigned_dev else Path(args.signing_key).resolve(strict=True)
    if signing_key is not None:
        ensure_private_key_file(signing_key)

    if output.exists() or output.is_symlink():
        raise UltraError("output already exists")
    if source == output:
        raise UltraError("input and output must differ")

    kind = detect_artifact_kind(source, getattr(args, "artifact_type", "auto"))
    apk_keystore = (
        Path(args.apk_keystore).resolve(strict=True)
        if getattr(args, "apk_keystore", None)
        else None
    )
    apk_ks_pass = getattr(args, "apk_ks_pass", None)
    apk_ks_alias = getattr(args, "apk_ks_alias", None)
    apk_key_pass = getattr(args, "apk_key_pass", None)
    if apk_keystore is not None and not apk_ks_pass:
        raise UltraError("--apk-keystore requires --apk-ks-pass")
    if getattr(args, "auto_pin_cert", False):
        if apk_keystore is None:
            raise UltraError("--auto-pin-cert requires --apk-keystore")
        if apk_cert_sha256 is not None:
            raise UltraError("use either --apk-cert-sha256 or --auto-pin-cert, not both")
        apk_cert_sha256 = extract_keystore_cert_sha256(
            apk_keystore, apk_ks_pass, apk_ks_alias
        )

    source_size = source.stat().st_size
    source_sha = sha256_file(source)
    packer_sha = sha256_file(packer)

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".pvm4.tmp", dir=output.parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        temp.unlink()
        if kind == "so":
            meta = _protect_single_so(
                source, temp, packer, apk_cert_sha256, args.preserve_size
            )
            protected_size = meta["protected_size"]
            protected_sha = meta["protected_sha256"]
            manifest = {
                "schema": SCHEMA,
                "profile": PROFILE,
                "artifact_type": "so",
                "created_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "input": {
                    "name": source.name,
                    "size": meta["source_size"],
                    "sha256": meta["source_sha256"],
                    "elf": meta["source_elf"],
                },
                "output": {
                    "name": output.name,
                    "size": protected_size,
                    "sha256": protected_sha,
                    "elf": meta["protected_elf"],
                    "same_size_as_input": protected_size == source_size,
                },
                "packer": {
                    "name": packer.name,
                    "sha256": packer_sha,
                },
                "protection": _build_protection_policy(apk_cert_sha256),
            }
        else:
            abi_filter = getattr(args, "aar_abi_policy", "keep-other")
            r8_jar = Path(args.r8_jar).resolve(strict=True) if getattr(args, "r8_jar", None) else None
            proguard_rules = (
                Path(args.proguard_rules).resolve(strict=True)
                if getattr(args, "proguard_rules", None)
                else None
            )
            android_jar = (
                Path(args.android_jar).resolve(strict=True)
                if getattr(args, "android_jar", None)
                else None
            )
            if (r8_jar is None) != (proguard_rules is None):
                raise UltraError("--r8-jar and --proguard-rules must be provided together")

            protected_libs, skipped_abis, r8_applied = _protect_archive(
                source,
                temp,
                packer,
                apk_cert_sha256,
                args.preserve_size,
                abi_filter,
                kind,
                r8_jar=r8_jar,
                proguard_rules=proguard_rules,
                android_jar=android_jar,
                skip_unpackable=getattr(args, "skip_unpackable", False),
            )
            apk_signed = False
            if kind == "apk" and apk_keystore is not None:
                align_and_sign_apk(
                    temp,
                    apk_keystore,
                    apk_ks_pass,
                    ks_alias=apk_ks_alias,
                    key_pass=apk_key_pass,
                )
                apk_signed = True
            protected_size = temp.stat().st_size
            protected_sha = sha256_file(temp)
            manifest = {
                "schema": SCHEMA,
                "profile": PROFILE,
                "artifact_type": kind,
                "created_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "input": {
                    "name": source.name,
                    "size": source_size,
                    "sha256": source_sha,
                },
                "output": {
                    "name": output.name,
                    "size": protected_size,
                    "sha256": protected_sha,
                    "abi_policy": abi_filter,
                    "protected_libraries": protected_libs,
                    "unpacked_non_arm64_abis": skipped_abis,
                    "requires_apk_re_sign": kind == "apk" and not apk_signed,
                    "apk_signed": apk_signed,
                    "r8_classes_obfuscated": r8_applied,
                },
                "packer": {
                    "name": packer.name,
                    "sha256": packer_sha,
                },
                "protection": _build_protection_policy(apk_cert_sha256),
            }
        manifest_bytes = (
            json.dumps(manifest, sort_keys=True, indent=2, separators=(",", ": "))
            + "\n"
        ).encode("utf-8")
        manifest_path = output.with_suffix(output.suffix + ".pvm.json")
        sig_path = output.with_suffix(output.suffix + ".pvm.sig")
        signature = sign_manifest(manifest_bytes, signing_key) if signing_key is not None else None

        # Publish metadata first and the protected artifact last. Consumers can
        # treat the artifact path as the transaction-complete marker.
        published = []
        try:
            write_new(manifest_path, manifest_bytes)
            published.append(manifest_path)
            if signature is not None:
                write_new(sig_path, signature)
                published.append(sig_path)
            publish_new_file(temp, output)
            published.append(output)
        except BaseException:
            for published_path in reversed(published):
                try:
                    published_path.unlink()
                except FileNotFoundError:
                    pass
            raise

        if signature is not None:
            print(f"Signed manifest: {sig_path}")
        else:
            print("WARNING: unsigned development mode; provenance is not authenticated")

        print(f"Protected: {output}")
        print(f"Type     : {kind}")
        print(f"Profile  : {PROFILE}")
        print(f"Input    : {source_size} bytes")
        print(f"Output   : {protected_size} bytes")
        print(f"SHA-256  : {protected_sha}")
        print(f"Manifest : {manifest_path}")
        if kind == "apk":
            if manifest["output"].get("apk_signed"):
                print("APK status: zipaligned and signed with apksigner")
            else:
                print("NOTE: repacked APK is unsigned; run zipalign and apksigner before installing.")
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def verify(args: argparse.Namespace) -> None:
    artifact = Path(args.artifact).resolve(strict=True)
    manifest_path = Path(args.manifest or (str(artifact) + ".pvm.json")).resolve(strict=True)
    manifest_bytes = manifest_path.read_bytes()
    if len(manifest_bytes) > 1024 * 1024:
        raise UltraError("manifest too large")
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict):
        raise UltraError("manifest root must be an object")
    if manifest.get("schema") != SCHEMA or manifest.get("profile") != PROFILE:
        raise UltraError("unsupported protection manifest")

    expected = manifest.get("output", {})
    if expected.get("size") != artifact.stat().st_size:
        raise UltraError("artifact size mismatch")
    if expected.get("sha256") != sha256_file(artifact):
        raise UltraError("artifact SHA-256 mismatch")

    artifact_type = manifest.get("artifact_type", "so")
    if artifact_type in ("aar", "apk"):
        with zipfile.ZipFile(artifact, "r") as zf:
            for lib in expected.get("protected_libraries", []):
                entry = lib["entry"]
                raw = zf.read(entry)
                if len(raw) != lib["output_size"]:
                    raise UltraError(f"{artifact_type.upper()} entry size mismatch: {entry}")
                if hashlib.sha256(raw).hexdigest() != lib["output_sha256"]:
                    raise UltraError(f"{artifact_type.upper()} entry SHA-256 mismatch: {entry}")
    else:
        inspect_arm64_shared_elf(artifact)

    if args.public_key:
        signature_path = Path(args.signature or (str(artifact) + ".pvm.sig")).resolve(strict=True)
        verify_manifest_signature(
            manifest_bytes, signature_path.read_bytes(), Path(args.public_key).resolve(strict=True)
        )
        print("Manifest signature: VALID")
    elif args.require_signature:
        raise UltraError("--require-signature needs --public-key")

    print(f"Artifact verified: {artifact}")
    print(f"Profile: {PROFILE}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="parallax-ultra")
    sub = parser.add_subparsers(dest="command", required=True)

    keys = sub.add_parser("keygen", help="create a new Ed25519 provenance keypair")
    keys.add_argument("directory")

    p = sub.add_parser("protect", help="protect an Android ARM64 .so, .aar, or .apk")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--packer", required=True, help="fresh CI-built ParallaxLibPacker binary")
    p.add_argument(
        "--type",
        dest="artifact_type",
        choices=("auto", "so", "aar", "apk"),
        default="auto",
        help="input artifact type (default: auto-detect .so, .aar, or .apk)",
    )
    p.add_argument(
        "--aar-abi-policy",
        choices=("keep-other", "arm64-only"),
        default="keep-other",
        help="for .aar/.apk inputs: keep non-arm64 ABIs untouched or strip to arm64-v8a only",
    )
    p.add_argument(
        "--skip-unpackable",
        action="store_true",
        help="for .aar/.apk inputs: keep unpackable .so entries (CantPackException) untouched instead of failing",
    )
    p.add_argument("--r8-jar", help="optional path to r8.jar to obfuscate .aar classes.jar")
    p.add_argument("--proguard-rules", help="ProGuard/R8 rules file used with --r8-jar")
    p.add_argument("--android-jar", help="optional Android platform android.jar for --r8-jar")
    p.add_argument("--apk-keystore", help="keystore path to align & sign repacked .apk")
    p.add_argument("--apk-ks-pass", help="keystore password for --apk-keystore")
    p.add_argument("--apk-ks-alias", help="optional key alias for --apk-keystore")
    p.add_argument("--apk-key-pass", help="optional key password for --apk-keystore")
    p.add_argument(
        "--auto-pin-cert",
        action="store_true",
        help="extract SHA-256 cert from --apk-keystore and enable --apk-cert-sha256 automatically",
    )
    p.add_argument("--signing-key", help="32-byte raw Ed25519 private key")
    p.add_argument("--apk-cert-sha256", help="opt-in APK signing X.509 DER certificate SHA-256 fingerprint")
    p.add_argument("--unsigned-dev", action="store_true", help="explicitly allow unsigned dev output")
    p.add_argument("--no-preserve-size", dest="preserve_size", action="store_false")
    p.set_defaults(preserve_size=True)

    v = sub.add_parser("verify", help="verify artifact, manifest and optional signature")
    v.add_argument("artifact")
    v.add_argument("--manifest")
    v.add_argument("--public-key")
    v.add_argument("--signature")
    v.add_argument("--require-signature", action="store_true")

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            keygen(Path(args.directory))
        elif args.command == "protect":
            if not args.unsigned_dev and not args.signing_key:
                raise UltraError("production protection requires --signing-key (or explicit --unsigned-dev)")
            protect(args)
        else:
            verify(args)
        return 0
    except (OSError, ValueError, UltraError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
