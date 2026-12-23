#!/usr/bin/env python3
import argparse
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib
import zipfile

sys.dont_write_bytecode = True
import client_notices

ROOT = Path(__file__).resolve().parent.parent


def detect_target() -> str:
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    for line in out.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    raise SystemExit("failed to detect rustc host target")


def windows_short_path(path):
    import ctypes

    get_short_path = ctypes.windll.kernel32.GetShortPathNameW
    size = get_short_path(str(path), None, 0)
    if not size:
        raise ctypes.WinError()
    buffer = ctypes.create_unicode_buffer(size)
    if not 0 < get_short_path(str(path), buffer, size) < size:
        raise ctypes.WinError()
    return Path(buffer.value)


def check_public_file(data, paths):
    normalized = data.replace(b"\\", b"/").lower()
    if any(path.as_posix().lower().encode() + b"/" in normalized for path in paths):
        raise SystemExit("Review the client files for local build paths.")
    for marker in (b"/users/", b"/volumes/", b"/home/", b"/__w/", b"recall-team-server",
                   b"crates/recall-team/", b"crates/team-proto/", b".pdb"):
        if marker in normalized:
            raise SystemExit(f"Review the client files for {marker!r}.")
    if re.search(rb"[a-z]:/(?:a|actions-runner)/|-----begin [a-z0-9 ]*private key", normalized):
        raise SystemExit("Review the client files for Windows build paths or private keys.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=None)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "target" / "dist")
    parser.add_argument("--target", default=None)
    args = parser.parse_args()

    host_target = detect_target()
    target = args.target or host_target
    cross = target != host_target
    if cross and not (host_target.endswith("-apple-darwin") and target.endswith("-apple-darwin")):
        raise SystemExit(f"Unsupported cross-compilation from {host_target} to {target}.")
    args.out_dir = args.out_dir.resolve()
    if args.binary:
        args.binary = args.binary.resolve()
    os.chdir(ROOT)
    package = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = package["workspace"]["package"]["version"]
    notices = client_notices.generate(target, version)
    license_text = (ROOT / "distribution/LICENSE.txt").read_bytes()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    notice_path = args.out_dir.resolve() / f"THIRD-PARTY-NOTICES-{target}.txt"
    notice_path.write_bytes(notices)
    exe = "recall-team.exe" if sys.platform == "win32" else "recall-team"
    binary = args.binary
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    paths = [ROOT, cargo_home, Path.home()]
    if sys.platform == "win32":
        paths += [windows_short_path(path) for path in paths]
    if binary is None:
        flags = [f"--remap-path-prefix={path}=." for path in reversed(paths)]
        for crate in ("recall-team", "team-proto"):
            for source in sorted((Path("crates") / crate / "src").rglob("*.rs")):
                flags.append(f"--remap-path-prefix={source}=client{len(flags)}")
        if sys.platform == "win32":
            flags.extend(["-C", "link-arg=/DEBUG:NONE"])
        env = dict(os.environ, TEAM_NOTICES=str(notice_path),
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
                   CARGO_PROFILE_RELEASE_STRIP="symbols")
        if sys.platform == "win32":
            env["CC"] = "clang-cl"
            prefixes = sorted({prefix for path in paths for prefix in (str(path), path.as_posix())})
            env["CFLAGS"] = " ".join(f"/clang:-ffile-prefix-map={path}=." for path in prefixes)
        else:
            env["CFLAGS"] = " ".join(f"-ffile-prefix-map={path}=." for path in paths)
        cmd = ["cargo", "rustc", "--release", "--locked", "-p", "recall-team"]
        if cross:
            cmd.extend(["--target", target])
        cmd.extend(["--target-dir", "target", "--", "--cfg", "team_distribution"])
        subprocess.run(cmd, env=env, check=True)
        binary = ROOT / "target" / (target if cross else ".") / "release" / exe
    binary = binary.resolve()
    if not binary.is_file():
        raise SystemExit(f"binary not found: {binary}")
    payload = binary.read_bytes()
    for data in (payload, license_text, notices):
        check_public_file(data, paths)
    for name in ("README.md", "RELEASE-NOTES.md"):
        check_public_file((ROOT / "distribution" / name).read_bytes(), paths)
    if cross:
        expected_arch = "arm64" if target.startswith("aarch64-") else "x86_64"
        archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
        if archs != [expected_arch]:
            raise SystemExit(f"Expected Mach-O arch {expected_arch}, got {archs}.")
        if license_text not in payload or notices not in payload:
            raise SystemExit("The embedded client license or notices are missing from the cross-compiled build.")
    else:
        if subprocess.check_output([str(binary), "license"]) != license_text + b"\n" + notices:
            raise SystemExit("The embedded client license or notices differ from this build.")

        manifest = json.loads(
            subprocess.check_output([str(binary), "--recall-extension-manifest"], text=True)
        )
        if (
            manifest.get("name") != "team"
            or manifest.get("version") != version
            or manifest.get("protocol") != 2
            or manifest.get("service_version") != 1
            or manifest.get("min_recall") != "1.2.0"
        ):
            raise SystemExit("The Team manifest does not match the client release.")
    files = {exe: payload, "LICENSE.txt": license_text, "THIRD-PARTY-NOTICES.txt": notices}
    stem = f"recall-team-v{version}-{target}"
    if target.endswith("windows-msvc"):
        archive = args.out_dir / f"{stem}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in files.items():
                zf.writestr(name, data)
        with zipfile.ZipFile(archive) as zf:
            actual = [(name, zf.read(name)) for name in zf.namelist()]
    else:
        archive = args.out_dir / f"{stem}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == exe else 0o644
                tf.addfile(info, io.BytesIO(data))
        with tarfile.open(archive, "r:gz") as tf:
            actual = [(member.name, tf.extractfile(member).read()) for member in tf]
    if actual != list(files.items()):
        raise SystemExit(f"Unexpected client archive contents in {archive}.")

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sha_file = Path(f"{archive}.sha256")
    sha_file.write_text(f"{digest}  {archive.name}\n", encoding="utf-8", newline="\n")
    print(
        json.dumps(
            {
                "archive": str(archive),
                "sha256": digest,
                "sha256_file": str(sha_file),
                "version": version,
                "target": target,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
