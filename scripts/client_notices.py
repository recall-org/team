from collections import defaultdict
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
KNOWN_LICENSES = {
    "0BSD", "Apache-2.0", "BSD-3-Clause", "CDLA-Permissive-2.0", "ISC",
    "MIT", "MIT-0", "Unicode-3.0", "Unlicense", "Zlib",
}


class RustCopyright(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            url = dict(attrs).get("href", "")
            if url.startswith("http"):
                self.parts.append(f" {url} ")


def rust_notices():
    docs = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    docs = docs / "share/doc/rust"
    parser = RustCopyright()
    parser.feed((docs / "COPYRIGHT-library.html").read_text(encoding="utf-8"))
    parser.close()
    yield "".join(parser.parts)
    for name in ("MIT", "Apache-2.0"):
        yield (docs / "licenses" / f"{name}.txt").read_text(encoding="utf-8")


def dependencies(target):
    metadata = subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", target
    ])
    packages = {
        (p["name"], p["version"]): p for p in json.loads(metadata)["packages"]
    }
    tree = subprocess.check_output([
        "cargo", "tree", "--locked", "--target", target, "-p", "recall-team",
        "--edges", "normal", "--prefix", "none", "--no-dedupe",
    ], text=True)
    for line in sorted(set(tree.splitlines())):
        name, version, *_ = line.split()
        if name in ("recall-team", "team-proto"):
            continue
        package = packages[name, version.removeprefix("v")]
        expression = package["license"] or ""
        identifiers = set(re.findall(r"[A-Za-z0-9.+-]+", expression)) - {"AND", "OR"}
        if package["source"] != CRATES_IO or not identifiers:
            raise SystemExit(f"Review the source and license of {name}.")
        if not (name == "option-ext" and expression == "MPL-2.0") and identifiers - KNOWN_LICENSES:
            raise SystemExit(f"Review the license and notices of {name}.")
        yield package


def license_files(directory):
    for path in sorted(directory.iterdir()):
        if path.name.upper().replace("-", "_").startswith(("LICENSE", "NOTICE", "COPYING", "UNLICENSE", "THIRD_PARTY")):
            yield path


def generate(target, version):
    rust = subprocess.check_output(["rustc", "--version"], text=True).strip()
    lines = [f"Recall Team {version} third-party notices for {target}", "",
             "Client dependencies, including procedural macros", ""]
    texts = defaultdict(list)
    for package in dependencies(target):
        name, release = package["name"], package["version"]
        label = f"{name} {release}"
        directory = Path(package["manifest_path"]).parent
        files = list(license_files(directory))
        if not files:
            raise SystemExit(f"Missing license for {label}.")
        lines.append(f"{label}  {package['license']}")
        if name == "option-ext":
            lines.append("Unmodified source under MPL-2.0, available free of charge at")
            lines.append(f"https://crates.io/api/v1/crates/{name}/{release}/download")
        if name == "aws-lc-sys":
            lines.append("Includes AWS-LC and its third-party components.")
            files.extend([directory / "aws-lc/LICENSE", directory / "aws-lc/third_party/fiat/LICENSE"])
        if name == "libsqlite3-sys":
            source = (directory / "sqlite3/sqlite3.c").read_text(encoding="utf-8")
            sqlite = re.search(r'#define SQLITE_VERSION\s+"([^"]+)"', source)[1]
            lines.append(f"Includes SQLite {sqlite} (public domain). https://sqlite.org/copyright.html")
        for path in files:
            text = path.read_text(encoding="utf-8").strip()
            if not text:
                raise SystemExit(f"Empty notice for {label}.")
            texts[text].append(f"{label} / {path.relative_to(directory).as_posix()}")
    for text, names in texts.items():
        lines.extend(["", *names, "", text])
    lines.extend(["", f"Rust standard library ({rust})", *rust_notices(), ""])
    return "\n".join(lines).encode()
