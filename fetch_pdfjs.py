"""Download PDF.js, which the built-in reader needs, into static/pdfjs.

The Docker build runs this. For local development, run it once:
python fetch_pdfjs.py

To upgrade, change VERSION and INTEGRITY. The new integrity value is printed by:
npm view pdfjs-dist@<version> dist.integrity
"""
import base64
import hashlib
import io
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

VERSION = "6.5.438"
INTEGRITY = (
    "sha512-vg8Pw1x+AFKy4AMDvhuWl5cOYV8d698UoEANoFFhc79hqXDnZQqnOXoxw3HG907WHOg1JYOvLhP756boddFxpA=="
)
URL = f"https://registry.npmjs.org/pdfjs-dist/-/pdfjs-dist-{VERSION}.tgz"
TARGET = Path(__file__).resolve().parent / "static" / "pdfjs"

# Path in the package (a file, or a folder ending in "/") -> path in TARGET.
# The legacy build supports older browsers.
WANTED = {
    "LICENSE": "LICENSE",
    "legacy/build/pdf.min.mjs": "build/pdf.min.mjs",
    "legacy/build/pdf.worker.min.mjs": "build/pdf.worker.min.mjs",
    "legacy/web/pdf_viewer.mjs": "web/pdf_viewer.mjs",
    "legacy/web/pdf_viewer.css": "web/pdf_viewer.css",
    "legacy/web/images/": "web/images/",
    "cmaps/": "cmaps/",
    "standard_fonts/": "standard_fonts/",
    "wasm/": "wasm/",
    "iccs/": "iccs/",
}


def destination(name):
    """Where a package file goes inside TARGET, or None if it isn't needed."""
    # The scripting sandbox is left out: JavaScript inside PDFs is never run.
    if "quickjs" in name.lower() or ".." in name.split("/"):
        return None
    for source, target in WANTED.items():
        if name == source or (source.endswith("/") and name.startswith(source)):
            return target + name[len(source):]
    return None


def main():
    version_file = TARGET / "VERSION"
    if version_file.exists() and version_file.read_text().split()[:2] == ["pdfjs-dist", VERSION]:
        print(f"PDF.js {VERSION} is already in {TARGET}")
        return

    print(f"Downloading {URL}")
    with urllib.request.urlopen(URL, timeout=60) as response:
        package = response.read()
    digest = "sha512-" + base64.b64encode(hashlib.sha512(package).digest()).decode()
    if digest != INTEGRITY:
        raise SystemExit(f"PDF.js download does not match INTEGRITY, got {digest}")

    TARGET.parent.mkdir(exist_ok=True)
    # Unpack next to the target, so a failure never leaves half a copy there.
    with tempfile.TemporaryDirectory(dir=TARGET.parent, prefix=".pdfjs-") as staging:
        unpacked = Path(staging) / "pdfjs"
        with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as tar:
            for member in tar:
                target = destination(member.name.removeprefix("package/"))
                if member.isfile() and target:
                    path = unpacked / target
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(tar.extractfile(member).read())
        for target in WANTED.values():
            if not (unpacked / target).exists():
                raise SystemExit(f"PDF.js {VERSION} has no {target}")
        (unpacked / "VERSION").write_text(f"pdfjs-dist {VERSION} (legacy build), from {URL}\n")
        if TARGET.exists():
            shutil.rmtree(TARGET)
        unpacked.rename(TARGET)
    print(f"PDF.js {VERSION} is ready in {TARGET}")


if __name__ == "__main__":
    main()
