"""Identify common file formats from their leading bytes."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_SIGNATURES: tuple[tuple[bytes, str, tuple[str, ...]], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image", (".png",)),
    (b"\xff\xd8\xff", "JPEG image", (".jpg", ".jpeg", ".jpe")),
    (b"GIF87a", "GIF image", (".gif",)),
    (b"GIF89a", "GIF image", (".gif",)),
    (b"%PDF-", "PDF document", (".pdf",)),
    (b"PK\x03\x04", "ZIP archive", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk")),
    (b"PK\x05\x06", "ZIP archive", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk")),
    (b"\x1f\x8b", "Gzip archive", (".gz", ".tgz")),
    (b"BZh", "Bzip2 archive", (".bz2",)),
    (b"\xfd7zXZ\x00", "XZ archive", (".xz",)),
    (b"SQLite format 3\x00", "SQLite database", (".db", ".sqlite", ".sqlite3")),
    (b"\x7fELF", "ELF executable", (".elf", "")),
    (b"MZ", "DOS/Windows executable", (".exe", ".dll", ".sys")),
)


def inspect_bytes(name: str, data: bytes) -> dict[str, object]:
    extension = Path(name).suffix.lower()
    match = next(((label, extensions) for signature, label, extensions in _SIGNATURES if data.startswith(signature)), None)
    if match:
        detected, expected = match
        status = "match" if extension in expected else ("mismatch" if extension else "unknown_extension")
    elif data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] in (b"WAVE", b"WEBP", b"AVI "):
        detected = {b"WAVE": "WAVE audio", b"WEBP": "WebP image", b"AVI ": "AVI video"}[data[8:12]]
        expected = {"WAVE": (".wav",), "WEBP": (".webp",), "AVI ": (".avi",)}[data[8:12].decode("ascii")]
        status = "match" if extension in expected else ("mismatch" if extension else "unknown_extension")
    else:
        detected, expected, status = "Unknown", (), "unknown"
    return {
        "file": name,
        "extension": extension,
        "detected": detected,
        "expectedExtensions": list(expected),
        "status": status,
        "bytesRead": len(data),
    }


def inspect_file(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        prefix = stream.read(16)
    return inspect_bytes(path.name, prefix)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Identify common formats from file signatures and compare extensions.")
    parser.add_argument("files", nargs="+", type=Path, help="files to inspect (only the first 16 bytes are read)")
    args = parser.parse_args(argv)
    results = []
    try:
        for path in args.files:
            results.append(inspect_file(path))
    except OSError as exc:
        print(f"file-signature-inspector: {exc}", file=sys.stderr)
        return 2
    json.dump(results, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 1 if any(item["status"] == "mismatch" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
