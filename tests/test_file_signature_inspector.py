import tempfile
import unittest
from pathlib import Path

from file_signature_inspector import inspect_bytes, inspect_file


class SignatureTests(unittest.TestCase):
    def test_png_match(self):
        result = inspect_bytes("image.png", b"\x89PNG\r\n\x1a\nrest")
        self.assertEqual((result["detected"], result["status"]), ("PNG image", "match"))

    def test_extension_mismatch(self):
        result = inspect_bytes("image.jpg", b"%PDF-1.7")
        self.assertEqual((result["detected"], result["status"]), ("PDF document", "mismatch"))

    def test_extension_is_case_insensitive(self):
        self.assertEqual(inspect_bytes("A.PDF", b"%PDF-")["status"], "match")

    def test_zip_container_extensions(self):
        self.assertEqual(inspect_bytes("book.xlsx", b"PK\x03\x04")["status"], "match")

    def test_empty_zip_signature(self):
        self.assertEqual(inspect_bytes("empty.zip", b"PK\x05\x06" + bytes(18))["status"], "match")
        self.assertEqual(inspect_bytes("empty.txt", b"PK\x05\x06" + bytes(18))["status"], "mismatch")

    def test_gzip(self):
        self.assertEqual(inspect_bytes("archive.gz", b"\x1f\x8bdata")["detected"], "Gzip archive")

    def test_sqlite(self):
        self.assertEqual(inspect_bytes("data.db", b"SQLite format 3\x00")["status"], "match")

    def test_riff_webp(self):
        result = inspect_bytes("image.webp", b"RIFFxxxxWEBPmore")
        self.assertEqual((result["detected"], result["status"]), ("WebP image", "match"))

    def test_unknown_signature(self):
        self.assertEqual(inspect_bytes("data.bin", b"random")["status"], "unknown")

    def test_missing_extension(self):
        self.assertEqual(inspect_bytes("file", b"MZ\x00")["status"], "unknown_extension")

    def test_only_prefix_is_read(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.png"
            path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 1000)
            result = inspect_file(path)
            self.assertEqual(result["bytesRead"], 16)


if __name__ == "__main__":
    unittest.main()
