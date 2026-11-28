# File Signature Inspector

Identify common file formats from their leading bytes and compare the detected type with the filename extension. The inspector reads only the first 16 bytes of each file and emits JSON. It is offline and read-only.

## Requirements

- Python 3.11 or later
- No dependencies or network access

## Usage

```powershell
py file_signature_inspector.py image.png archive.zip
```

Exit code is `1` when a known signature conflicts with the extension, `2` for an unreadable file, and `0` otherwise. Unknown formats are reported as `Unknown`. ZIP-based office and Java package extensions are treated as compatible ZIP containers; the tool does not inspect archive contents to distinguish them.

## Tests

```powershell
py -3.12 -m unittest discover -s tests -v
py -3.11 -m unittest discover -s tests -v
```
