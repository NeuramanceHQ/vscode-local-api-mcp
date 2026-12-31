import hashlib
import json
import struct
import xml.sax.saxutils as saxutils
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXED_DATE_TIME = (2026, 12, 30, 0, 0, 0)
EXPECTED_WASM_SHA256 = "14186ba43f1b4435ed0a6bddefbec49583ca457344fedf8a34396a9102460ddc"
EXPECTED_ENTITLEMENT_SHA256 = "b6c9bbe592b72717f6af3b2689e7c597d223d57954fa75891f6e8b8dee4050e9"

PACKAGE_FILES = (
    "package.json",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "icon.png",
    "src/client.js",
    "src/entitlement.js",
    "src/extension.js",
    "src/formatter.js",
    "src/http_parser.js",
    "src/pro_regression.js",
    "src/wasm_kernel.js",
    "wasm/entitlement_kernel.wasm",
    "wasm/local_api_policy_kernel.wasm",
)


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    body = chunk_type + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def write_icon_png(path: Path, size: int = 128) -> None:
    rows = bytearray()
    cx = size / 2.0
    cy = size / 2.0
    for y in range(size):
        rows.append(0)
        for x in range(size):
            dx = x - cx
            dy = y - cy
            dist = (dx * dx + dy * dy) ** 0.5
            on_ring = 47.0 <= dist <= 53.0
            in_circle = dist < 47.0
            bolt_upper = 24 <= y <= 66 and (58 - (y - 24) * 0.42) <= x <= (74 - (y - 24) * 0.25)
            bolt_lower = 56 <= y <= 102 and (54 + (y - 56) * 0.08) <= x <= (76 - (y - 56) * 0.35)
            in_bolt = bolt_upper or bolt_lower
            if in_bolt:
                r, g, b, a = 250, 204, 21, 255
            elif on_ring:
                r, g, b, a = 56, 189, 248, 255
            elif in_circle:
                r, g, b, a = 18, 29, 52, 255
            else:
                r, g, b, a = 9, 14, 26, 255
            rows.extend((r, g, b, a))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=9)
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    path.write_bytes(png)


def build_content_types_xml() -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension=".json" ContentType="application/json"/>\n'
        '  <Default Extension=".js" ContentType="application/javascript"/>\n'
        '  <Default Extension=".wasm" ContentType="application/wasm"/>\n'
        '  <Default Extension=".md" ContentType="text/markdown"/>\n'
        '  <Default Extension=".png" ContentType="image/png"/>\n'
        '  <Default Extension=".vsixmanifest" ContentType="text/xml"/>\n'
        '  <Override PartName="/extension/LICENSE" ContentType="text/plain"/>\n'
        '</Types>\n'
    ).encode("utf-8")


def build_vsix_manifest(pkg: dict) -> bytes:
    esc = saxutils.escape
    publisher = esc(pkg["publisher"])
    name = esc(pkg["name"])
    version = esc(pkg["version"])
    display_name = esc(pkg["displayName"])
    description = esc(pkg["description"])
    categories = esc(",".join(pkg.get("categories", [])))
    tags = esc(",".join(pkg.get("keywords", [])))
    engine = esc(pkg["engines"]["vscode"])
    repo_url = esc(pkg["repository"]["url"])
    homepage = esc(pkg["homepage"])
    bugs_url = esc(pkg["bugs"]["url"])

    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">\n'
        '  <Metadata>\n'
        f'    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}"/>\n'
        f'    <DisplayName>{display_name}</DisplayName>\n'
        f'    <Description xml:space="preserve">{description}</Description>\n'
        f'    <Tags>{tags}</Tags>\n'
        f'    <Categories>{categories}</Categories>\n'
        '    <GalleryFlags>Public</GalleryFlags>\n'
        '    <Properties>\n'
        f'      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}"/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value=""/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value=""/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="{repo_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="{homepage}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="{repo_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="{bugs_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Learn" Value="{homepage}"/>\n'
        '    </Properties>\n'
        '    <License>extension/LICENSE</License>\n'
        '    <Icon>extension/icon.png</Icon>\n'
        '  </Metadata>\n'
        '  <Installation>\n'
        '    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>\n'
        '  </Installation>\n'
        '  <Dependencies/>\n'
        '  <Assets>\n'
        '    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/icon.png" Addressable="true"/>\n'
        '  </Assets>\n'
        '</PackageManifest>\n'
    ).encode("utf-8")


def add_deterministic_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> None:
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    if pkg.get("dependencies") or pkg.get("devDependencies"):
        raise SystemExit("Expected zero npm dependencies in package.json")

    wasm_path = ROOT / "wasm" / "local_api_policy_kernel.wasm"
    wasm_sha = hashlib.sha256(wasm_path.read_bytes()).hexdigest()
    if wasm_sha != EXPECTED_WASM_SHA256:
        raise SystemExit(f"Wasm64 SHA-256 mismatch: {wasm_sha} != {EXPECTED_WASM_SHA256}")

    ent_path = ROOT / "wasm" / "entitlement_kernel.wasm"
    ent_sha = hashlib.sha256(ent_path.read_bytes()).hexdigest()
    if ent_sha != EXPECTED_ENTITLEMENT_SHA256:
        raise SystemExit(f"Entitlement Wasm64 SHA-256 mismatch: {ent_sha} != {EXPECTED_ENTITLEMENT_SHA256}")

    write_icon_png(ROOT / "icon.png")

    entries = [
        ("[Content_Types].xml", build_content_types_xml()),
        ("extension.vsixmanifest", build_vsix_manifest(pkg)),
    ]
    for rel in sorted(PACKAGE_FILES):
        src = ROOT / rel
        if not src.is_file():
            raise SystemExit(f"Missing required package file: {src}")
        entries.append((f"extension/{rel}", src.read_bytes()))

    out_path = ROOT / f"{pkg['name']}-{pkg['version']}.vsix"
    with zipfile.ZipFile(out_path, "w") as zf:
        for arcname, data in entries:
            add_deterministic_entry(zf, arcname, data)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(json.dumps({
        "vsix_path": str(out_path),
        "bytes": out_path.stat().st_size,
        "sha256": digest,
        "wasm_sha256": wasm_sha,
        "entitlement_wasm_sha256": ent_sha,
        "entry_count": len(entries),
        "entries": [name for name, _ in entries]
    }, indent=2))


if __name__ == "__main__":
    main()
