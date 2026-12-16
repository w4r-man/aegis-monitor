"""Zero-dependency PNG icon generator and Chrome/Firefox MV3 extension packager."""

from __future__ import annotations

import argparse
import json
import math
import struct
import zipfile
import zlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXTENSION_DIR = PROJECT_ROOT / "extension"
ICONS_DIR = EXTENSION_DIR / "icons"
DEFAULT_DIST_DIR = PROJECT_ROOT / "dist"

ICON_SIZES: tuple[int, ...] = (16, 48, 128)

RUNTIME_EXTENSION_FILES: tuple[str, ...] = (
    "analyzer.js",
    "background.js",
    "popup.html",
    "popup.css",
    "popup.js",
    "icons/icon16.png",
    "icons/icon48.png",
    "icons/icon128.png",
)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _dist_to_segment(
    px: float,
    py: float,
    ax: float,
    ay: float,
    bx: float,
    by: float,
) -> float:
    dx = bx - ax
    dy = by - ay
    length_sq = dx * dx + dy * dy
    if length_sq <= 1e-9:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_sq))
    proj_x = ax + t * dx
    proj_y = ay + t * dy
    return math.hypot(px - proj_x, py - proj_y)


def _sample_shield_pixel(nx: float, ny: float) -> tuple[int, int, int, int]:
    """Sample normalized [0, 1] icon coordinate and return RGBA bytes."""
    # Rounded square container
    margin = 0.04
    radius = 0.20
    cx = min(max(nx, margin + radius), 1.0 - margin - radius)
    cy = min(max(ny, margin + radius), 1.0 - margin - radius)
    in_inner_box = (margin + radius <= nx <= 1.0 - margin - radius) or (
        margin + radius <= ny <= 1.0 - margin - radius
    )
    in_bounds = margin <= nx <= 1.0 - margin and margin <= ny <= 1.0 - margin
    corner_dist = math.hypot(nx - cx, ny - cy)

    if not in_bounds or (not in_inner_box and corner_dist > radius):
        return (0, 0, 0, 0)

    # Border distance for subtle 1px zinc border (#27272a)
    edge_dist = min(
        nx - margin,
        1.0 - margin - nx,
        ny - margin,
        1.0 - margin - ny,
    )
    if not in_inner_box:
        edge_dist = radius - corner_dist

    # Geometric shield outline segments
    shield_pts = [
        (0.50, 0.17),
        (0.78, 0.29),
        (0.78, 0.52),
        (0.68, 0.71),
        (0.50, 0.84),
        (0.32, 0.71),
        (0.22, 0.52),
        (0.22, 0.29),
        (0.50, 0.17),
    ]
    min_shield_dist = min(
        _dist_to_segment(nx, ny, shield_pts[i][0], shield_pts[i][1], shield_pts[i + 1][0], shield_pts[i + 1][1])
        for i in range(len(shield_pts) - 1)
    )

    # Inner checkmark (#10b981 emerald)
    check_d1 = _dist_to_segment(nx, ny, 0.38, 0.51, 0.47, 0.60)
    check_d2 = _dist_to_segment(nx, ny, 0.47, 0.60, 0.64, 0.41)
    min_check_dist = min(check_d1, check_d2)

    if min_check_dist <= 0.045:
        return (16, 185, 129, 255)  # #10b981 emerald signal
    if min_shield_dist <= 0.042:
        return (250, 250, 250, 255)  # #fafafa crisp white shield
    if edge_dist <= 0.04:
        return (39, 39, 42, 255)  # #27272a hairline border
    return (9, 9, 11, 255)  # #09090b carbon canvas


def render_shield_png(size: int) -> bytes:
    """Render an anti-aliased RGBA PNG icon of `size x size` pixels using stdlib only."""
    samples = 2
    raw_rows = bytearray()

    for y in range(size):
        raw_rows.append(0)  # Filter type 0 (None)
        for x in range(size):
            r_acc = g_acc = b_acc = a_acc = 0
            for sy in range(samples):
                for sx in range(samples):
                    nx = (x + (sx + 0.5) / samples) / size
                    ny = (y + (sy + 0.5) / samples) / size
                    r, g, b, a = _sample_shield_pixel(nx, ny)
                    r_acc += r
                    g_acc += g
                    b_acc += b
                    a_acc += a
            total = samples * samples
            raw_rows.extend(
                (
                    r_acc // total,
                    g_acc // total,
                    b_acc // total,
                    a_acc // total,
                )
            )

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def ensure_extension_icons(force: bool = False) -> list[Path]:
    """Generate 16x16, 48x48, and 128x128 PNG icons in extension/icons/."""
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []
    for size in ICON_SIZES:
        icon_path = ICONS_DIR / f"icon{size}.png"
        if force or not icon_path.is_file():
            icon_path.write_bytes(render_shield_png(size))
        generated.append(icon_path)
    return generated


def _validate_manifest(manifest_path: Path) -> dict:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if data.get("manifest_version") != 3:
        raise ValueError(f"{manifest_path.name} must specify manifest_version = 3.")
    if not data.get("version"):
        raise ValueError(f"{manifest_path.name} is missing 'version'.")
    return data


def build_packages(output_dir: Path | None = None) -> dict[str, Path]:
    """Package Chrome and Firefox Manifest V3 zip archives into output_dir."""
    ensure_extension_icons(force=False)

    chrome_manifest_path = EXTENSION_DIR / "manifest.json"
    firefox_manifest_path = EXTENSION_DIR / "manifest.firefox.json"

    chrome_meta = _validate_manifest(chrome_manifest_path)
    firefox_meta = _validate_manifest(firefox_manifest_path)

    version = chrome_meta["version"]
    if firefox_meta["version"] != version:
        raise ValueError(
            f"Version mismatch between manifest.json ({version}) and "
            f"manifest.firefox.json ({firefox_meta['version']})."
        )

    for rel_path in RUNTIME_EXTENSION_FILES:
        full = EXTENSION_DIR / rel_path
        if not full.is_file():
            raise FileNotFoundError(f"Missing required extension file: {full}")

    dist_dir = output_dir or DEFAULT_DIST_DIR
    dist_dir.mkdir(parents=True, exist_ok=True)

    chrome_zip_path = dist_dir / f"aegis-monitor-extension-v{version}-chrome.zip"
    firefox_zip_path = dist_dir / f"aegis-monitor-extension-v{version}-firefox.zip"

    with zipfile.ZipFile(chrome_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(chrome_manifest_path, arcname="manifest.json")
        for rel_path in RUNTIME_EXTENSION_FILES:
            zf.write(EXTENSION_DIR / rel_path, arcname=rel_path)

    with zipfile.ZipFile(firefox_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(firefox_manifest_path, arcname="manifest.json")
        for rel_path in RUNTIME_EXTENSION_FILES:
            zf.write(EXTENSION_DIR / rel_path, arcname=rel_path)

    return {
        "chrome": chrome_zip_path,
        "firefox": firefox_zip_path,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build Chrome and Firefox MV3 packages for Aegis Monitor Companion."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_DIST_DIR,
        help="Output directory for release zip files (default: dist/).",
    )
    parser.add_argument(
        "--regenerate-icons",
        action="store_true",
        help="Force regeneration of extension/icons/icon{16,48,128}.png.",
    )
    args = parser.parse_args()

    if args.regenerate_icons:
        ensure_extension_icons(force=True)

    archives = build_packages(output_dir=args.out_dir)
    print(f"[+] Built Chrome package:  {archives['chrome']}")
    print(f"[+] Built Firefox package: {archives['firefox']}")


if __name__ == "__main__":
    main()
