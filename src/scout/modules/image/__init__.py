"""Image forensics module (FR-50..FR-55): magic bytes, EXIF/GPS/XMP, hashes + pHash, metadata strip."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from pathlib import Path
from typing import Any

import exifread
from PIL import Image

from scout.core.models import ModuleResult, ModuleStatus
from scout.core.security import sanitize_path
from scout.sdk.base import BaseModule, Context

_MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"BM", "image/bmp"),
    (b"II*\x00", "image/tiff"),
    (b"MM\x00*", "image/tiff"),
    (b"\x00\x00\x01\x00", "image/x-icon"),
]

_XMP_RE = re.compile(rb"<x:xmpmeta.*?</x:xmpmeta>", re.DOTALL | re.IGNORECASE)


def detect_magic_mime(header: bytes) -> str:
    """Detect file MIME type strictly from magic bytes (FR-52)."""
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if len(header) >= 12 and header[4:8] == b"ftyp":
        brand = header[8:12]
        if brand in {b"heic", b"heix", b"mif1", b"msf1"}:
            return "image/heic"
        if brand in {b"avif", b"avis"}:
            return "image/avif"
    for sig, mime in _MAGIC_SIGNATURES:
        if header.startswith(sig):
            return mime
    return "application/octet-stream"


def compute_phash(img: Image.Image, hash_size: int = 8) -> str:
    """Compute a 64-bit perceptual difference hash (dHash/pHash) using Pillow."""
    gray = img.convert("L").resize((hash_size + 1, hash_size), Image.Resampling.LANCZOS)
    get_data = getattr(gray, "get_flattened_data", gray.getdata)
    pixels = list(get_data())
    bits: list[str] = []
    for row in range(hash_size):
        offset = row * (hash_size + 1)
        for col in range(hash_size):
            bits.append("1" if pixels[offset + col] > pixels[offset + col + 1] else "0")
    return f"{int(''.join(bits), 2):0{hash_size * hash_size // 4}x}"


def _dms_to_decimal(values: Any, ref: str) -> float | None:
    try:
        d = float(values[0].num) / float(values[0].den)
        m = float(values[1].num) / float(values[1].den)
        s = float(values[2].num) / float(values[2].den)
        dd = d + m / 60.0 + s / 3600.0
        if ref.upper() in {"S", "W"}:
            dd = -dd
        return round(dd, 6)
    except Exception:
        return None


def strip_image_metadata(src: Path, dest: Path | None = None) -> Path:
    """Write a sanitized copy of the image with EXIF/XMP/IPTC metadata removed (FR-55)."""
    target = dest or src.with_name(f"{src.stem}_clean{src.suffix or '.png'}")
    with Image.open(src) as img:
        get_data = getattr(img, "get_flattened_data", img.getdata)
        data = list(get_data())
        clean = Image.new(img.mode, img.size)
        clean.putdata(data)
        save_fmt = img.format or "PNG"
        clean.save(target, format=save_fmt)
    return target


class ImageModule(BaseModule):
    name = "image"
    version = "1.0.0"
    api_version = ">=1.0,<2.0"
    description = "Image forensics: magic-bytes type, EXIF/GPS/XMP metadata, hashes, metadata strip"
    inputs = {"image"}
    priority = 50
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    def _analyze_sync(self, path: Path, do_strip: bool) -> dict[str, Any]:
        raw_bytes = path.read_bytes()
        mime_type = detect_magic_mime(raw_bytes[:32])
        hashes = {
            "md5": hashlib.md5(raw_bytes).hexdigest(),
            "sha1": hashlib.sha1(raw_bytes).hexdigest(),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "phash": None,
        }

        width = height = 0
        img_format = ""
        img_mode = ""
        extra_meta: dict[str, Any] = {}
        with Image.open(path) as img:
            width, height = img.size
            img_format = str(img.format or "")
            img_mode = str(img.mode)
            hashes["phash"] = compute_phash(img)
            for k, v in (img.info or {}).items():
                if k not in {"exif", "icc_profile"} and isinstance(v, (str, int, float)):
                    extra_meta[str(k)] = v

        # EXIF extraction
        exif_data: dict[str, str] = {}
        gps: dict[str, float] = {}
        with path.open("rb") as f:
            tags = exifread.process_file(f, details=False)
        for tag, val in tags.items():
            exif_data[str(tag)] = str(val)

        if "GPS GPSLatitude" in tags and "GPS GPSLatitudeRef" in tags:
            lat = _dms_to_decimal(tags["GPS GPSLatitude"].values, str(tags["GPS GPSLatitudeRef"]))
            if lat is not None:
                gps["latitude"] = lat
        if "GPS GPSLongitude" in tags and "GPS GPSLongitudeRef" in tags:
            lon = _dms_to_decimal(tags["GPS GPSLongitude"].values, str(tags["GPS GPSLongitudeRef"]))
            if lon is not None:
                gps["longitude"] = lon

        # XMP extraction
        xmp_match = _XMP_RE.search(raw_bytes)
        xmp_snippet = xmp_match.group(0).decode("utf-8", errors="replace")[:2000] if xmp_match else None

        sanitized_path: str | None = None
        if do_strip:
            sanitized_path = str(strip_image_metadata(path))

        return {
            "file": str(path),
            "size_bytes": len(raw_bytes),
            "magic_mime": mime_type,
            "format": img_format,
            "mode": img_mode,
            "dimensions": {"width": width, "height": height},
            "hashes": hashes,
            "exif": exif_data,
            "gps": gps or None,
            "xmp_present": xmp_snippet is not None,
            "xmp_preview": xmp_snippet,
            "comments_and_info": extra_meta,
            "sanitized_copy": sanitized_path,
        }

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        start = time.perf_counter()
        path = sanitize_path(query, must_exist=True)
        do_strip = bool(ctx.options.get("strip_metadata", False))
        analysis = await asyncio.to_thread(self._analyze_sync, path, do_strip)

        findings = [
            {"type": "file_info", "file": analysis["file"], "size_bytes": analysis["size_bytes"],
             "magic_mime": analysis["magic_mime"], "format": analysis["format"],
             "dimensions": analysis["dimensions"]},
            {"type": "hashes", **analysis["hashes"]},
            {"type": "exif", "count": len(analysis["exif"]), "tags": analysis["exif"], "gps": analysis["gps"]},
            {"type": "hidden_metadata", "xmp_present": analysis["xmp_present"],
             "comments_and_info": analysis["comments_and_info"]},
        ]
        if analysis["sanitized_copy"]:
            findings.append({"type": "sanitized_copy", "path": analysis["sanitized_copy"]})

        summary = {
            "magic_mime": analysis["magic_mime"],
            "dimensions": f"{analysis['dimensions']['width']}x{analysis['dimensions']['height']}",
            "exif_tags": len(analysis["exif"]),
            "has_gps": analysis["gps"] is not None,
            "sha256": analysis["hashes"]["sha256"],
            "phash": analysis["hashes"]["phash"],
            "sanitized_copy": analysis["sanitized_copy"],
        }
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=str(path),
            status=ModuleStatus.OK,
            findings=findings,
            summary=summary,
            duration_ms=elapsed_ms,
        )
