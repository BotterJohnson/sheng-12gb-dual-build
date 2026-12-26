"""Read-only structural check of a single-SKU sheng_macos build, before upload."""
import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def aligned(size, alignment):
    return size + (-size % alignment)


def check_payload(blob, size):
    # Pinned UniXNU scripts/unixnu/ramdisk.py writes a table of UEFI chunks.
    chunk = 1 << 20
    require(0 < size <= 1 << 30 and size % 512 == 0, "Invalid FAT image size")
    count = (size + chunk - 1) // chunk
    header = struct.pack("<8sQII", b"UNXNFAT1", size, chunk, count)
    start = blob.find(header)
    require(start > 0 and blob.count(header) == 1, "Missing or ambiguous embedded FAT header")
    cursor = len(header) + count * 8
    for index in range(count):
        offset, length = struct.unpack_from("<II", blob, start + len(header) + 8 * index)
        require(offset == cursor and length >= 8, "Invalid FAT chunk table")
        cursor = aligned(offset + length, 8)
    require(start + aligned(cursor, 4096) == len(blob), "Truncated or oversized embedded FAT")
    require(not any(blob[start + cursor:]), "Nonzero embedded FAT padding")


def check(root):
    candidate = root / "boot/boot-12gb.img"
    require(4096 < candidate.stat().st_size <= 192 * 1024**2, "Boot size outside 192 MiB limit")
    image = candidate.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    with (root / "boot/boot.img").open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "Boot copies differ")
    size, ramdisk, _, header = struct.unpack_from("<4I", image, 8)
    version = struct.unpack_from("<I", image, 40)[0]
    signature = struct.unpack_from("<I", image, 1580)[0]
    require(image[:8] == b"ANDROID!" and version == 4 and header == 1584, "Invalid v4 header")
    require(size > 0 and ramdisk == 0, "Expected embedded payload and empty ramdisk slot")
    expected = 4096 + aligned(size, 4096) + aligned(signature, 4096)
    require(len(image) == expected, "Incorrect boot section lengths")

    # bootimg.py appends the device tree after the gzip member.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    blob = decoder.decompress(memoryview(image)[4096:4096 + size], 256 * 1024**2)
    require(decoder.eof, "Invalid or oversized gzip member")
    if decoder.unused_data:
        require(decoder.unused_data.startswith(bytes.fromhex("d00dfeed")), "Invalid appended DTB")
    check_payload(blob, (root / "payload/payload.img").stat().st_size)
    for name in ("kernel/kernel.macho", "runtime/data.dbr"):
        item = root / name
        require(item.is_file() and item.stat().st_size > 0, f"Missing or empty {name}")
    manifest = json.loads((root / "package.manifest.json").read_bytes())
    require(isinstance(manifest, dict) and manifest, "Invalid package manifest")
    print(f"PASS boot-12gb.img structure, {len(image)} bytes, SHA-256 {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    try:
        check(parser.parse_args().build)
    except (OSError, ValueError, struct.error, zlib.error):
        raise SystemExit("Unreadable, missing, or malformed sheng build files") from None
