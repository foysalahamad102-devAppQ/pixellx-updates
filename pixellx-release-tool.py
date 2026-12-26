#!/usr/bin/env python3
"""Pixellx Pro release tool: delta patch (PXPDIF01) + update.json.

Usage:
  pixellx-release-tool.py patch OLD.apk NEW.apk OUT.patch
  pixellx-release-tool.py apply OLD.apk IN.patch OUT.apk
  pixellx-release-tool.py manifest --version-code N --version-name X \
      --apk NEW.apk --url URL [--patch OUT.patch --patch-url URL --base OLD.apk] \
      [--message TEXT] > update.json

Patch format: magic PXPDIF01 + zlib stream of segments:
  'C' varint oldOffset, varint length  (copy from installed APK)
  'L' varint length, literal bytes     (new/changed bytes)
  'E' end
The app verifies size + SHA-256 + package + versionCode + signing
certificate of the reconstructed APK before installing.
"""
import argparse
import difflib
import hashlib
import json
import sys
import zlib

BLOCK = 65536


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_varint(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def block_hashes(path):
    hashes = []
    with open(path, "rb") as f:
        while True:
            chunk = f.read(BLOCK)
            if not chunk:
                break
            hashes.append(hashlib.sha256(chunk).digest())
    return hashes


def _make_patch_blocks(old_path, new_path, out_path):
    old_hashes = block_hashes(old_path)
    new_hashes = block_hashes(new_path)
    matcher = difflib.SequenceMatcher(a=old_hashes, b=new_hashes, autojunk=False)
    segments = []  # (tag, old_offset, length, new_offset)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            segments.append(("C", i1 * BLOCK, (i2 - i1) * BLOCK, j1 * BLOCK))
        elif tag in ("replace", "insert"):
            segments.append(("L", 0, (j2 - j1) * BLOCK, j1 * BLOCK))
        # delete: nothing emitted
    new_size = _size(new_path)
    comp = zlib.compressobj(9)
    with open(new_path, "rb") as nf, open(out_path, "wb") as out:
        out.write(b"PXPDIF01")

        def emit(data):
            out.write(comp.compress(data))

        for tag, old_off, length, new_off in segments:
            length = min(length, new_size - new_off)
            if length <= 0:
                continue
            if tag == "C":
                emit(b"C" + varint(old_off) + varint(length))
            else:
                emit(b"L" + varint(length))
                nf.seek(new_off)
                left = length
                while left > 0:
                    chunk = nf.read(min(1 << 20, left))
                    if not chunk:
                        break
                    emit(chunk)
                    left -= len(chunk)
        emit(b"E")
        out.write(comp.flush())
    return _size(out_path)

def _zip_regions(path):
    """Return (regions, entries) where regions cover the whole file in order.
    Each region: (start, end, kind, name); kind in header/data/other."""
    import struct
    import zipfile
    z = zipfile.ZipFile(path)
    entries = {}
    regions = []
    with open(path, "rb") as f:
        data_head = f.read()
    for info in z.infolist():
        off = info.header_offset
        if data_head[off:off + 4] != b"PK\x03\x04":
            return None, None
        name_len, extra_len = struct.unpack_from("<HH", data_head, off + 26)
        data_start = off + 30 + name_len + extra_len
        data_end = data_start + info.compress_size
        regions.append((off, data_start, "header", info.filename))
        regions.append((data_start, data_end, "data", info.filename))
        entries[info.filename] = (data_start, data_end, info.CRC,
                                  info.compress_size)
    regions.sort()
    # fill gaps (signing block, central directory, EOCD) as literal regions
    filled = []
    pos = 0
    for start, end, kind, name in regions:
        if start > pos:
            filled.append((pos, start, "other", ""))
        filled.append((start, end, kind, name))
        pos = end
    if pos < len(data_head):
        filled.append((pos, len(data_head), "other", ""))
    return filled, entries


def make_patch(old_path, new_path, out_path):
    """Entry-aware delta: unchanged zip entries are copied from the old
    file even when their offset shifted; only changed/new bytes are
    literal. Falls back to block matching for non-zip files."""
    try:
        new_regions, new_entries = _zip_regions(new_path)
        _old_regions, old_entries = _zip_regions(old_path)
    except Exception:
        new_regions = None
    if not new_regions or not old_entries:
        return _make_patch_blocks(old_path, new_path, out_path)
    comp = zlib.compressobj(9)
    with open(new_path, "rb") as nf, open(out_path, "wb") as out:
        out.write(b"PXPDIF01")

        def emit(data):
            out.write(comp.compress(data))

        for start, end, kind, name in new_regions:
            length = end - start
            if length <= 0:
                continue
            copied = False
            if kind == "data" and name in old_entries:
                o_start, o_end, o_crc, o_csize = old_entries[name]
                n_start, n_end, n_crc, n_csize = new_entries[name]
                if o_crc == n_crc and o_csize == n_csize:
                    emit(b"C" + varint(o_start) + varint(length))
                    copied = True
            if not copied:
                emit(b"L" + varint(length))
                nf.seek(start)
                left = length
                while left > 0:
                    chunk = nf.read(min(1 << 20, left))
                    if not chunk:
                        break
                    emit(chunk)
                    left -= len(chunk)
        emit(b"E")
        out.write(comp.flush())
    return _size(out_path)


def apply_patch(old_path, patch_path, out_path):
    with open(patch_path, "rb") as f:
        magic = f.read(8)
        if magic != b"PXPDIF01":
            raise ValueError("bad patch magic")
        data = zlib.decompress(f.read())
    pos = 0
    with open(old_path, "rb") as old, open(out_path, "wb") as out:
        while pos < len(data):
            tag = chr(data[pos])
            pos += 1
            if tag == "E":
                break
            if tag == "C":
                offset, pos = read_varint(data, pos)
                length, pos = read_varint(data, pos)
                old.seek(offset)
                left = length
                while left > 0:
                    chunk = old.read(min(1 << 20, left))
                    if not chunk:
                        raise ValueError("patch copy past end of old file")
                    out.write(chunk)
                    left -= len(chunk)
            elif tag == "L":
                length, pos = read_varint(data, pos)
                out.write(data[pos:pos + length])
                pos += length
            else:
                raise ValueError("bad patch tag %r" % tag)


def _size(path):
    import os
    return os.path.getsize(path)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("patch")
    p.add_argument("old"); p.add_argument("new"); p.add_argument("out")
    p = sub.add_parser("apply")
    p.add_argument("old"); p.add_argument("patch"); p.add_argument("out")
    p = sub.add_parser("manifest")
    p.add_argument("--version-code", type=int, required=True)
    p.add_argument("--version-name", required=True)
    p.add_argument("--apk", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--patch")
    p.add_argument("--patch-url", default="")
    p.add_argument("--base")
    p.add_argument("--message", default="Pixellx Pro update")
    args = ap.parse_args()

    if args.cmd == "patch":
        size = make_patch(args.old, args.new, args.out)
        print("patch size: %d bytes" % size)
        print("patch sha256: %s" % sha256(args.out))
        print("base sha256: %s" % sha256(args.old))
        print("new sha256: %s" % sha256(args.new))
    elif args.cmd == "apply":
        apply_patch(args.old, args.patch, args.out)
        print("reconstructed sha256: %s" % sha256(args.out))
    elif args.cmd == "manifest":
        m = {
            "version": args.version_code,
            "versionCode": args.version_code,
            "versionName": args.version_name,
            "url": args.url,
            "message": args.message,
            "sha256": sha256(args.apk),
            "size": _size(args.apk),
            "patchUrl": args.patch_url if args.patch else "",
            "patchSha256": sha256(args.patch) if args.patch else "",
            "patchSize": _size(args.patch) if args.patch else 0,
            "baseSha256": sha256(args.base) if args.base else "",
        }
        json.dump(m, sys.stdout, ensure_ascii=False, indent=1)
        print()


if __name__ == "__main__":
    main()
