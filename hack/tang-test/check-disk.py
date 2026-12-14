#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
"""Read-only checks of this rehearsal's stopped 512-sector GPT raw image.

Feed cryptsetup only the two LUKS2 metadata areas in a private sparse copy.
Print no raw tokens, key material, or machine configuration.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import zlib


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_gpt(disk):
    disk.seek(512)
    header = disk.read(512)
    require(header.startswith(b"EFI PART"), "expected GPT at sector 1")
    size, crc = struct.unpack_from("<II", header, 12)
    require(92 <= size <= 512, "invalid header size")
    require(zlib.crc32(header[:16] + bytes(4) + header[20:size]) == crc, "GPT header CRC")
    lba, count, stride, crc = struct.unpack_from("<QIII", header, 72)
    require(128 <= stride <= 4096 and 1 <= count <= 4096, "invalid GPT layout")
    disk.seek(512 * lba)
    entries = disk.read(count * stride)
    require(len(entries) == count * stride and zlib.crc32(entries) == crc, "GPT table CRC")

    parts = {}
    for offset in range(0, len(entries), stride):
        entry = entries[offset:offset + stride]
        if entry[:16] == bytes(16):
            continue
        name = entry[56:128].decode("utf-16le").rstrip("\0")
        if name in ("STATE", "EPHEMERAL"):
            require(name not in parts, "duplicate partition label")
            first, last = struct.unpack_from("<QQ", entry, 32)
            parts[name] = (first * 512, (last + 1 - first) * 512)

    require(len(parts) == 2, "expected both system volumes")
    return str(uuid.UUID(bytes_le=header[56:72])), parts


def check_volume(disk, start, length):
    disk.seek(start)
    prefix = disk.read(16)
    require(prefix[:8] == b"LUKS\xba\xbe\x00\x02", "expected LUKS2")
    area = int.from_bytes(prefix[8:], "big")
    require(16384 <= area <= 4194304 and 2 * area <= length, "invalid metadata size")
    disk.seek(start)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "metadata"
        with path.open("xb") as view:
            view.write(disk.read(2 * area))
            view.truncate(length)
        output = subprocess.run(
            ["cryptsetup", "luksDump", "--dump-json-metadata", str(path)],
            check=True, capture_output=True,
        )
        meta = json.loads(output.stdout)

    require(list(meta["keyslots"]) == ["0"], "expected only slot 0")
    require(list(meta["tokens"]) == ["0"], "expected only token 0")
    token = meta["tokens"]["0"]
    require(token["type"] == "sideroTang", "unexpected token type")
    data = token["UserData"]
    require(data["version"] == 1, "unexpected token version")
    compact = data["jwe"].encode("ascii")
    fields = compact.split(b".")
    require(len(fields) == 5 and fields[1] == b"", "expected direct compact JWE")
    return {"slots": ["0"], "token": "sideroTang", "version": 1,
            "jwe_sha256": hashlib.sha256(compact).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    require(args.image.is_file(), "provide a stopped VM's regular raw image file")
    with args.image.open("rb") as disk:
        guid, parts = read_gpt(disk)
        results = {name: check_volume(disk, *part) for name, part in parts.items()}
        require(results["STATE"]["jwe_sha256"] != results["EPHEMERAL"]["jwe_sha256"],
                "both volumes have the same JWE")
        start, size = parts["STATE"]
        require(size == 100 * 1024**2, "expected the test image's 100 MiB STATE")
        disk.seek(start)
        # A hit proves remanence. A miss cannot certify that the disk was sanitized.
        marker = b"native-plaintext-baseline" in disk.read(size)
    print(json.dumps({"disk_guid": guid, "volumes": results,
                      "plaintext_marker_visible_in_raw_state": marker}, indent=2))


if __name__ == "__main__":
    main()
