#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
"""Build an unsigned Talos v1.13.13 amd64 laboratory initramfs on Linux.

Requires Python 3.10+, zstd and squashfs-tools 4.6.1. Input and output are
zstd-compressed newc archives, including when their release filename ends in
.xz. Only the inner rootfs /usr/bin/init (the machined multicall binary)
changes. This does not produce or sign a Talos installer or a UKI.
"""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


BINARY = b"usr/bin/init"
BOUNDARY = b"# START OF DATA - DO NOT MODIFY\n#\n"
STOCK_FILES = [b".", b"init", b"rootfs.sqsh", b"TRAILER!!!"]


def cpio_entries(raw):
    """Keep original newc headers, including ownership, modes and times."""
    entries = []
    offset = 0
    while raw[offset:offset + 6] == b"070701":
        header = raw[offset:offset + 110]
        size = int(header[54:62], 16)
        name_size = int(header[94:102], 16)
        name = raw[offset + 110:offset + 110 + name_size]
        if not name.endswith(b"\0"):
            raise ValueError("invalid newc name")
        body = (offset + 110 + name_size + 3) & ~3
        if body + size > len(raw):
            raise ValueError("truncated cpio entry")
        entries.append((name[:-1], header, memoryview(raw)[body:body + size]))
        offset = (body + size + 3) & ~3

    if [name for name, _, _ in entries] != STOCK_FILES or any(raw[offset:]):
        raise ValueError("input is not the expected stock Talos newc archive")
    return entries


def emit_cpio(entries, squashfs, output):
    with output.open("wb") as compressed:
        with subprocess.Popen(["zstd", "-q5", "-T2", "-c"], stdin=subprocess.PIPE, stdout=compressed) as zstd:
            pos = 0
            for name, header, original in entries:
                if name == b"rootfs.sqsh":
                    body = squashfs.read_bytes()
                    header = header[:54] + f"{len(body):08X}".encode() + header[62:]
                else:
                    body = original

                for section in (header + name + b"\0", body):
                    zstd.stdin.write(section)
                    pos += len(section)
                    padding = (-pos) % 4
                    zstd.stdin.write(bytes(padding))
                    pos += padding
            zstd.stdin.write(bytes((-pos) % 512))
            zstd.stdin.close()
            if zstd.wait():
                raise RuntimeError("compressing the newc archive failed")


def pseudo_parts(mm):
    end = mm.find(BOUNDARY)
    if end < 0:
        raise ValueError("unrecognized squashfs-tools pseudo archive")
    return mm[:end].splitlines(), end + len(BOUNDARY)


def patch_pseudo(stock, patched, binary):
    with stock.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        lines, base = pseudo_parts(mm)
        updates = 0
        for i, line in enumerate(lines):
            if line.startswith(BINARY + b" R "):
                fields = line.split()
                if len(fields) != 9 or fields[8] != b"0":
                    raise ValueError("unexpected /usr/bin/init metadata")
                fields[6] = str(binary.stat().st_size).encode()
                fields[7] = str(len(mm) - base).encode()
                lines[i] = b" ".join(fields)
                updates += 1
        if updates != 1:
            raise ValueError("expected exactly one /usr/bin/init")
        with patched.open("wb") as out, binary.open("rb") as new:
            out.write(b"\n".join(lines) + b"\n" + BOUNDARY)
            src.seek(base)
            shutil.copyfileobj(src, out)
            shutil.copyfileobj(new, out)


def file_hash(path):
    h = sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def inventory(pseudo):
    """Capture all inode metadata and xattrs, plus SHA256 of every file."""
    result = {}
    with pseudo.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        lines, base = pseudo_parts(mm)
        for line in lines:
            if line == b"#":
                continue
            name, kind, rest = line.split(maxsplit=2)
            metadata = result.setdefault(name, [])
            if kind == b"R":
                stamp, mode, uid, gid, size, offset, sparse = rest.split()
                if sparse != b"0":
                    raise ValueError("unexpected sparse pseudo file")
                size, offset = int(size), base + int(offset)
                if offset + size > len(mm):
                    raise ValueError("truncated pseudo file data")
                digest = sha256(memoryview(mm)[offset:offset + size]).hexdigest()
                metadata.append((kind, stamp, mode, uid, gid, digest))
            else:
                metadata.append((kind, rest))
    return result


def verify(stock, rebuilt, binary_hash):
    baseline = inventory(stock)
    regular, *attrs = baseline[BINARY]
    baseline[BINARY] = [(*regular[:-1], binary_hash), *attrs]
    if inventory(rebuilt) != baseline:
        raise ValueError("rootfs verification failed (file contents, metadata or xattrs)")


def rebuild(input_ramdisk, binary, output, temp):
    entries = cpio_entries(subprocess.check_output(["zstd", "-qdc", input_ramdisk]))
    source_fs = temp / "stock.sqsh"
    source_fs.write_bytes(entries[2][2])
    if entries[2][2][:4] != b"hsqs":
        raise ValueError("invalid embedded squashfs")
    epoch = struct.unpack_from("<I", entries[2][2], 8)[0]

    empty = temp / "empty"
    empty.mkdir()
    rebuilt = temp / "rebuilt.sqsh"

    # The pseudo archives include every uncompressed file. Anonymous memory
    # files avoid writing three additional copies of the Talos root filesystem.
    with ExitStack() as stack:
        def memfile(label):
            file = stack.enter_context(os.fdopen(os.memfd_create(label), "w+b"))
            return file, Path(f"/proc/self/fd/{file.fileno()}")

        def unpack(source, file, dest):
            subprocess.run(
                ["unsquashfs", "-processors", "2", "-quiet", "-no-progress", "-pf", dest, source],
                pass_fds=(file.fileno(),), check=True,
            )

        stock_file, orig = memfile("original-pseudo")
        patch_file, patched = memfile("patched-pseudo")
        unpack(source_fs, stock_file, orig)
        source_fs.unlink()
        patch_pseudo(orig, patched, binary)
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        subprocess.run([
            "mksquashfs", empty, rebuilt, "-pf", patched, "-noappend",
            "-root-mode", "0755", "-root-uid", "0", "-root-gid", "0",
            "-root-time", str(epoch), "-mkfs-time", str(epoch),
            "-comp", "zstd", "-Xcompression-level", "5", "-processors", "3", "-no-progress", "-quiet",
        ], check=True, env=env, pass_fds=(patch_file.fileno(),))
        patch_file.close()
        check_file, checked = memfile("checked-pseudo")
        unpack(rebuilt, check_file, checked)
        new_hash = file_hash(binary)
        verify(orig, checked, new_hash)
    # Publish a complete, verified output atomically on its destination filesystem.
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".talos-initramfs-", delete=False) as tmp:
        staged = Path(tmp.name)
    try:
        emit_cpio(entries, rebuilt, staged)
        os.replace(staged, output)
    finally:
        staged.unlink(missing_ok=True)
    print(f"machined sha256 {new_hash}")
    print(f"initramfs sha256 {file_hash(output)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock-initramfs", required=True, type=Path)
    parser.add_argument("--machined", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--tmpdir", type=Path, help="scratch filesystem for one compressed squashfs, e.g. /dev/shm")
    args = parser.parse_args()
    if args.output.resolve() in (args.stock_initramfs.resolve(), args.machined.resolve()):
        parser.error("output would overwrite an input file")
    with tempfile.TemporaryDirectory(dir=args.tmpdir, prefix="talos-initramfs-") as scratch:
        rebuild(args.stock_initramfs, args.machined, args.output, Path(scratch))


if __name__ == "__main__":
    main()
