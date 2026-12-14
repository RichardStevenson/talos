# Build the v1.13.13 BIOS test images

The migration rehearsal starts from a stock metal amd64 GRUB image, then boots the same guest disk with a patched Talos userspace. Both images use the official v1.13.13 kernel, GRUB, and early `/init`. The custom image places the source-built `machined` at `/usr/bin/init` inside `rootfs.sqsh`. No extension, Tang URL, signing-key pin or machine configuration is baked into either image. These are unsigned laboratory images for a BIOS guest.

On an amd64 Linux build host, install Docker, Python 3.10 or later, zstd, squashfs-tools 4.6.1, and sha256sum. Allow 6 GiB of free RAM for the imager’s temporary raw disk and XFS image, plus 500 MiB of workspace for the resulting compressed files. Start at the Talos source checkout and set `MACHINED` to the absolute path of the patched amd64 binary built using the [build instructions](README.md).

## Get the stock inputs

The pinned digest selects the same official imager published as `ghcr.io/siderolabs/imager:v1.13.13`. Its linux/amd64 image configuration digest is `sha256:a4f2b5761a0d56ebc9e3d1b8b70371029c8e31f6ba4aada22911990b588ffd62`. Extract its inputs without starting a container. The hashes below also match the release checksums. [Talos v1.13.13 release](https://github.com/siderolabs/talos/releases/tag/v1.13.13) · [Release checksums](https://github.com/siderolabs/talos/releases/download/v1.13.13/sha256sum.txt)

```sh
set -eu
: "${MACHINED:?Set MACHINED to the absolute path of the compiled binary}"
IMAGER=ghcr.io/siderolabs/imager@sha256:94c0988180783ec96454672a8285a412ed4e9f0a9452f4720b88158781aeaddc
LAB=$(mktemp -d)
docker pull --platform linux/amd64 "$IMAGER"
cid=$(docker create --platform linux/amd64 "$IMAGER" -)
docker cp "$cid:/usr/install/amd64/initramfs.xz" "$LAB/initramfs-amd64.xz"
docker cp "$cid:/usr/install/amd64/vmlinuz" "$LAB/vmlinuz-amd64"
docker rm "$cid" >/dev/null
(cd "$LAB" && sha256sum -c <<'CHECKSUMS'
a7036fa077274a0a13c785ee962121f2ed8e7925b21134abe1e81bad5f17f275  initramfs-amd64.xz
b10c39005427e9bc9367e24338416713ef64b7764a7b8dc0fab96afa2950ecc1  vmlinuz-amd64
CHECKSUMS
)
```

## Rebuild the native initramfs

```sh
python3 hack/tang-test/repack-initramfs.py \
  --stock-initramfs "$LAB/initramfs-amd64.xz" \
  --machined "$MACHINED" --output "$LAB/native-initramfs.xz"
```

The repacker checks every regular file in the inner rootfs, including the replacement binary, and compares ownership, modes, timestamps, symlinks and extended attributes against the stock filesystem. This preserves the SELinux labels. The outer zstd-compressed newc archive retains the original early `init` file. The resulting initramfs uses zstd despite its historical `.xz` suffix. [Talos image assembly](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/Dockerfile) · [Imager initramfs selection](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/pkg/imager/imager.go)

## Compose the two GRUB disks

Use the same imager, partition layout and kernel arguments for both. The only profile change is the patched initramfs path.

```sh
cat > "$LAB/stock.yaml" <<'YAML'
baseProfileName: metal
arch: amd64
customization:
  extraKernelArgs:
    - console=ttyS0,115200
    - talos.dashboard.disabled=1
output:
  kind: image
  outFormat: .zst
  imageOptions:
    diskFormat: raw
    bootloader: grub
YAML
cp "$LAB/stock.yaml" "$LAB/patched.yaml"
cat >> "$LAB/patched.yaml" <<'YAML'
input:
  initramfs:
    path: /input/native-initramfs.xz
YAML

touch "$LAB/stock-metal-amd64.raw.zst" "$LAB/patched-metal-amd64.raw.zst"
docker run --rm -i --platform linux/amd64 --network none \
  --tmpfs /tmp:rw,exec,nosuid,size=4g,mode=1777 \
  --tmpfs /out:rw,nosuid,size=3g,mode=1777 \
  -v "$LAB/stock-metal-amd64.raw.zst:/out/metal-amd64.raw.zst" \
  "$IMAGER" - < "$LAB/stock.yaml"
docker run --rm -i --platform linux/amd64 --network none \
  --tmpfs /tmp:rw,exec,nosuid,size=4g,mode=1777 \
  --tmpfs /out:rw,nosuid,size=3g,mode=1777 \
  -v "$LAB/patched-metal-amd64.raw.zst:/out/metal-amd64.raw.zst" \
  -v "$LAB/native-initramfs.xz:/input/native-initramfs.xz:ro" \
  "$IMAGER" - < "$LAB/patched.yaml"

zstd -t "$LAB/stock-metal-amd64.raw.zst" "$LAB/patched-metal-amd64.raw.zst"
sha256sum "$LAB"/*-metal-amd64.raw.zst
```

The official release `metal-amd64.raw.zst` and the stock serial-console GRUB fixture have different profiles. The lab produced the following SHA-256 values. Disk images include filesystem creation metadata, so a later composition may produce different whole-image hashes. Compare the embedded kernel and initramfs when checking a rebuild.

| Asset in the executed rehearsal | SHA-256 |
| --- | --- |
| Stock serial-console GRUB disk, compressed | `d9a31020f5d4e5e9ffc2803fe4559b40c6e16aeafd2434d69b7dced3d0075c2d` |
| Patched `machined` | `2ac3c8ca13773ccbe58a5aaeb31b2da53ecf5cacc65ae99891ff4b169cef4bfd` |
| Patched initramfs embedded in BOOT | `30df48fa148c3a6f0fe10d9eda85453dd54d489a8209763c3075669085b8e670` |
| Patched GRUB disk, compressed | `515fee2c750b80750838ebcadae2b7dff148fdedb4a1af8aa8ed4755835bd0c6` |

Both executed images had EFI at byte 1,048,576 with length 104,857,600 and BOOT at byte 106,954,752 with length 2,097,152,000. Both BOOT partitions contained the kernel that passed the release checksum above. Continue with the [QEMU migration rehearsal](migration-qemu.md).
