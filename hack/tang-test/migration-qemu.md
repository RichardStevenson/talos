# Rehearse plaintext disk migration in QEMU

Use a disposable amd64 VM with a fresh disk and a dedicated Tang server. This procedure deliberately erases STATE and EPHEMERAL on that disk. Copy anything you intend to retain off-node first. The preserved marker below is a machine configuration setting restored from the administrative backup. Application data in the erased filesystems needs its own backup and restore.

The exercise uses the local Talos API of an unbootstrapped control-plane node. This role can issue its own API certificate. A standalone worker needs a control plane to sign its CSR. Keep the Talos API, machine configuration and generated credentials private. Use the matching **stock** and **patched** talosctl binaries. The commands below use POSIX shell and Linux tools including QEMU, cryptsetup, jq, sfdisk and zstd. Obtain the stock CLI and verify its checksums from the [v1.13.13 release](https://github.com/siderolabs/talos/releases/tag/v1.13.13).

## Start the plaintext node

1. Build two non-Secure-Boot metal amd64 GRUB disks using the [imager instructions](images.md). Give both `console=ttyS0,115200 talos.dashboard.disabled=1`. The first uses the stock initramfs. The second uses the patched initramfs with the same official kernel, bootloader, disk size and layout. Leave out all system extensions and automatic machine configuration URLs. Tang enrollment settings come from the machine configuration.

2. Set `STOCK_CTL` and `PATCHED_CTL` to absolute executable paths, and `TANG_URL` to the guest-reachable Tang URL. Obtain `TANG_PIN`, the base64url SHA-256 signing-key thumbprint, independently from the server administrator. With QEMU user networking, the guest can reach a host loopback fixture at `http://10.0.2.2:PORT`. Use two separate paths for the pristine patched image and mutable guest disk.

   ```sh
   umask 077
   mkdir rehearsal && cd rehearsal
   zstd -qd --sparse /path/to/stock-metal-amd64.raw.zst -o guest.raw
   zstd -qd --sparse /path/to/patched-metal-amd64.raw.zst -o patched.raw
   truncate -s 12G guest.raw
   "$STOCK_CTL" gen config migration-test https://127.0.0.1:6443 \
     --install-disk /dev/vda --output-dir . --with-docs=false --with-examples=false
   cat > marker.yaml <<'YAML'
   machine:
     certSANs: [127.0.0.1]
     nodeLabels:
       migration-test.talos.dev/record: native-plaintext-baseline
   cluster:
     discovery:
       enabled: false
   YAML
   "$STOCK_CTL" machineconfig patch controlplane.yaml --patch @marker.yaml -o plaintext.yaml
   export TALOSCONFIG="$PWD/talosconfig"
   node() { ctl=$1; shift; "$ctl" --endpoints 127.0.0.1 --nodes 127.0.0.1 "$@"; }
   ```

3. Start a new QEMU process for each boot. Keep the disk and UUID identical across boots. The function below writes an independent serial log and QEMU monitor socket for each phase.

   ```sh
   boot() {
     qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max -smp 2 -m 3072 \
       -no-reboot -display none -monitor "unix:$1.mon,server=on,wait=off" \
       -serial "file:$1.log" -uuid 481ea01b-61fe-41e2-815b-94515fd09d0a \
       -drive if=virtio,format=raw,file=guest.raw \
       -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:50000-:50000 -boot c &
     vm=$!
   }
   powerdown() {
     python3 - "$1.mon" <<'PY'
   import socket, sys
   with socket.socket(socket.AF_UNIX) as monitor:
       monitor.connect(sys.argv[1])
       monitor.sendall(b"system_powerdown\n")
   PY
     wait "$vm"
   }
   boot stock
   ```

4. Wait for `apid` health in the trusted serial log. Read the **most recent** `server certificate issued` fingerprint from that log after DHCP settles. The maintenance TLS fingerprint and the Tang signing-key thumbprint serve different purposes. Set `FP` to the serial-console value.

   ```sh
   node "$STOCK_CTL" apply-config --insecure --cert-fingerprint "$FP" -f plaintext.yaml
   node "$STOCK_CTL" get machineconfig persistent -o 'jsonpath={.spec}' > retained.yaml
   grep -q 'native-plaintext-baseline' retained.yaml
   for vol in STATE EPHEMERAL; do
     node "$STOCK_CTL" get volumestatus "$vol" -o json |
       jq -e '.spec | .phase == "ready" and .filesystem == "xfs" and .location == .mountLocation and (.encryptionProvider // "") == ""'
   done
   powerdown stock
   ```

   Wait for persisted configuration and both ready statuses before the powerdown. On the stopped disk, `sfdisk --json guest.raw` records the GPT ID, each partition UUID and extents. Read the first four bytes of each selected extent to verify the XFS magic `XFSB`.

## Boot the patched image on the same disk

The lab updates EFI and BOOT offline to exercise the patched initramfs against the original plaintext volumes. A production rollout should use a properly built and signed installer for its boot policy. This disk-copy method does not exercise the Talos upgrade API.

Run this only with both disk images unmounted and QEMU stopped, in the disposable directory created above. It refuses block devices, checks common partition extents and writes only the two boot partitions.

```sh
python3 - <<'PY'
import json, os, pathlib, stat, subprocess

src, dst = map(pathlib.Path, ["patched.raw", "guest.raw"])
if not all(stat.S_ISREG(p.stat().st_mode) for p in (src, dst)) or src.samefile(dst):
    raise SystemExit("Expected two different regular image files")
def table(p):
    t = json.loads(subprocess.check_output(["sfdisk", "--json", str(p)]))["partitiontable"]
    assert t["label"] == "gpt" and t["unit"] == "sectors"
    sec = t["sectorsize"]
    return {e["name"]: (e["start"] * sec, e["size"] * sec) for e in t["partitions"]}
a, b = table(src), table(dst)
assert all(a[k] == b[k] for k in ("EFI", "BOOT"))
with src.open("rb") as r, dst.open("r+b") as w:
    for label in ("EFI", "BOOT"):
        at, left = a[label]
        r.seek(at)
        w.seek(at)
        while left:
            n = min(left, 1024 * 1024)
            chunk = r.read(n)
            assert len(chunk) == n
            if w.read(n) != chunk:
                w.seek(-n, 1)
                w.write(chunk)
            left -= n
    w.flush()
    os.fsync(w.fileno())
assert b == table(dst)
PY
boot patched
```

Authenticate with `node "$PATCHED_CTL" get machineconfig v1alpha1 -o 'jsonpath={.spec}' > pre-reset.yaml` and confirm the original marker. Check both original plaintext filesystems are still ready using the volume checks above.

## Reset, enroll and recover both volumes

1. Render the full replacement config from the private retained config, with one native Tang slot per volume.

   ```sh
   for vol in STATE EPHEMERAL; do
     cat > "$vol.yaml" <<YAML
   apiVersion: v1alpha1
   kind: VolumeConfig
   name: $vol
   encryption:
     provider: luks2
     keys:
       - slot: 0
         tang:
           url: "$TANG_URL"
           thumbprint: "$TANG_PIN"
   YAML
   done
   "$PATCHED_CTL" machineconfig patch retained.yaml --patch @STATE.yaml --patch @EPHEMERAL.yaml -o encrypted.yaml
   "$PATCHED_CTL" validate --config encrypted.yaml --mode metal
   node "$PATCHED_CTL" apply-config --mode=staged --dry-run -f encrypted.yaml
   ```

2. On this isolated, backed-up guest only, issue the authenticated selective reset. Waiting for guest poweroff lets you inspect the disk before reprovisioning. A control plane in a real cluster requires quorum, evacuation, etcd backups and a member-rejoin plan.

   ```sh
   node "$PATCHED_CTL" reset --graceful=true --wipe-mode=system-disk \
     --system-labels-to-wipe STATE --system-labels-to-wipe EPHEMERAL \
     --reboot=false --wait=false
   wait "$vm"
   ```

   Require the successful scoped reset in the serial log. The stock v1.13.13 reset code fast-wipes the filesystem signatures and drops the selected GPT entries. Verify their labels disappeared, then check the old byte offsets recorded before reset for the disappearance of both XFS signatures. Old plaintext may remain in extents that have yet to be overwritten. Where remanence matters, use a fresh disk and sanitize the retired media, or complete the site’s approved media-sanitization procedure before reprovisioning.

3. Run `boot enroll`, obtain the **new** trusted maintenance fingerprint, and submit `node "$PATCHED_CTL" apply-config --insecure --cert-fingerprint "$FP" -f encrypted.yaml`. Wait for the configuration to persist to STATE and both volumes to open at slot 0. Check each with `node "$PATCHED_CTL" get volumestatus "$vol" -o yaml`, and confirm the persisted config contains the marker. Then `powerdown enroll`.

4. Power off before inspecting the actual disk headers. Use the included read-only [disk checker](check-disk.py), with cryptsetup on your PATH.

   ```sh
   python3 /path/to/talos/hack/tang-test/check-disk.py guest.raw > enrolled.json
   ```

   It validates the two real LUKS2 metadata areas with cryptsetup, checks the sole slot and token ID (0) per volume, and requires a v1 `sideroTang` compact JWE and distinct ciphertext hashes. It reports whether the harmless baseline marker remains visible in raw STATE. An absent marker alone cannot certify sanitization.

5. Disable recovery on the isolated Tang fixture, then `boot cold`. Keep the bootstrap config unavailable. Require repeated failed recovery attempts for at least 60 seconds, no opened STATE and no config loaded from STATE. Re-enable Tang while the **same** QEMU process runs. Require a successful blinded recovery, both volumes opening at slot 0, the config loaded from STATE, and the authenticated marker. Power down and repeat the header checks. To test network refusal separately, stop the test listener before another cold boot, then restart it on the same endpoint with the same keys. Do not replace the server keys or add another slot to make the test pass.
