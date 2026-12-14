# Native Tang migration test on Talos v1.13.13

**Passed on 14 December 2026.** One plaintext Talos guest was reprovisioned on the same disk with native Tang encryption on both STATE and EPHEMERAL. Each volume had exactly one LUKS2 keyslot, slot 0, and one `sideroTang` token. Both cold boots stayed locked during the outage and recovered without rebooting, reapplying configuration or adding a fallback key.

**The migration destroys the original filesystems.** Export configuration and back up all application and cluster data before resetting a node. The lab's selective reset removed the old signatures and partition entries. This does not guarantee secure erasure. Where historical plaintext is a risk, favor clean media and sanitize retired media and copies according to policy.

[Source patch](https://github.com/RichardStevenson/talos/commit/6a970af37d7c8991dd1757be480f7f74b76f5ecc) · [Build instructions](README.md) · [Migration commands](migration-qemu.md) · [Recorded evidence](evidence.json)

## Cold-boot results

Each trial started a new QEMU process from the powered-off encrypted disk, without a bootstrap machine configuration. The network used DHCP and a fixed Tang IP endpoint. The hold interval below starts at the first failed recovery. Both volumes opened in that same process after the original endpoint and keys became available.

| Failure injected before power-on | Time held after first failure | Failed STATE handler calls | Recovery |
| --- | ---: | ---: | --- |
| HTTP listener returned 503 for recovery | 60.1 s | 19 | Both volumes opened about 22 s after recovery was restored |
| Tang endpoint stopped listening, TCP refused | 60.1 s | 8 | Both volumes opened and the authenticated API verified them about 25 s after the listener returned |

In each test the log showed no opened encrypted volume and no configuration loaded from STATE during the outage. On recovery, Talos opened STATE first, loaded the machine configuration from `["state"]`, then opened EPHEMERAL. The stored marker was readable through the authenticated API. These are observations over two bounded intervals. They do not establish indefinite retry behavior.

| Final volume | Partition | Mounted from | Authenticated status | Offline metadata |
| --- | --- | --- | --- | --- |
| STATE | /dev/vda5 | /dev/dm-0 | ready, XFS on LUKS2, slot 0 | One keyslot and token ID 0 |
| EPHEMERAL | /dev/vda6 | /dev/dm-1 | ready, XFS on LUKS2, slot 0 | One keyslot and token ID 0 |

No key synchronization failures were reported. For each volume the SHA-256 of its sealed JWE matched across enrollment, the first recovery and the second recovery. No extra slot appeared. The endpoint saw two successful pinned advertisement requests during enrollment, six successful blinded recovery POSTs and nineteen denied POSTs. Refused TCP connections cannot appear in HTTP counts.

The final offline check found no literal copy of the test label value in the old 100 MiB STATE extent. This check covers one byte string on a virtual disk. It says nothing about other historical bytes, snapshots, wear-leveling or EPHEMERAL contents.

## What changed on disk

The exercise used one disposable 12 GiB raw disk, one QEMU UUID and an unbootstrapped control-plane configuration. The API was authenticated where a machine config was present. Maintenance applications used the current server certificate fingerprint from the trusted serial console. The control-plane role supplied local API credentials without requiring a separate cluster. No real node or customer data participated.

| Phase | What the test verified |
| --- | --- |
| Stock v1.13.13 | The Talos API reported ready XFS directly on /dev/vda5 and /dev/vda6. Offline inspection confirmed both XFS superblocks. The test exported the machine config and recorded a harmless node label. |
| Boot code updated | With QEMU stopped, only matching EFI and BOOT extents were replaced. GPT disk ID, volume offsets and XFS UUIDs stayed identical. The patched server reported `461066ef-native-tang` with RBAC, read the previous config from STATE and returned the marker. |
| Before erasure | The patched CLI rendered the replacement config from the export plus STATE and EPHEMERAL VolumeConfig documents. Local metal validation and an authenticated staged dry run succeeded. No encryption was claimed at this stage. |
| Scoped reset | An authenticated graceful reset targeted just STATE and EPHEMERAL. The serial log recorded both fast wipes, removal of partitions 5 and 6 and the STATE encryption META reset. With QEMU off, both GPT entries were gone and the previous filesystem signatures were absent. |
| Enrollment | The freshly applied configuration created LUKS2 on both volumes. Each used the native Tang handler at slot 0. Talos saved the STATE encryption configuration to META and persisted the replacement machine config. The authenticated API returned the restored marker. |
| Header verification | With the VM stopped, cryptsetup inspected both real metadata copies via sparse partition views. Each volume had one keyslot, one version 1 sideroTang token and a 1,277-byte compact JWE. The two JWE hashes were different. |

The experiment reused the disk and the backed-up configuration. It recreated the filesystems. The marker was **reapplied from the export**. Its presence in the active API demonstrates configuration restoration only. It cannot establish that files survived the reset.

## How to repeat it

1. [Build the patched binaries and run the focused tests](README.md#build-the-node-runtime-and-matching-cli).
2. [Create the stock and patched GRUB images](images.md). The patched image replaced only the inner rootfs multicall binary. Both kernels matched the official v1.13.13 SHA-256.
3. [Run the migration](migration-qemu.md) using a private Tang fixture and a disposable guest. The commands include machineconfig export and patching, both VolumeConfig documents, dry run, selective reset, maintenance reapplication and recovery checks.
4. [Inspect the stopped disk](check-disk.py). Keep any raw LUKS header, machine configuration, client credentials, Tang keys and full serial logs private.

## What the test establishes

The native change belongs at the Talos key-handler interface. `NewKey` performs local enrollment and `GetKey` performs local recovery. Talos still owns disk formatting and mounting. The other work was to carry the settings through configuration, protobuf, META and the LUKS2 token reader. Ordinary Linux initramfs hooks and a KMS broker were unnecessary. The test demonstrates that the pre-STATE path can reach Tang using this guest's DHCP network.

The test fixture put an HTTP fault-injection listener in front of real Tang. It could reject requests or be stopped altogether. It observed operation names, status codes and public JWK field names. It did no sealing or decryption. Successful recovery bodies had exactly `alg`, `crv`, `kty`, `x` and `y` for a P-521 public EC point. The unit test checks that two recoveries of the same JWE send different points. The source and these tests together support the claim that the passphrase stays local. Counting HTTP fields alone cannot prove that cryptography is correct.

A one-slot disk has a real availability dependency. If neither the original Tang key nor a backup remains usable, the migration runbook offers no spare passphrase. Protect server keys separately, test recovery and keep an independent data restore route. A person with a copied token and access to Tang can recover the secret. There is no per-node authentication.

## Other verification

- Eight focused Go test packages passed, including configuration validation, adapter and META conversion, STATE before machine configuration, encryption and key handling, resources and the native client. The same package selection passed `go vet`. Cases include signed-key substitution, a forged signature, oversized input, redirect refusal, cancellation, changing the signing pin for existing tokens and ciphertext authentication failure.
- The separate opt-in test used real Clevis 25, José 14 and Tang 15. On P-256, P-384 and P-521, Clevis recovered the native JWE and Talos recovered an embedded-advertisement Clevis JWE. Both directions preserved the 32-byte binary value, including NUL and trailing newline. This is payload interoperability. The outer token is Talos-specific.
- Buf lint and breaking-change checks passed against the release API and lock baseline. The generated resource schema uses enum 4 and new fields 9 and 10. Standard protobuf, vtproto and COSI resource round-trips carried the new fields. The KMS wire-format regression check passed.

## Scope and limits

- Linux amd64, two emulated CPUs, 3 GiB RAM, QEMU 10.0.13 with TCG, BIOS GRUB, DHCP, literal IPv4, HTTP, a test server using Tang 15-2 and offline cryptsetup 2.7.5. No container workload, joined cluster, Kubernetes availability, etcd data recovery or physical disk was tested.
- The runtime was built from a working tree at v1.13.13 before committing the patch. The test label was `461066ef-native-tang`. [6a970af](https://github.com/RichardStevenson/talos/commit/6a970af37d7c8991dd1757be480f7f74b76f5ecc) records the implementation. [a52fd32](https://github.com/RichardStevenson/talos/commit/a52fd327bb3b61cae9eee0c8722f916921807eba) adds the pre-STATE regression test. Rebuilds can differ due to Go version-control metadata and filesystem timestamps.
- This was an offline boot-image replacement and an API-driven reset. No signed installer, Secure Boot, upgrade API, rollback, existing KMS-to-Tang conversion, permanent outage, long network black hole, TLS trust bootstrap, live server-key rotation or HA failover was tested. These remain qualifications for production. The custom ECMR implementation also needs independent review.

## Source references

| Component | Pinned source |
| --- | --- |
| Talos v1.13.13 | [Release commit](https://github.com/siderolabs/talos/commit/461066ef749fe216c89d950c457ff5349c951878), [reset coordinator](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/runtime/v1alpha1/v1alpha1_sequencer_tasks.go#L1265-L1316), [partition wipe](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/pkg/partition/wipe.go#L70-L119) |
| Boot configuration | [Write META](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/controllers/block/volume_config.go#L167-L188), [read META before STATE](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/controllers/block/internal/volumes/volumeconfig/system_volumes.go#L196-L231) |
| Patched Talos | [Key handler](../../internal/pkg/encryption/keys/tang.go), [client and pinned enrollment](../../internal/pkg/tang/client.go), [blinded recovery](../../internal/pkg/tang/recovery.go), [interoperability test](../../internal/pkg/tang/interop_test.go) |
| LUKS2 | [go-blockdevice v2.0.30 token encoding](https://github.com/siderolabs/go-blockdevice/blob/9bd7875ac1b44c326e2789b8cee97c7dc5413c31/encryption/luks/token.go) |
| Clevis 25 | [Encryption](https://github.com/latchset/clevis/blob/dcabb67e3d8ce3d09980005af541d844b32bd84b/src/pins/tang/clevis-encrypt-tang), [decryption](https://github.com/latchset/clevis/blob/dcabb67e3d8ce3d09980005af541d844b32bd84b/src/pins/tang/clevis-decrypt-tang) |
| Tang | [Upstream v15 HTTP implementation](https://github.com/latchset/tang/blob/02105756ee2a3afbd7065a47664d202788c9b584/src/tangd.c), [current source reviewed](https://github.com/latchset/tang/blob/a50fcc7a759dbedec2755cdeddb5eea3e13c13c1/src/tangd.c#L71-L222) |
