# Native Tang on Talos v1.13.13

**Experimental amd64 BIOS build.** This branch adds a native Tang key type to Talos. A single Talos fork contains the node runtime, the matching CLI, configuration types, generated APIs and test utilities. It needs an ordinary Tang server. It adds no KMS service, helper daemon, passphrase database, system extension or extra LUKS slot.

- [Migration results and limits](report.md)
- [Build the two test images](images.md)
- [Repeat the same-disk migration with talosctl and QEMU](migration-qemu.md)
- [Check the final disk offline](check-disk.py)

**Back up before migrating.** The tested procedure replaces both filesystems. It restores machine configuration from a protected external copy. It does not preserve an existing etcd database or files under /var. A fast signature wipe cannot sanitize old plaintext. For real deployments, provision encrypted storage on clean media and retire or sanitize old media and copies under your storage policy.

## What runs on the node

1. At creation, [NewKey](../../internal/pkg/encryption/keys/tang.go) generates 32 random bytes per slot. [The client](../../internal/pkg/tang/client.go) requests `GET /adv/<signing-thumbprint>` and verifies the advertisement against the out-of-band SHA-256 signing-key thumbprint. No trust-on-first-use mode is provided. An invalid advertisement fails enrollment.
2. On the node, go-jose seals the secret with the advertised exchange key using ECDH-ES and A256GCM. The base64 encoding of the original 32 bytes is the LUKS passphrase. Talos stores the compact JWE in a version 1 `sideroTang` LUKS2 token with the same numeric ID as the keyslot. The LUKS header does not contain a plaintext passphrase.
3. Talos persists the STATE encryption configuration, including the endpoint and enrollment pin, in [META](../../internal/app/machined/pkg/controllers/block/volume_config.go). On a config-free boot, the [STATE transformer](../../internal/app/machined/pkg/controllers/block/internal/volumes/volumeconfig/system_volumes.go) reads this before mounting STATE. EPHEMERAL uses the restored machine config. The lab used pre-STATE DHCP and an IP address. Networks that depend on configuration inside STATE need a separate early network plan.
4. [GetKey](../../internal/pkg/encryption/keys/tang.go) reads the existing token. [Recovery](../../internal/pkg/tang/recovery.go) posts only a freshly blinded EC public point to `/rec/<exchange-thumbprint>`. If E is the ephemeral public point, b a fresh random scalar and S the Tang public key, the request is E + bG. The node subtracts bS from the response, derives the content key, locally verifies the GCM tag and reconstructs the passphrase. The client uses the configured URL and rejects a different endpoint in the JWE. HTTP redirects and proxies are disabled, responses bounded, and each handler attempt is limited to ten seconds within Talos's own twenty-second key-handler timeout.
5. The existing [encryption manager](../../internal/pkg/encryption/encryption.go) handles LUKS formatting, opening, key synchronization and token storage. Unreachable Tang, corrupt data and authentication failure do not request slot replacement. A failed token write after a successful format can still leave an unusable new volume. Keep the external restore source through verified cold boots.

## Compatibility and trust

The **inner JWE** is compatible with the embedded-advertisement Clevis Tang pin. The outer Talos token uses `UserData.version` and `UserData.jwe`. It is distinct from the Linux `clevis` LUKS token and the earlier `sideroKMS` wrapper. Standard `clevis luks unlock` cannot directly discover this token. There is no generic pin dispatch, support for omitted advertisements, legacy SHA-1 thumbprints, or automatic conversion of other tokens. Use modern `VolumeConfig` documents. The legacy `machine.systemDiskEncryption` schema was left unchanged.

A legitimate holder of the token with network reachability to Tang can recover the secret. **Tang does not authenticate individual nodes.** An offline thief without that access still has the JWE and can wait for future access. A stolen header or backup deserves the same protection as the disk. A network attacker can interrupt access or replay a still-valid signed advertisement. The pinned signature prevents substitution of an unsigned or differently signed key during trusted provisioning. GCM rejects a wrong recovered key. These controls assume a trusted boot chain, configuration source and provisioning channel. META is readable and must not be considered tamper-proof. Secure Boot was disabled for this lab.

A compromised Tang with the relevant private key and a copied token can unseal it. Compromise of a signing key can also compromise future enrollment. Normal Tang traffic alone lacks the sealed token. A live compromised Talos node can read the mounted data. Secure the network boundary and server keys accordingly.

## Operating constraints

- Obtain the signing-key thumbprint from the administrator over a trusted independent channel, for example from `tang-show-keys` on the Tang host. Keep pre-STATE routing available. Confirm that the endpoint, trust roots and clock are usable before selecting HTTPS. Boot tests here used HTTP.
- Changing the signing pin affects future enrollments. It cannot rewrap an existing JWE. Recovery uses the embedded exchange key and its original ID without fetching a new advertisement. Keep the old exchange private key available for recovery until all old tokens are retired. The configured URL must continue matching the binding.
- For rotation, rehearse a second strong Tang-backed slot, prove recovery with the new slot independently and only then retire the old one. Take separate precautions for stale header copies. Slot removal alone does not revoke previously copied LUKS headers. Rotation and transition from a KMS slot were outside this migration test. No weak rescue slot is added.
- Maintain an offline backup of the Tang key material under separate controls, redundant early network reachability, and independently encrypted data backups. Losing the only exchange key or the sole functioning token can require restoration to new storage. A live open mapping remains usable during server loss.
- All future installers, rollback images and rescue paths need support for this token. Do not boot an encrypted production node with stock Talos in expectation of native recovery. Review the custom ECMR code, test upgrade and rollback, and qualify a signed installer before production.

## Build the node runtime and matching CLI

Start in the fork at this branch. The exact tested runtime sources are in [6a970af](https://github.com/RichardStevenson/talos/commit/6a970af37d7c8991dd1757be480f7f74b76f5ecc), based on [v1.13.13](https://github.com/siderolabs/talos/tree/461066ef749fe216c89d950c457ff5349c951878). The executable label distinguishes the test build from stock. The rehearsal used Go 1.26.12 on Linux, amd64 v2 and FIPS mode off. The generated protobufs and schema are checked in.

```sh
set -eu
export GOWORK=off GOOS=linux GOARCH=amd64 GOAMD64=v2 CGO_ENABLED=0 GOFIPS140=off
OUT=$(mktemp -d)
MACHINED="$OUT/machined"
PATCHED_CTL="$OUT/talosctl"
VERSION="-X github.com/siderolabs/talos/pkg/machinery/gendata.VersionSHA=461066ef-native-tang"
go build -tags=tcell_minimal,grpcnotrace \
  -ldflags="-s -w $VERSION -X golang.zx2c4.com/wireguard/ipc.socketDirectory=/system/wireguard-sock" \
  -o "$MACHINED" ./internal/app/machined
go build -tags=tcell_minimal,grpcnotrace -ldflags="-s -w $VERSION" \
  -o "$PATCHED_CTL" ./cmd/talosctl
"$PATCHED_CTL" version --client
go test -count=1 -p 3 ./internal/pkg/tang ./internal/pkg/encryption/... \
  ./internal/app/machined/pkg/adapters/block \
  ./internal/app/machined/pkg/controllers/block/internal/volumes/... \
  github.com/siderolabs/talos/pkg/machinery/config/types/block/... \
  github.com/siderolabs/talos/pkg/machinery/resources/block
```

For independent interoperability testing, install Clevis with the Tang pin, José and curl. Set the two variables below for a dedicated Tang instance. Without them the network interoperability test skips. It uses fresh binary data and compares recovered bytes in both directions.

```sh
TALOS_TEST_TANG_URL="$TANG_URL" TALOS_TEST_TANG_THP="$TANG_PIN" \
  go test -count=1 -v -run '^TestClevisInterop$' ./internal/pkg/tang
```

Continue with [the imager recipe](images.md). After the final poweroff, run `python3 hack/tang-test/check-disk.py /path/to/guest.raw` with cryptsetup in PATH. The script reads the lab disk and invokes cryptsetup on private sparse metadata copies. Check its slot counts, independent JWE hashes, and the old plaintext marker indicator. A negative marker check cannot certify secure erasure.
