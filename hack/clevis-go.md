# Native Tang for Talos v1.13.13

This experimental branch adds a Tang key to Talos volume encryption. It needs a
custom boot image and a matching talosctl. It starts no KMS, helper or database.
The [key handler](../internal/pkg/encryption/keys/tang.go) calls a
[Tang client](../internal/pkg/tang/client.go) inside machined.

## What to review

1. [Library import](https://github.com/RichardStevenson/talos/commit/8f44a238094e3cb265255738e39749750ad9d353) isolates the upstream source.
2. [Library changes](https://github.com/RichardStevenson/talos/commit/5717ec00b21eabf9b1e5eda888a00deb34689cfe) let Talos supply the advertisement and the blinded recovery transport. The [local module](../tools/third_party/clevis.go) needs manual updates until an upstream API supports this.
3. [Configuration](https://github.com/RichardStevenson/talos/commit/3b988392a816d10dda9340fac4855ac3594ce6e5) includes the volume schema, API, generated code and a test for restoring STATE settings from META.
4. [Runtime](https://github.com/RichardStevenson/talos/commit/461640c4966350ad356577a73e704d3c6ee5314b) registers the handler, reads the token and enforces HTTP timeouts, cancellation, response size limits and a fixed destination without proxies or redirects.

The library carries the Clevis protocol implementation. Its 623 non-test Go lines
are in this repository. The Talos side adds 383 handwritten source lines including
comments, whitespace and protobuf declarations, compared with 604 in the original
native branch. The total checkout diff is larger because it includes library source.

## Configuration for a new volume

Obtain the SHA-256 signing key thumbprint independently from the Tang operator.
Replace both example values. Use a separate document for EPHEMERAL if needed.

```yaml
apiVersion: v1alpha1
kind: VolumeConfig
name: STATE
encryption:
  provider: luks2
  keys:
    - slot: 0
      tang:
        url: http://tang.example.org
        thumbprint: <unpadded-base64url-SHA256-JWK-thumbprint>
```

* Use VolumeConfig. The legacy machine.systemDiskEncryption schema is unchanged.
  Applying this to an existing plaintext filesystem does not encrypt it in place.
* Protect the provisioning path, boot image and public settings. STATE settings
  are read from META before mounting STATE. META is readable and does not provide
  tamper protection. Provide networking, DNS if needed, and any HTTPS roots and
  clock requirements before STATE mounts. A pin authenticates the signer and
  does not prove freshness. Prefer authenticated HTTPS on untrusted networks.
* Talos generates 32 random bytes per slot, seals them locally and uses their
  standard base64 representation as the LUKS passphrase. The version 1
  `sideroTang` token contains a compact Clevis JWE with an embedded advertisement.
  Stock Clevis can decrypt that inner JWE. Its LUKS tools do not discover this
  wrapper automatically. There is no automatic conversion of `sideroKMS` or
  ordinary Linux `clevis` tokens.
* Tang sees only an advertisement GET during enrollment and a blinded recovery
  POST during unlock. Possession of the binding plus access to Tang permits
  recovery. There is no node authentication. Protect headers and backups.
* Keep the original URL (trailing slashes are trimmed) and exchange private key
  available for old bindings. A new signing pin affects future enrollment.
  Verify replacement bindings independently before retiring old exchange keys.
  The single slot has no fallback. Keep independent backups, redundant Tang
  access and compatible recovery media. Stock Talos cannot unlock this slot.

## Reproduce the checks

Run in a clean checkout with Go 1.26.12 on Linux amd64. The library has a
separate module, so test it explicitly.

```sh
export GOWORK=off GOAMD64=v2 GOFIPS140=off CGO_ENABLED=0
go test -count=1 ./internal/pkg/tang ./internal/pkg/encryption/... \
  ./internal/app/machined/pkg/adapters/block \
  ./internal/app/machined/pkg/controllers/block/internal/volumes/... \
  github.com/siderolabs/talos/pkg/machinery/config/types/block/... \
  github.com/siderolabs/talos/pkg/machinery/resources/block
(cd tools/third_party/clevis.go && go test ./... && go vet ./...)
CGO_ENABLED=1 go test -race ./internal/pkg/tang ./internal/pkg/encryption/...
out=$(mktemp -d)
version="-X github.com/siderolabs/talos/pkg/machinery/gendata.VersionSHA=461066ef-clevis-go"
go build -buildvcs=false -tags=tcell_minimal,grpcnotrace \
  -ldflags="-s -w $version -X golang.zx2c4.com/wireguard/ipc.socketDirectory=/system/wireguard-sock" \
  -o "$out/machined" ./internal/app/machined
go build -buildvcs=false -tags=tcell_minimal,grpcnotrace -ldflags="-s -w $version" \
  -o "$out/talosctl" ./cmd/talosctl
"$out/talosctl" version --client
```

For [bidirectional interoperability](../internal/pkg/tang/interop_test.go),
install Clevis, José and curl. Set TALOS_TEST_TANG_URL and TALOS_TEST_TANG_THP
for a disposable Tang server and run
`go test -count=1 -v -run '^TestClevisInterop$' ./internal/pkg/tang`.
Without these settings this test skips. It supplies the signed advertisement to
select the embedded binding format even on newer versions of Clevis.

## Test results

The Linux amd64 build of machined and talosctl passed with Go 1.26.12. Focused
package tests, race checks for Tang and encryption, the library race test and
focused go vet passed. Tests include wrong signing pins, redirects, oversized
replies, in-flight cancellation, malformed tokens and META restoration.

Against real Tang 15-2, P-256, P-384 and P-521 bindings worked in both directions
with [Linux Clevis](https://github.com/latchset/clevis/tree/dcabb67e3d8ce3d09980005af541d844b32bd84b).
An additional local comparison exercised both directions with the
[previous native client](https://github.com/RichardStevenson/talos/tree/bd91d4b1e4a4c8877c70d7fa4945c945f4e224d4/internal/pkg/tang)
on each curve. Inputs included a zero byte and a trailing newline.

### Cold boot of an existing disk

[Sanitized observations and hashes](clevis-go-boot.json) refer to the final
in-tree module build. The test used the official v1.13.13 amd64 kernel and
a [repacked initramfs](https://github.com/RichardStevenson/talos/blob/bd91d4b1e4a4c8877c70d7fa4945c945f4e224d4/hack/tang-test/repack-initramfs.py)
containing the new machined. To repeat with a lab disk, use a fresh qcow2
overlay on a stopped disk enrolled by the earlier native branch. Direct-boot
QEMU with no machine configuration source. Keep the original URL and keys
available through a private fixture and return HTTP 503 on recovery for at
least a minute after the first denied request. Restore the same service
without restarting the VM. Compare both LUKS2 metadata areas before and after
clean shutdown, including token contents and enabled slots.

The guest stayed locked for 60.2 seconds through seven denied recovery POSTs.
After restoration the same guest opened STATE and EPHEMERAL and read its stored
configuration within 21.6 seconds. There were two successful recovery POSTs,
zero advertisement requests and no fallback. Both volumes retained only slot
0 and byte-identical LUKS2 metadata.

This checks recovery across native implementations. Fresh enrollment was
tested at the handler and protocol layers. The new branch has not been through
a fresh QEMU install, a production upgrade, Secure Boot, FIPS or arm64
qualification. Direct boot bypasses the installer and bootloader. Keep a
known-good native image and test on disposable copies before deployment.
