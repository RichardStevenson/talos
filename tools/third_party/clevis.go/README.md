# Clevis Tang subset

This nested Go module is a local modification of [anatol/clevis.go at
8cd07c1](https://github.com/anatol/clevis.go/tree/8cd07c1db068fff94299b5c83eb4b39e124e2e9e).
The [BSD 3-Clause license](LICENSE) applies here. The root go.mod selects this
directory with a replace directive. No second checkout is required.

The import commit contains the original tang.go, aead.go, util.go, license
and Go module metadata. The small clevis.go file keeps the JWE registration
and pin interfaces from upstream clevis.go and the SHA-256 default from
remote.go. The next commit removes unused interfaces, HTTP and file access.

* EncryptTang takes a signed advertisement and requires a signing thumbprint.
* DecryptTang accepts a compact binding with an embedded advertisement, checks
  its pin, URL and encryption profile, and hands only the exchange key ID and
  blinded public JWK to a caller-supplied function. It never dispatches other pins.
* Both paths require a public ECMR exchange key marked for key derivation.
  The existing blinding, unblinding, KDF and authenticated decryption stay
  in the library.

Upstream at this revision uses a private HTTP client. It follows redirects and
does not accept a request context. Removing the local replacement requires
equivalent caller control in the upstream library. Check upstream fixes when
updating this snapshot. Compare the import and adaptation commits separately,
then run GOWORK=off go test ./... from here and the Talos interoperability
checks in [the branch guide](../../../hack/clevis-go.md).
