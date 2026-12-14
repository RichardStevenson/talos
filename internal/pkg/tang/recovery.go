// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tang

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"

	jose "github.com/go-jose/go-jose/v4"
	josecipher "github.com/go-jose/go-jose/v4/cipher"
)

type header struct {
	Alg    string          `json:"alg"`
	Enc    string          `json:"enc"`
	Kid    string          `json:"kid"`
	EPK    json.RawMessage `json:"epk"`
	Clevis metadata        `json:"clevis"`
}

// Decrypt performs a fresh blinded Tang recovery. Only the blinded point is sent.
// Header fields are untrusted until the local GCM authentication check succeeds.
func (c *Client) Decrypt(ctx context.Context, compact []byte) ([]byte, error) {
	if len(compact) > maxJWE || bytes.Count(compact, []byte(".")) != 4 {
		return nil, errors.New("invalid compact Tang JWE")
	}

	protected, rest, _ := bytes.Cut(compact, []byte("."))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(protected))
	if err != nil || !bytes.HasPrefix(rest, []byte(".")) {
		return nil, errors.New("invalid protected Tang header")
	}

	var h header
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	if dec.Decode(&h) != nil || h.Alg != "ECDH-ES" || h.Enc != "A256GCM" || h.Kid == "" ||
		h.Clevis.Pin != "tang" || h.Clevis.Tang.URL != c.url {
		return nil, errors.New("unsupported Tang header or mismatched endpoint")
	}

	obj, err := jose.ParseEncryptedCompact(string(compact), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		return nil, errors.New("malformed Tang JWE")
	}

	_, server, err := c.keys(h.Clevis.Tang.Adv, h.Kid)
	if err != nil {
		return nil, err
	}

	epk, _, err := publicKey(h.EPK)
	if err != nil || epk.Curve != server.key.Curve {
		return nil, errors.New("invalid Tang ephemeral key")
	}

	key, err := c.recoverKey(ctx, server, epk)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	data, err := obj.Decrypt(key)
	if err != nil {
		return nil, errors.New("Tang JWE authentication failed")
	}

	return data, nil
}

// contentKey supplies the ECDH-ES result to go-jose without a server private key.
type contentKey []byte

func (key contentKey) DecryptKey([]byte, jose.Header) ([]byte, error) {
	return key, nil
}

// Tang ECMR uses full curve points. crypto/ecdh only exposes the X coordinate.
func (c *Client) recoverKey(ctx context.Context, server exchange, epk *ecdsa.PublicKey) (contentKey, error) {
	curve := epk.Curve
	blind, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	// Send E + bG. A new b is required even on a retry of the same JWE.
	x, y := curve.Add(epk.X, epk.Y, blind.X, blind.Y)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("invalid blinded Tang point")
	}

	body, err := json.Marshal(jose.JSONWebKey{Key: &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, Algorithm: "ECMR"})
	if err != nil {
		return nil, err
	}

	reply, err := c.request(ctx, "/rec/"+server.id, body)
	if err != nil {
		return nil, err
	}

	point, _, err := publicKey(reply)
	if err != nil || point.Curve != curve {
		return nil, errors.New("invalid Tang recovery point")
	}

	scalar, err := blind.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(scalar)

	// Unblind s(E + bG) - bS = sE, where S = sG is the advertised exchange key.
	bx, by := curve.ScalarMult(server.key.X, server.key.Y, scalar)
	shared, sy := curve.Add(point.X, point.Y, bx, new(big.Int).Sub(curve.Params().P, by))
	if !curve.IsOnCurve(shared, sy) {
		return nil, errors.New("invalid unblinded Tang point")
	}

	// RFC 7518 section 4.6.2: fixed-width X, length-prefixed algorithm ID,
	// empty PartyU/PartyV and 256 bits of SuppPubInfo for direct A256GCM.
	z := shared.FillBytes(make([]byte, (curve.Params().BitSize+7)/8))
	defer clear(z)

	empty := make([]byte, 4)
	kdf := josecipher.NewConcatKDF(crypto.SHA256, z, []byte("\x00\x00\x00\x07A256GCM"), empty, empty, []byte{0, 0, 1, 0}, nil)
	key := make(contentKey, 32)
	_, err = io.ReadFull(kdf, key)

	return key, err
}
