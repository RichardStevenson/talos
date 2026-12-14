// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package tang implements the embedded-advertisement profile of the Clevis Tang pin.
package tang

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/siderolabs/talos/pkg/machinery/config/types/block/blockhelpers"
)

const (
	maxJWE      = 8192
	maxResponse = 16384
)

// Client always uses the configured endpoint, never a destination from the JWE.
type Client struct {
	url  string
	pin  string
	http *http.Client
}

// New requires an out-of-band SHA-256 signing key thumbprint.
func New(url, thumbprint string) (*Client, error) {
	if err := blockhelpers.ValidateTang(url, thumbprint); err != nil {
		return nil, err
	}

	return &Client{
		url: strings.TrimRight(url, "/"),
		pin: thumbprint,
		http: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) request(ctx context.Context, path string, blinded []byte) ([]byte, error) {
	method := http.MethodGet
	if blinded != nil {
		method = http.MethodPost
	}

	req, err := http.NewRequestWithContext(ctx, method, c.url+path, bytes.NewReader(blinded))
	if err != nil {
		return nil, err
	}

	if blinded != nil {
		req.Header.Set("Content-Type", "application/jwk+json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Tang request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Tang returned HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxResponse {
		return nil, errors.New("oversized Tang response")
	}

	return data, nil
}

type metadata struct {
	Pin  string  `json:"pin"`
	Tang binding `json:"tang"`
}

type binding struct {
	URL string          `json:"url"`
	Adv json.RawMessage `json:"adv"`
}

type exchange struct {
	id  string
	key *ecdsa.PublicKey
}

func publicKey(raw json.RawMessage) (*ecdsa.PublicKey, string, error) {
	var jwk jose.JSONWebKey
	if json.Unmarshal(raw, &jwk) != nil {
		return nil, "", errors.New("malformed Tang key")
	}

	pub, ok := jwk.Key.(*ecdsa.PublicKey)
	if !ok || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, "", errors.New("expected a public EC point")
	}

	digest, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, "", err
	}

	return pub, base64.RawURLEncoding.EncodeToString(digest), nil
}

// Enrollment must authenticate the advertisement before using the exchange key.
// Recovery uses the original set, including retired keys, without fetching a new advertisement.
func (c *Client) keys(payload []byte, kid string) (*ecdsa.PublicKey, exchange, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}

	if json.Unmarshal(payload, &set) != nil {
		return nil, exchange{}, errors.New("malformed Tang key set")
	}

	var (
		signer *ecdsa.PublicKey
		server exchange
	)

	for _, raw := range set.Keys {
		var attrs struct {
			Alg string   `json:"alg"`
			Ops []string `json:"key_ops"`
		}

		if json.Unmarshal(raw, &attrs) != nil {
			return nil, exchange{}, errors.New("malformed Tang key attributes")
		}

		pub, id, err := publicKey(raw)
		if err != nil {
			return nil, exchange{}, err
		}

		switch {
		case slices.Contains(attrs.Ops, "verify") && id == c.pin:
			signer = pub
		case attrs.Alg == "ECMR" && slices.Contains(attrs.Ops, "deriveKey") && server.key == nil && (kid == "" || id == kid):
			server = exchange{id: id, key: pub}
		}
	}

	if (kid == "" && signer == nil) || server.key == nil {
		return nil, exchange{}, errors.New("missing pinned signing key or matching Tang exchange key")
	}

	return signer, server, nil
}

// Encrypt verifies the signing key and advertisement, then seals locally.
func (c *Client) Encrypt(ctx context.Context, secret []byte) ([]byte, error) {
	data, err := c.request(ctx, "/adv/"+c.pin, nil)
	if err != nil {
		return nil, err
	}

	signed, err := jose.ParseSigned(string(data), []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512})
	if err != nil {
		return nil, errors.New("invalid Tang advertisement")
	}

	signer, server, err := c.keys(signed.UnsafePayloadWithoutVerification(), "")
	if err != nil {
		return nil, err
	}

	_, _, payload, err := signed.VerifyMulti(signer)
	if err != nil {
		return nil, errors.New("invalid Tang advertisement signature")
	}

	opts := new(jose.EncrypterOptions)
	opts.WithHeader("kid", server.id)
	opts.WithHeader("clevis", metadata{Pin: "tang", Tang: binding{URL: c.url, Adv: payload}})

	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: server.key}, opts)
	if err != nil {
		return nil, err
	}

	obj, err := encrypter.Encrypt(secret)
	if err != nil {
		return nil, err
	}

	compact, err := obj.CompactSerialize()
	if err != nil {
		return nil, err
	}

	if len(compact) > maxJWE {
		return nil, errors.New("Tang JWE too large for the LUKS token")
	}

	return []byte(compact), nil
}
