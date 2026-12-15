// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package tang implements the embedded-advertisement profile of the Clevis Tang pin.
package tang

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	clevis "github.com/anatol/clevis.go"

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

// Encrypt requests a signed advertisement. Clevis checks the pinned signer
// and encrypts the secret locally, embedding the exchange keys for recovery.
func (c *Client) Encrypt(ctx context.Context, secret []byte) ([]byte, error) {
	adv, err := c.request(ctx, "/adv/"+c.pin, nil)
	if err != nil {
		return nil, err
	}

	token, err := clevis.EncryptTang(secret, c.url, c.pin, adv)
	if err != nil {
		return nil, errors.New("Tang enrollment failed")
	}

	if len(token) == 0 || len(token) > maxJWE {
		return nil, errors.New("unsupported Tang enrollment result")
	}

	return token, nil
}

// Decrypt uses only the configured endpoint and the original exchange key.
// The signing pin is for enrollment. Rotation must not strand existing tokens.
func (c *Client) Decrypt(ctx context.Context, token []byte) ([]byte, error) {
	if len(token) == 0 || len(token) > maxJWE {
		return nil, errors.New("invalid compact Tang JWE")
	}

	var exchangeErr error

	secret, err := clevis.DecryptTang(token, c.url, func(kid string, blinded []byte) ([]byte, error) {
		digest, err := base64.RawURLEncoding.DecodeString(kid)
		if err != nil || len(digest) != sha256.Size || base64.RawURLEncoding.EncodeToString(digest) != kid {
			return nil, errors.New("expected a SHA-256 Tang exchange key ID")
		}

		reply, requestErr := c.request(ctx, "/rec/"+kid, blinded)
		exchangeErr = requestErr

		return reply, requestErr
	})
	if exchangeErr != nil {
		return nil, exchangeErr
	}

	if err != nil {
		// Parser diagnostics may contain untrusted token or response data.
		return nil, errors.New("Tang recovery or authentication failed")
	}

	return secret, nil
}
