// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tang_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/pkg/tang"
)

func keyPair(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub := jose.JSONWebKey{Key: &key.PublicKey}
	digest, err := pub.Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return key, base64.RawURLEncoding.EncodeToString(digest)
}

func advertise(t *testing.T, signer, advertisedSigner, server *ecdsa.PrivateKey) string {
	t.Helper()

	type advertisedKey struct {
		KeyOps []string `json:"key_ops"`
		Alg    string   `json:"alg"`
		KTY    string   `json:"kty"`
		Crv    string   `json:"crv"`
		X      string   `json:"x"`
		Y      string   `json:"y"`
	}

	public := func(key *ecdsa.PrivateKey, alg, op string) advertisedKey {
		var k advertisedKey
		data, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, Algorithm: alg})
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(data, &k))
		k.KeyOps = []string{op}

		return k
	}

	// The first derive key is deliberately unrelated to Tang recovery.
	other, _ := keyPair(t)
	payload, err := json.Marshal(map[string][]advertisedKey{
		"keys": {
			public(advertisedSigner, "ES256", "verify"),
			public(other, "ECDH-ES", "deriveKey"),
			public(server, "ECMR", "deriveKey"),
		},
	})
	require.NoError(t, err)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signer}, nil)
	require.NoError(t, err)
	obj, err := s.Sign(payload)
	require.NoError(t, err)

	return obj.FullSerialize()
}

func TestTang(t *testing.T) {
	t.Parallel()

	signing, pin := keyPair(t)
	exchange, kid := keyPair(t)
	_, nextPin := keyPair(t)
	adv := advertise(t, signing, signing, exchange)
	blinded := make(chan []byte, 4)
	var gets atomic.Int32

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		assert.Empty(t, r.URL.RawQuery)

		switch r.Method + " " + r.URL.Path {
		case "GET /test/adv/" + pin:
			gets.Add(1)
			assert.Empty(t, body)
			_, _ = io.WriteString(w, adv)
		case "POST /test/rec/" + kid:
			assert.Equal(t, "application/jwk+json", r.Header.Get("Content-Type"))
			var k jose.JSONWebKey
			if !assert.NoError(t, json.Unmarshal(body, &k)) {
				return
			}

			point, ok := k.Key.(*ecdsa.PublicKey)
			if !assert.True(t, ok) {
				return
			}

			// Only the blinded public JWK may be submitted.
			canonical, err := json.Marshal(jose.JSONWebKey{Key: point, Algorithm: "ECMR"})
			assert.NoError(t, err)
			assert.JSONEq(t, string(canonical), string(body))
			blinded <- body
			b, err := exchange.Bytes()
			assert.NoError(t, err)
			x, y := exchange.Curve.ScalarMult(point.X, point.Y, b)
			assert.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKey{Key: &ecdsa.PublicKey{Curve: exchange.Curve, X: x, Y: y}}))
		default:
			t.Error("unexpected request")
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer s.Close()

	client, err := tang.New(s.URL+"/test/", pin)
	require.NoError(t, err)
	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	sealed, err := client.Encrypt(t.Context(), secret)
	require.NoError(t, err)

	// A changed enrollment pin must not strand an existing token.
	rotated, err := tang.New(s.URL+"/test", nextPin)
	require.NoError(t, err)

	for _, c := range []*tang.Client{client, rotated} {
		plain, decryptErr := c.Decrypt(t.Context(), sealed)
		require.NoError(t, decryptErr)
		require.True(t, bytes.Equal(secret, plain))
	}

	require.EqualValues(t, 1, gets.Load())
	require.Len(t, blinded, 2)
	require.False(t, bytes.Equal(<-blinded, <-blinded), "blinding was reused")

	other, err := tang.New(s.URL+"/other", pin)
	require.NoError(t, err)
	_, err = other.Decrypt(t.Context(), sealed)
	require.Error(t, err)
	require.Empty(t, blinded)

	parts := strings.Split(string(sealed), ".")
	parts[4] = base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	_, err = client.Decrypt(t.Context(), []byte(strings.Join(parts, ".")))
	require.ErrorContains(t, err, "authentication failed")
}

func TestRejectBadAdvertisements(t *testing.T) {
	t.Parallel()

	signer, pin := keyPair(t)
	exchange, _ := keyPair(t)
	other, _ := keyPair(t)

	for name, adv := range map[string]string{
		"untrusted": advertise(t, other, other, exchange),
		"forged":    advertise(t, other, signer, exchange),
		"oversized": strings.Repeat("x", 16*1024+1),
		"malformed": "{}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, adv)
			}))
			defer s.Close()

			client, err := tang.New(s.URL, pin)
			require.NoError(t, err)
			data, err := client.Encrypt(t.Context(), []byte("example"))
			require.Error(t, err)
			require.Empty(t, data)
		})
	}
}

func TestRequestPolicy(t *testing.T) {
	t.Parallel()

	_, pin := keyPair(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NotEqual(t, "/follow", r.URL.Path)
		http.Redirect(w, r, "/follow", http.StatusFound)
	}))
	defer s.Close()

	client, err := tang.New(s.URL, pin)
	require.NoError(t, err)
	_, err = client.Encrypt(t.Context(), []byte("example"))
	require.ErrorContains(t, err, "302")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.Encrypt(ctx, []byte("example"))
	require.ErrorIs(t, err, context.Canceled)
}

func TestRecoveryPolicy(t *testing.T) {
	t.Parallel()

	signer, pin := keyPair(t)
	exchange, _ := keyPair(t)
	adv := advertise(t, signer, signer, exchange)

	for _, mode := range []string{"redirect", "oversized", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/adv/"+pin:
					_, _ = io.WriteString(w, adv)
				case !strings.HasPrefix(r.URL.Path, "/rec/") || r.Method != http.MethodPost:
					t.Errorf("unexpected request to %s", r.URL.Path)
				case mode == "redirect":
					http.Redirect(w, r, "/follow", http.StatusTemporaryRedirect)
				case mode == "oversized":
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, strings.Repeat("x", 16385))
				case mode == "cancel":
					_, _ = io.Copy(io.Discard, r.Body)
					w.(http.Flusher).Flush()
					cancel()
					<-r.Context().Done()
				}
			}))
			defer s.Close()

			client, err := tang.New(s.URL, pin)
			require.NoError(t, err)
			token, err := client.Encrypt(ctx, make([]byte, 32))
			require.NoError(t, err)

			data, err := client.Decrypt(ctx, token)
			require.Empty(t, data)
			switch mode {
			case "redirect":
				require.ErrorContains(t, err, "307")
			case "oversized":
				require.ErrorContains(t, err, "oversized")
			case "cancel":
				require.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}

func TestInvalidBindingStaysLocal(t *testing.T) {
	t.Parallel()

	signer, pin := keyPair(t)
	exchange, _ := keyPair(t)
	adv := advertise(t, signer, signer, exchange)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/adv/"+pin, r.URL.Path)
		_, _ = io.WriteString(w, adv)
	}))
	defer s.Close()

	client, err := tang.New(s.URL, pin)
	require.NoError(t, err)
	token, err := client.Encrypt(t.Context(), make([]byte, 32))
	require.NoError(t, err)
	for _, invalid := range [][]byte{
		[]byte(`{"protected":"e30","aad":"AQ"}`),
		bytes.Replace(token, []byte(".."), []byte(".AQ."), 1),
		bytes.Replace(token, []byte(".."), []byte("..."), 1),
	} {
		data, err := client.Decrypt(t.Context(), invalid)
		require.Error(t, err)
		require.Empty(t, data)
	}

	parts := strings.Split(string(token), ".")
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)

	for _, change := range []struct{ from, to string }{
		{"ECDH-ES", "invalid-algorithm-sentinel"},
		{"A256GCM", "unsupported"},
		{`"pin":"tang"`, `"pin":"sss"`},
	} {
		altered := strings.Replace(string(header), change.from, change.to, 1)
		require.NotEqual(t, string(header), altered)
		parts[0] = base64.RawURLEncoding.EncodeToString([]byte(altered))
		data, err := client.Decrypt(t.Context(), []byte(strings.Join(parts, ".")))
		require.Empty(t, data)
		require.Error(t, err)
		require.NotContains(t, err.Error(), change.to)
	}
}
