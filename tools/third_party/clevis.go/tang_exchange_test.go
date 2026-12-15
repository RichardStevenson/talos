package clevis

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"testing"

	"github.com/anatol/tang.go"
	"github.com/stretchr/testify/require"
)

func TestTangExchange(t *testing.T) {
	_, err := EncryptTang(nil, "https://tang.example.test", "", nil)
	require.ErrorContains(t, err, "thumbprint")

	const endpoint = "https://tang.example.test"
	keys := tang.NewKeySet()
	signing, err := tang.GenerateVerifyKey()
	require.NoError(t, err)
	server, err := tang.GenerateExchangeKey()
	require.NoError(t, err)
	require.NoError(t, keys.AppendKey(signing, true))
	// A non-ECMR derive key must not displace the usable exchange key.
	other, err := tang.GenerateExchangeKey()
	require.NoError(t, err)
	require.NoError(t, other.Set("alg", "ECDH-ES"))
	require.NoError(t, keys.AppendKey(other, true))
	require.NoError(t, keys.AppendKey(server, true))
	require.NoError(t, keys.RecomputeAdvertisements())
	digest, err := signing.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	pin := base64.RawURLEncoding.EncodeToString(digest)

	secret := []byte{0, 1, 2, 255, 10}
	token, err := EncryptTang(secret, endpoint, pin, keys.DefaultAdvertisement)
	require.NoError(t, err)
	_, err = DecryptTang(token, endpoint+"/other", func(string, []byte) ([]byte, error) {
		t.Fatal("unexpected exchange for another endpoint")
		return nil, nil
	})
	require.Error(t, err)

	exchangeID, err := server.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	plain, err := DecryptTang(token, endpoint, func(kid string, blinded []byte) ([]byte, error) {
		require.Equal(t, base64.RawURLEncoding.EncodeToString(exchangeID), kid)
		return keys.Recover(kid, blinded)
	})
	require.NoError(t, err)
	require.Equal(t, secret, plain)
	for _, invalid := range [][]byte{
		[]byte(`{"protected":"e30"}`),
		bytes.Replace(token, []byte(".."), []byte(".AQ."), 1),
		bytes.Replace(token, []byte(".."), []byte("..."), 1),
	} {
		_, err = DecryptTang(invalid, endpoint, func(string, []byte) ([]byte, error) {
			t.Fatal("unexpected exchange for malformed input")
			return nil, nil
		})
		require.Error(t, err)
	}
	_, err = EncryptTang(secret, endpoint, "AAAA", keys.DefaultAdvertisement)
	require.Error(t, err)
}
