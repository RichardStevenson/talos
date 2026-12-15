// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/siderolabs/go-blockdevice/v2/encryption/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tangRecorder records only the handler-to-client contract. The protocol tests
// exercise the real Tang exchange.
type tangRecorder struct {
	secret []byte
	jwe    []byte
	err    error
}

func (r *tangRecorder) Encrypt(_ context.Context, secret []byte) ([]byte, error) {
	r.secret = bytes.Clone(secret)

	return r.jwe, r.err
}

func (r *tangRecorder) Decrypt(_ context.Context, jwe []byte) ([]byte, error) {
	r.jwe = bytes.Clone(jwe)

	return bytes.Clone(r.secret), r.err
}

func TestTangRejectsUnusableSlots(t *testing.T) {
	t.Parallel()

	for _, slot := range []int{-1, 32} {
		_, err := newTangKeyHandler(KeyHandler{slot: slot}, "http://tang.test", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		require.ErrorContains(t, err, "slot")
	}
}

func TestTangKeyLifecycle(t *testing.T) {
	t.Parallel()

	const binding = "header..iv.ciphertext.tag"
	client := &tangRecorder{jwe: []byte(binding)}
	handler := &tangKeyHandler{KeyHandler: KeyHandler{slot: 2}, client: client}
	key, tok, err := handler.NewKey(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, key.Slot)
	require.Len(t, client.secret, 32)
	assert.Equal(t, base64.StdEncoding.EncodeToString(client.secret), string(key.Value))

	raw, err := tok.Bytes()
	require.NoError(t, err)
	assert.JSONEq(t, `{"type":"sideroTang","keyslots":[],"UserData":{"version":1,"jwe":"header..iv.ciphertext.tag"}}`, string(raw))

	recovered, err := handler.GetKey(t.Context(), tok)
	require.NoError(t, err)
	assert.Equal(t, []byte(binding), client.jwe)
	assert.Equal(t, key, recovered)

	secondKey, _, err := handler.NewKey(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, key.Value, secondKey.Value)
}

func TestTangRecoveryErrorsPreserveSlot(t *testing.T) {
	t.Parallel()

	client := &tangRecorder{}
	handler := &tangKeyHandler{client: client}
	for _, tok := range []token.Token{
		nil,
		(*luks.Token[*TangToken])(nil),
		&luks.Token[*KMSToken]{Type: TokenTypeKMS},
		&luks.Token[*TangToken]{Type: TokenTypeTang},
		&luks.Token[*TangToken]{Type: TokenTypeTang, UserData: &TangToken{Version: 2, JWE: "opaque"}},
		&luks.Token[*TangToken]{Type: TokenTypeTang, UserData: &TangToken{Version: 1}},
	} {
		_, err := handler.GetKey(t.Context(), tok)
		require.ErrorIs(t, err, ErrTangToken)
		assert.NotErrorIs(t, err, ErrTokenInvalid)
	}

	assert.Empty(t, client.jwe)

	tok := &luks.Token[*TangToken]{Type: TokenTypeTang, UserData: &TangToken{Version: 1, JWE: "opaque"}}
	_, err := handler.GetKey(t.Context(), tok)
	require.ErrorIs(t, err, ErrTangToken) // wrong decrypted length
	assert.NotErrorIs(t, err, ErrTokenInvalid)

	client.err = context.DeadlineExceeded
	key, err := handler.GetKey(t.Context(), tok)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotErrorIs(t, err, ErrTokenInvalid)
	assert.Nil(t, key)

	key, newToken, err := handler.NewKey(t.Context())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Nil(t, key)
	assert.Nil(t, newToken)
}
