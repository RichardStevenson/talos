// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package encryption //nolint:testpackage // Exercise the internal provider and token parser.

import (
	"context"
	"testing"

	blockencryption "github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/siderolabs/go-blockdevice/v2/encryption/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/pkg/encryption/keys"
)

// Only token reads may occur in this test.
type tangTokenReader struct {
	blockencryption.Provider

	data string
}

func (r tangTokenReader) ReadToken(_ context.Context, _ string, _ int, t token.Token) error {
	return t.Decode([]byte(r.data))
}

func TestReadTangToken(t *testing.T) {
	t.Parallel()

	handler := &Handler{encryptionProvider: tangTokenReader{data: `{"type":"sideroTang","keyslots":[],"UserData":{"version":1,"jwe":"opaque"}}`}}
	tok, err := handler.readToken(t.Context(), "", 1)
	require.NoError(t, err)
	require.IsType(t, &luks.Token[*keys.TangToken]{}, tok)
	assert.Equal(t, &luks.Token[*keys.TangToken]{
		Type: keys.TokenTypeTang, UserData: &keys.TangToken{Version: 1, JWE: "opaque"},
	}, tok)

	handler.encryptionProvider = tangTokenReader{data: `{"type":"sideroTang","UserData":"corrupt"}`}
	_, err = handler.readToken(t.Context(), "", 1)
	require.ErrorIs(t, err, keys.ErrTangToken)
	assert.NotErrorIs(t, err, keys.ErrTokenInvalid)
}
