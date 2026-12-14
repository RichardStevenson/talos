// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package block_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/pkg/machinery/config/types/block"
	blockres "github.com/siderolabs/talos/pkg/machinery/resources/block"
)

func TestTangConfigValidation(t *testing.T) {
	t.Parallel()

	const (
		pin = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		url = "http://[2001:db8::1]:8080/tang/"
	)

	for _, tt := range []struct {
		name       string
		endpoint   string
		thumbprint string
		withStatic bool
		expected   string
	}{
		{"valid", url, pin, false, ""},
		{"relative URL", "tang.example.test", pin, false, "URL"},
		{"empty host", "http://:80/", pin, false, "URL"},
		{"unsupported scheme", "file:///tmp/tang", pin, false, "URL"},
		{"credentials", "https://u:p@server", pin, false, "URL"},
		{"query", "http://server?x=1", pin, false, "URL"},
		{"fragment", "http://server/#x", pin, false, "URL"},
		{"missing pin", url, "", false, "thumbprint"},
		{"padding", url, pin + "=", false, "thumbprint"},
		{"noncanonical encoding", url, strings.Repeat("A", 42) + "B", false, "thumbprint"},
		{"multiple key kinds", url, pin, true, "another key type"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := block.EncryptionKey{KeySlot: 1, KeyTang: &block.EncryptionKeyTang{TangURL: tt.endpoint, TangThumbprint: tt.thumbprint}}
			if tt.withStatic {
				key.KeyStatic = &block.EncryptionKeyStatic{KeyData: "existing"}
			}
			spec := block.EncryptionSpec{EncryptionProvider: blockres.EncryptionProviderLUKS2, EncryptionKeys: []block.EncryptionKey{key}}
			_, err := spec.Validate()
			if tt.expected != "" {
				require.ErrorContains(t, err, tt.expected)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, url, spec.Keys()[0].Tang().URL())
			assert.Equal(t, pin, spec.Keys()[0].Tang().Thumbprint())
		})
	}
}

func TestTangKeySlotRange(t *testing.T) {
	t.Parallel()

	key := block.EncryptionKey{
		KeyTang: &block.EncryptionKeyTang{
			TangURL:        "http://tang.example.test",
			TangThumbprint: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		},
	}

	for _, slot := range []int{-1, 32} {
		key.KeySlot = slot
		spec := block.EncryptionSpec{EncryptionProvider: blockres.EncryptionProviderLUKS2, EncryptionKeys: []block.EncryptionKey{key}}
		_, err := spec.Validate()
		require.ErrorContains(t, err, "LUKS2 range")
	}
}
