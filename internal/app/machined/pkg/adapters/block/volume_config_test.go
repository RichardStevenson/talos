// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package block_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	adapter "github.com/siderolabs/talos/internal/app/machined/pkg/adapters/block"
	config "github.com/siderolabs/talos/pkg/machinery/config/types/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

func TestTangConfigConversion(t *testing.T) {
	t.Parallel()

	const (
		url = "https://tang.example.test"
		pin = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	)

	original := config.EncryptionSpec{
		EncryptionProvider: block.EncryptionProviderLUKS2,
		EncryptionKeys: []config.EncryptionKey{{
			KeySlot: 2,
			KeyTang: &config.EncryptionKeyTang{TangURL: url, TangThumbprint: pin},
		}},
	}

	// STATE saves the encryption configuration as JSON in META before early boot.
	meta, err := json.Marshal(original)
	require.NoError(t, err)

	var fromMeta config.EncryptionSpec
	require.NoError(t, json.Unmarshal(meta, &fromMeta))

	var volume block.VolumeConfigSpec
	require.NoError(t, adapter.VolumeConfigSpec(&volume).ApplyEncryptionConfig(fromMeta))
	assert.Equal(t, []block.EncryptionKey{{Slot: 2, Type: block.EncryptionKeyTang, TangURL: url, TangThumbprint: pin}}, volume.Encryption.Keys)
}
