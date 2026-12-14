// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tang_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/pkg/tang"
)

// Run with Clevis, curl and a test Tang server. Set TALOS_TEST_TANG_URL to its
// base URL and TALOS_TEST_TANG_THP to its independently obtained signing-key
// SHA-256 thumbprint, then run go test -count=1 -run TestClevisInterop ./internal/pkg/tang.
func TestClevisInterop(t *testing.T) {
	t.Parallel()

	url := os.Getenv("TALOS_TEST_TANG_URL")
	thumbprint := os.Getenv("TALOS_TEST_TANG_THP")

	if url == "" && thumbprint == "" {
		t.Skip("set TALOS_TEST_TANG_URL and TALOS_TEST_TANG_THP to test against Tang")
	}

	client, err := tang.New(url, thumbprint)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)

	secret[0], secret[len(secret)-1] = 0, '\n' // Exercise binary-safe passphrase handling.

	binding, err := client.Encrypt(ctx, secret)
	require.NoError(t, err)

	decrypt := exec.CommandContext(ctx, "clevis", "decrypt")
	decrypt.Stdin = bytes.NewReader(binding)
	recovered, err := decrypt.Output()
	require.NoError(t, err)
	require.True(t, bytes.Equal(secret, recovered), "Clevis recovered different bytes from the Talos JWE")

	// Supplying the signed advertisement explicitly selects the embedded-adv
	// format even with Clevis 25 and a server that supports tang_pub.
	adv, err := exec.CommandContext(ctx, "curl", "-q", "--fail", "--silent", "--", strings.TrimRight(url, "/")+"/adv/"+thumbprint).Output()
	require.NoError(t, err)

	config, err := json.Marshal(map[string]any{"url": url, "thp": thumbprint, "adv": json.RawMessage(adv)})
	require.NoError(t, err)

	encrypt := exec.CommandContext(ctx, "clevis", "encrypt", "tang", string(config))
	encrypt.Stdin = bytes.NewReader(secret)
	binding, err = encrypt.Output()
	require.NoError(t, err)

	recovered, err = client.Decrypt(ctx, bytes.TrimSpace(binding))
	require.NoError(t, err)
	require.True(t, bytes.Equal(secret, recovered), "Talos recovered different bytes from the Clevis JWE")
}
