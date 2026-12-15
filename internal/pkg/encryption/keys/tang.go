// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package keys

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/siderolabs/go-blockdevice/v2/encryption/token"

	"github.com/siderolabs/talos/internal/pkg/tang"
	"github.com/siderolabs/talos/pkg/machinery/config/types/block/blockhelpers"
)

const (
	tangSecretSize   = 32
	tangTokenVersion = 1
	tangTimeout      = 10 * time.Second
)

// TangToken holds a node-sealed, compact Clevis JWE in the LUKS2 token header.
type TangToken struct {
	Version int    `json:"version"`
	JWE     string `json:"jwe"`
}

// ErrTangToken indicates that a Tang slot cannot be recovered as configured.
// It is distinct from ErrTokenInvalid, which authorizes replacement of a slot.
var ErrTangToken = errors.New("unusable Tang token")

type tangClient interface {
	Encrypt(context.Context, []byte) ([]byte, error)
	Decrypt(context.Context, []byte) ([]byte, error)
}

type tangKeyHandler struct {
	KeyHandler

	client tangClient
}

func newTangKeyHandler(key KeyHandler, url, thumbprint string) (*tangKeyHandler, error) {
	if err := blockhelpers.ValidateTangSlot(key.Slot()); err != nil {
		return nil, err
	}

	client, err := tang.New(url, thumbprint)
	if err != nil {
		return nil, fmt.Errorf("invalid Tang configuration for slot %d: %w", key.Slot(), err)
	}

	return &tangKeyHandler{KeyHandler: key, client: client}, nil
}

func (h *tangKeyHandler) NewKey(ctx context.Context) (*encryption.Key, token.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, tangTimeout)
	defer cancel()

	secret := make([]byte, tangSecretSize)
	defer clear(secret)

	if _, err := rand.Read(secret); err != nil {
		return nil, nil, err
	}

	jwe, err := h.client.Encrypt(ctx, secret)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to seal Tang passphrase for slot %d: %w", h.Slot(), err)
	}

	slotToken := &luks.Token[*TangToken]{
		Type:     TokenTypeTang,
		UserData: &TangToken{Version: tangTokenVersion, JWE: string(jwe)},
	}

	return encryption.NewKey(h.Slot(), base64.StdEncoding.AppendEncode(nil, secret)), slotToken, nil
}

func (h *tangKeyHandler) GetKey(ctx context.Context, t token.Token) (*encryption.Key, error) {
	slotToken, ok := t.(*luks.Token[*TangToken])
	if !ok || slotToken == nil || slotToken.Type != TokenTypeTang || slotToken.UserData == nil {
		return nil, fmt.Errorf("missing Tang token for slot %d: %w", h.Slot(), ErrTangToken)
	}

	data := slotToken.UserData
	if data.Version != tangTokenVersion || data.JWE == "" {
		return nil, fmt.Errorf("unsupported or empty Tang token for slot %d: %w", h.Slot(), ErrTangToken)
	}

	ctx, cancel := context.WithTimeout(ctx, tangTimeout)
	defer cancel()

	secret, err := h.client.Decrypt(ctx, []byte(data.JWE))
	if err != nil {
		return nil, fmt.Errorf("failed to unseal Tang passphrase for slot %d: %w", h.Slot(), err)
	}

	defer clear(secret)

	if len(secret) != tangSecretSize {
		return nil, fmt.Errorf("unexpected Tang passphrase length for slot %d: %w", h.Slot(), ErrTangToken)
	}

	return encryption.NewKey(h.Slot(), base64.StdEncoding.AppendEncode(nil, secret)), nil
}
