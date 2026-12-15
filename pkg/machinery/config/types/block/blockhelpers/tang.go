// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package blockhelpers

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ValidateTang checks the Tang server URL and trusted SHA-256 signing key thumbprint.
func ValidateTang(endpoint, thumbprint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(endpoint, "?#") {
		return errors.New("Tang URL must be an absolute HTTP or HTTPS URL without credentials, query, or fragment")
	}

	digest, err := base64.RawURLEncoding.Strict().DecodeString(thumbprint)
	if err != nil || len(thumbprint) != base64.RawURLEncoding.EncodedLen(sha256.Size) || len(digest) != sha256.Size {
		return errors.New("Tang signing key thumbprint must be an unpadded base64url SHA-256 digest")
	}

	return nil
}

// ValidateTangSlot checks the LUKS2 keyslot used for a Tang binding.
func ValidateTangSlot(slot int) error {
	if slot < 0 || slot > 31 {
		return fmt.Errorf("Tang key slot %d is outside the LUKS2 range (0-31)", slot)
	}

	return nil
}
