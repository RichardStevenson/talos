package clevis

import (
	"crypto"
	"encoding/json"

	"github.com/lestrrat-go/jwx/v3/jwe"
)

func init() {
	jwe.RegisterCustomField("clevis", json.RawMessage{})
}

const defaultThpAlgo = crypto.SHA256
