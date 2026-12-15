package clevis

import (
	"crypto"
	"encoding/json"

	"github.com/lestrrat-go/jwx/v3/jwe"
)

func init() {
	jwe.RegisterCustomField("clevis", json.RawMessage{})
}

// encrypter is an interface to implement pins encrypt functionality
type encrypter interface {
	// Encrypt accepts a plaintext as input and provides encrypted output
	encrypt(input []byte) ([]byte, error)
}

// decrypter is an interface to implement pins decrypt functionality
type decrypter interface {
	// RecoverKey reconstructs a key for the given pin decrypter
	recoverKey(msg *jwe.Message) ([]byte, error)
}

const defaultThpAlgo = crypto.SHA256
