package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// MaxPilotKeys bounds the current LAN pilot, not the product's device count.
const MaxPilotKeys = 1024

// ParsePilotFingerprints accepts distinct explicitly approved keys.
// Never accept wildcard admission.
func ParsePilotFingerprints(primary string, additional ...string) (map[[sha256.Size]byte]struct{}, error) {
	if len(additional) >= MaxPilotKeys {
		return nil, errors.New("pilot fingerprint capacity exceeded")
	}
	keys := make(map[[sha256.Size]byte]struct{}, 1+len(additional))
	for _, value := range append([]string{primary}, additional...) {
		raw, err := hex.DecodeString(value)
		if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != value {
			return nil, errors.New("pilot fingerprint must be 64 lowercase hex characters")
		}
		var fp [sha256.Size]byte
		copy(fp[:], raw)
		if _, exists := keys[fp]; exists {
			return nil, errors.New("duplicate pilot fingerprint")
		}
		keys[fp] = struct{}{}
	}
	return keys, nil
}
