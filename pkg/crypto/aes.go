package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// EncryptAES returns a random nonce followed by the ciphertext and GCM tag.
func EncryptAES(plaintext, key []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, plaintext, nil), nil
}

func DecryptAES(ciphertext, key []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nil, ciphertext, nil)
}
