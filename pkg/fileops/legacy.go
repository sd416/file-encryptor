package fileops

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"file-encryptor/pkg/crypto"
)

const legacyHashSize = 2 * sha256.Size

// Read-only compatibility with 4.1. The length prefix was already consumed.
// Ignore the old extension field. File contents must never select a destination.
func decryptLegacy(in io.Reader, out io.Writer, dec crypto.Decryptor) error {
	var expected [legacyHashSize]byte
	if _, err := io.ReadFull(in, expected[:]); err != nil {
		return err
	}
	if _, err := readField(in, 1024); err != nil {
		return err
	}
	wrapped, err := readField(in, maxWrappedKey)
	if err != nil {
		return err
	}
	var key []byte
	if password, ok := dec.(*crypto.PasswordDecryptor); ok {
		key, err = password.DecryptLegacyKey(wrapped)
	} else {
		key, err = dec.DecryptKey(wrapped)
	}
	if err != nil {
		return err
	}
	defer clear(key)
	if len(key) != 32 {
		return errors.New("invalid legacy file key size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	var iv [aes.BlockSize]byte
	if _, err := io.ReadFull(in, iv[:]); err != nil {
		return err
	}
	h := sha256.New()
	reader := &cipher.StreamReader{S: cipher.NewCTR(block, iv[:]), R: in}
	if _, err := io.Copy(io.MultiWriter(out, h), reader); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != string(expected[:]) {
		return errors.New("file integrity check failed: legacy hash mismatch")
	}
	return nil
}
