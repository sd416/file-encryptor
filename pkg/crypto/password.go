package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const (
	saltSize   = 16
	iterations = 600000
	keySize    = 32
)

type PasswordEncryptor struct{ password string }
type PasswordDecryptor struct{ password string }

func NewPasswordEncryptor(password string) (*PasswordEncryptor, error) {
	if len(password) < 8 {
		return nil, errors.New("password must be at least 8 bytes long")
	}
	return &PasswordEncryptor{password: password}, nil
}

func NewPasswordDecryptor(password string) (*PasswordDecryptor, error) {
	if len(password) < 8 {
		return nil, errors.New("password must be at least 8 bytes long")
	}
	return &PasswordDecryptor{password: password}, nil
}

func (e *PasswordEncryptor) EncryptKey(key []byte) ([]byte, error) {
	if len(key) != keySize {
		return nil, errors.New("invalid file key size")
	}
	salt := make([]byte, saltSize)
	rand.Read(salt)
	wrappingKey, err := pbkdf2.Key(sha256.New, e.password, salt, iterations, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)
	wrapped, err := EncryptAES(key, wrappingKey)
	if err != nil {
		return nil, err
	}
	return append(salt, wrapped...), nil
}

func (d *PasswordDecryptor) DecryptKey(data []byte) ([]byte, error) {
	if len(data) != saltSize+12+keySize+16 {
		return nil, errors.New("invalid password key record")
	}
	wrappingKey, err := pbkdf2.Key(sha256.New, d.password, data[:saltSize], iterations, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)
	key, err := DecryptAES(data[saltSize:], wrappingKey)
	if err != nil {
		return nil, errors.New("incorrect password or damaged key record")
	}
	return key, nil
}

// DecryptLegacyKey is only used by the pre-4.2 reader.
func (d *PasswordDecryptor) DecryptLegacyKey(data []byte) ([]byte, error) {
	const offset = saltSize + aes.BlockSize
	if len(data) != offset+keySize+sha256.Size {
		return nil, errors.New("invalid legacy password key record")
	}
	derived, err := pbkdf2.Key(sha256.New, d.password, data[:saltSize], 100000, keySize*2)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	encrypted := data[offset : offset+keySize]
	h := hmac.New(sha256.New, derived[keySize:])
	h.Write(encrypted)
	if !hmac.Equal(data[offset+keySize:], h.Sum(nil)) {
		return nil, errors.New("incorrect password or damaged key record")
	}
	block, err := aes.NewCipher(derived[:keySize])
	if err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	cipher.NewCTR(block, data[saltSize:offset]).XORKeyStream(key, encrypted)
	return key, nil
}
