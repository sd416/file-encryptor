package crypto

import (
	"bytes"
	"os"
	"testing"
)

func TestKeyWrapping(t *testing.T) {
	enc, _ := NewPasswordEncryptor("test password")
	dec, _ := NewPasswordDecryptor("test password")
	key := bytes.Repeat([]byte{42}, 32)
	a, err := enc.EncryptKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := enc.EncryptKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("repeated key record")
	}
	got, err := dec.DecryptKey(a)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal("key round trip failed", err)
	}
	a[len(a)-1] ^= 1
	if _, err := dec.DecryptKey(a); err == nil {
		t.Error("accepted invalid tag")
	}
	if _, err := dec.DecryptKey(nil); err == nil {
		t.Error("accepted empty key")
	}
}

func TestKeyCollision(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := writeNewKey("key", []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeNewKey("key", []byte("second"), 0600); err == nil {
		t.Fatal("key replaced")
	}
	if data, err := os.ReadFile("key"); err != nil || string(data) != "first" {
		t.Fatal("original key lost")
	}
}
