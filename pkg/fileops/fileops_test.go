package fileops

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"file-encryptor/pkg/crypto"
)

func write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func noTemps(t *testing.T) {
	t.Helper()
	if matches, err := filepath.Glob(".file-encryptor-*"); err != nil || len(matches) > 0 {
		t.Fatalf("temporary files: %v (%v)", matches, err)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Chdir(t.TempDir())
	enc, _ := crypto.NewPasswordEncryptor("test password")
	dec, _ := crypto.NewPasswordDecryptor("test password")
	for _, n := range []int{0, 1, segmentSize - 56, 2*segmentSize + 13} {
		data := bytes.Repeat([]byte{0, 1, 255}, n/3+1)[:n]
		write(t, "sample.data", data)
		opt := Options{Force: true}
		if err := opt.Encrypt(t.Context(), "sample.data", "sample.data.enc", enc); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(read(t, "sample.data.enc"), []byte(magic)) {
			t.Fatal("missing format marker")
		}
		if err := opt.Decrypt(t.Context(), "sample.data.enc", "restored", dec); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read(t, "restored"), data) {
			t.Errorf("round trip failed for %d bytes", n)
		}
		info, err := os.Stat("restored")
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Error("plaintext permissions too broad")
		}
	}
	noTemps(t)
}

func TestFailedOperationsPreserveDestination(t *testing.T) {
	t.Chdir(t.TempDir())
	enc, _ := crypto.NewPasswordEncryptor("test password")
	dec, _ := crypto.NewPasswordDecryptor("test password")
	wrong, _ := crypto.NewPasswordDecryptor("wrong password")
	write(t, "source", bytes.Repeat([]byte("A"), segmentSize+128))
	if err := EncryptFile("source", "encrypted", enc, nil); err != nil {
		t.Fatal(err)
	}
	original := read(t, "encrypted")
	write(t, "destination", []byte("keep me"))
	assertSafe := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected failure")
		}
		if string(read(t, "destination")) != "keep me" {
			t.Fatal("existing output was changed")
		}
		noTemps(t)
	}
	assertSafe(EncryptFile("source", "destination", enc, nil))
	assertSafe(DecryptFile("encrypted", "destination", dec, nil))
	force := Options{Force: true}
	assertSafe(force.Decrypt(t.Context(), "encrypted", "destination", wrong))
	if err := DecryptFile("encrypted", "absent", wrong, nil); err == nil {
		t.Fatal("wrong password succeeded")
	}
	if _, err := os.Stat("absent"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial output published")
	}
	for _, offset := range []int{4, 10, len(original) - 1} {
		damaged := bytes.Clone(original)
		damaged[offset] ^= 1
		write(t, "damaged", damaged)
		assertSafe(force.Decrypt(t.Context(), "damaged", "destination", dec))
	}
	for _, data := range [][]byte{original[:len(original)-1], original[:2], []byte(magic + "\xff\xff\xff\xff"), append([]byte{0, 0, 0, 64}, bytes.Repeat([]byte{255}, 68)...)} {
		write(t, "bad", data)
		assertSafe(force.Decrypt(t.Context(), "bad", "destination", dec))
	}
	assertSafe(force.Encrypt(t.Context(), "destination", "destination", enc))
	if err := os.Symlink("destination", "alias"); err == nil {
		assertSafe(force.Encrypt(t.Context(), "source", "alias", enc))
	}
	if !bytes.Equal(read(t, "encrypted"), original) {
		t.Error("encrypted input was changed")
	}
}

func TestPublishRaceAndCancellation(t *testing.T) {
	t.Chdir(t.TempDir())
	write(t, "source", []byte("source"))
	opt := Options{}
	err := opt.transform(t.Context(), "source", "out", func(in io.Reader, out io.Writer) error {
		write(t, "out", []byte("competitor"))
		_, err := io.Copy(out, in)
		return err
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("no-clobber race: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opt.Force = true
	err = opt.transform(ctx, "source", "out", func(in io.Reader, out io.Writer) error {
		_, err := io.Copy(out, in)
		cancel()
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if string(read(t, "out")) != "competitor" {
		t.Fatal("destination replaced")
	}
	noTemps(t)
}

func TestRead41(t *testing.T) {
	t.Chdir(t.TempDir())
	// Fixed file from the 4.1 writer, with a .txt extension in its header.
	data, err := base64.StdEncoding.DecodeString("AAAAQDUxNmFkN2IzODhiMjFlMDVlOGM1NjIyOWYwNjNkMTEyZTcwYTJmZWE0NWZkZDM1N2U4ZmY0NGU2YTViY2U2ODkAAAAELnR4dAAAAGDU6DWcK/6sOJ4cuNU2SpRvbphbgdJh9FBNW/boUmlcRUox+yBy9EtRlveCs20kFEKUejXahw/JZwVR3LKsQbvaF3LOUquHNySV2jIDzoobHyWSplyH++UyApEu0+tPRQkluagko7x/dijz+VPjEUMDqI2iwxDGkrJcZoXK9AYJ+Ys=")
	if err != nil {
		t.Fatal(err)
	}
	write(t, "archive.enc", data)
	dec, _ := crypto.NewPasswordDecryptor("Example1234")
	if err := DecryptFile("archive.enc", "chosen.bin", dec, nil); err != nil {
		t.Fatal(err)
	}
	if string(read(t, "chosen.bin")) != "original content\n" {
		t.Fatal("legacy read failed")
	}
	data[len(data)-1] ^= 1
	write(t, "archive.enc", data)
	opt := Options{Force: true}
	if err := opt.Decrypt(t.Context(), "archive.enc", "chosen.bin", dec); err == nil {
		t.Fatal("accepted corrupted legacy data")
	}
	if string(read(t, "chosen.bin")) != "original content\n" {
		t.Fatal("legacy failure changed destination")
	}
	noTemps(t)
}
