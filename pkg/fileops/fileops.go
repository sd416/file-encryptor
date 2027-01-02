package fileops

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"file-encryptor/pkg/crypto"
	"file-encryptor/pkg/logging"

	"github.com/tink-crypto/tink-go/v2/streamingaead/subtle"
)

// The version fixes the key wrapping parameters and ciphertext segment size.
// The complete header is authenticated as associated data. Filenames stay local.
const (
	magic         = "FENC\x01"
	segmentSize   = 1 << 20
	maxWrappedKey = 16 << 10
)

type Options struct {
	Force bool
}

func EncryptFile(input, output string, enc crypto.Encryptor, logger *logging.Logger) error {
	return Options{}.Encrypt(context.Background(), input, output, enc)
}

func DecryptFile(input, output string, dec crypto.Decryptor, logger *logging.Logger) error {
	return Options{}.Decrypt(context.Background(), input, output, dec)
}

func (o Options) Encrypt(ctx context.Context, input, output string, enc crypto.Encryptor) error {
	return o.transform(ctx, input, output, func(in io.Reader, out io.Writer) error {
		return EncryptStream(in, out, enc)
	})
}

// EncryptStream uses the same file format on disk and in the browser.
// Callers must discard all output if the stream returns an error.
func EncryptStream(in io.Reader, out io.Writer, enc crypto.Encryptor) error {
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	wrapped, err := enc.EncryptKey(key)
	if err != nil {
		return fmt.Errorf("wrap file key: %w", err)
	}
	if len(wrapped) == 0 || len(wrapped) > maxWrappedKey {
		return errors.New("invalid wrapped key size")
	}
	header := fileHeader(wrapped)
	if _, err := out.Write(header); err != nil {
		return err
	}
	stream, err := subtle.NewAESGCMHKDF(key, "SHA256", 32, segmentSize, 0)
	if err != nil {
		return err
	}
	w, err := stream.NewEncryptingWriter(out, header)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	return w.Close()
}

func (o Options) Decrypt(ctx context.Context, input, output string, dec crypto.Decryptor) error {
	return o.transform(ctx, input, output, func(in io.Reader, out io.Writer) error {
		return DecryptStream(in, out, dec)
	})
}

// DecryptStream uses the same file format on disk and in the browser.
// Callers must discard all output if the stream returns an error.
func DecryptStream(in io.Reader, out io.Writer, dec crypto.Decryptor) error {
	var prefix [4]byte
	if _, err := io.ReadFull(in, prefix[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(prefix[:]) == legacyHashSize {
		return decryptLegacy(in, out, dec)
	}
	if string(prefix[:]) != magic[:4] {
		return errors.New("unrecognized file format")
	}
	var version [1]byte
	if _, err := io.ReadFull(in, version[:]); err != nil {
		return err
	}
	if version[0] != magic[4] {
		return errors.New("unsupported file format version")
	}
	wrapped, err := readField(in, maxWrappedKey)
	if err != nil {
		return err
	}
	header := fileHeader(wrapped)
	key, err := dec.DecryptKey(wrapped)
	if err != nil {
		return fmt.Errorf("unwrap file key: %w", err)
	}
	defer clear(key)
	if len(key) != 32 {
		return errors.New("invalid file key size")
	}
	stream, err := subtle.NewAESGCMHKDF(key, "SHA256", 32, segmentSize, 0)
	if err != nil {
		return err
	}
	reader, err := stream.NewDecryptingReader(in, header)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, reader)
	return err
}

func fileHeader(wrapped []byte) []byte {
	header := binary.BigEndian.AppendUint32([]byte(magic), uint32(len(wrapped)))
	return append(header, wrapped...)
}

func readField(r io.Reader, limit uint32) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > limit {
		return nil, errors.New("invalid file header length")
	}
	data := make([]byte, length)
	_, err := io.ReadFull(r, data)
	return data, err
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Publish only fully written, verified files. A hard link makes no-overwrite
// atomic even when another worker creates the destination during processing.
func (o Options) transform(ctx context.Context, input, output string, process func(io.Reader, io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	in, err := os.Open(input)
	if err != nil {
		return err
	}
	defer in.Close()
	source, err := in.Stat()
	if err != nil {
		return err
	}
	if !source.Mode().IsRegular() {
		return errors.New("input must be a regular file")
	}
	if existing, err := os.Lstat(output); err == nil {
		if !existing.Mode().IsRegular() || os.SameFile(source, existing) {
			return fmt.Errorf("refusing unsafe destination %q", output)
		}
		if !o.Force {
			return fmt.Errorf("%q already exists (use --force to replace): %w", output, os.ErrExist)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(output), ".file-encryptor-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	defer tmp.Close()
	if err := process(contextReader{ctx, in}, tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.Force {
		return os.Rename(name, output)
	}
	return os.Link(name, output)
}
