//go:build js && wasm

// Browser bindings for the same streaming file operations used by the CLI.
// Each batch runs in a disposable Web Worker with synchronous Blob reads.
package main

import (
	"bufio"
	"errors"
	"io"
	"syscall/js"

	"file-encryptor/pkg/crypto"
	"file-encryptor/pkg/fileops"
)

type source struct {
	read      js.Value
	remaining int
}

func (s *source) Read(p []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.EOF
	}
	size := min(len(p), s.remaining)
	n := js.CopyBytesToGo(p, s.read.Invoke(size))
	if n != size {
		return n, io.ErrUnexpectedEOF
	}
	s.remaining -= n
	return n, nil
}

type sink struct{ appendPart js.Value }

func (s sink) Write(p []byte) (int, error) {
	part := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(part, p)
	s.appendPart.Invoke(part)
	return len(p), nil
}

func transform(job js.Value, in io.Reader, out io.Writer) error {
	encrypt := job.Get("mode").String() == "encrypt"
	key := job.Get("key")
	if !key.IsNull() {
		data := make([]byte, key.Length())
		defer clear(data)
		js.CopyBytesToGo(data, key)
		if encrypt {
			enc, err := crypto.ParseRSAEncryptor(data)
			if err != nil {
				return errors.New("Choose an RSA public key in PEM or OpenSSH format.")
			}
			return fileops.EncryptStream(in, out, enc)
		}
		dec, err := crypto.ParseRSADecryptor(data)
		if err != nil {
			return errors.New("Choose an unencrypted RSA private key in PEM or OpenSSH format.")
		}
		return fileops.DecryptStream(in, out, dec)
	}
	password := job.Get("password").String()
	if encrypt {
		enc, err := crypto.NewPasswordEncryptor(password)
		if err != nil {
			return err
		}
		return fileops.EncryptStream(in, out, enc)
	}
	dec, err := crypto.NewPasswordDecryptor(password)
	if err != nil {
		return err
	}
	return fileops.DecryptStream(in, out, dec)
}

func process(_ js.Value, args []js.Value) (result any) {
	// FileReaderSync throws if the underlying file becomes unavailable.
	defer func() {
		if recover() != nil {
			result = "Could not read or process the file. Select it again and retry."
		}
	}()
	in := &source{args[1], args[0].Get("size").Int()}
	if err := transform(args[0], bufio.NewReaderSize(in, 256<<10), sink{args[2]}); err != nil {
		return err.Error()
	}
	return nil
}

func main() {
	js.Global().Set("processFile", js.FuncOf(process))
	select {}
}
