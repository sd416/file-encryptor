package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

func readPassword(stdin *os.File, fromStdin, confirm bool) (string, error) {
	if fromStdin {
		if term.IsTerminal(int(stdin.Fd())) {
			return "", errors.New("use --password-stdin with a pipe or redirected file only")
		}
		return passwordLine(stdin)
	}
	fd := int(stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("no terminal available: use --password-stdin or --key")
	}
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(os.Stderr, prompt)
		p, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return p, err
	}
	p, err := read("Password: ")
	defer clear(p)
	if err != nil {
		return "", err
	}
	if confirm {
		again, err := read("Confirm password: ")
		defer clear(again)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(p, again) {
			return "", errors.New("passwords do not match")
		}
	}
	return string(p), nil
}

func passwordLine(r io.Reader) (string, error) {
	// Read a single line, preserving spaces and accepting LF, CRLF or EOF.
	s := bufio.NewScanner(r)
	if !s.Scan() {
		if err := s.Err(); err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return "", errors.New("no password on stdin")
	}
	defer clear(s.Bytes())
	if len(s.Bytes()) == 0 {
		return "", errors.New("empty password")
	}
	return s.Text(), nil
}
