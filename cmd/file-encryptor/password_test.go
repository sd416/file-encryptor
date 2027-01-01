package main

import (
	"os"
	"strings"
	"testing"
)

func TestPasswordLine(t *testing.T) {
	for _, input := range []string{" a secret \nignored", " a secret \r\n", " a secret "} {
		if got, err := passwordLine(strings.NewReader(input)); err != nil || got != " a secret " {
			t.Errorf("unexpected password line: %v", err)
		}
	}
	for _, input := range []string{"", "\n", strings.Repeat("a", 70000)} {
		if _, err := passwordLine(strings.NewReader(input)); err == nil {
			t.Error("unexpected password accepted")
		}
	}
}

func TestRejectOverlappingInputs(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, file := range []string{"a", "a.enc"} {
		if err := os.WriteFile(file, []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range []*CLIArgs{
		{Encrypt: true, Force: true, Files: []string{"a", "a.enc"}},
		{Encrypt: true, Force: true, Files: []string{"a"}, Key: "a.enc"},
		{Encrypt: true, PasswordStdin: true, Files: []string{"a"}, Key: "a.enc"},
	} {
		if err := ValidateArgs(args, DefaultConfig()); err == nil {
			t.Error("accepted conflicting arguments")
		}
	}
}
