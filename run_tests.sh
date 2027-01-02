#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
go test -race -cover ./...
make web-assets
go test -race -tags web ./cmd/file-encryptor
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
go build -o "$work/file-encryptor" ./cmd/file-encryptor
go build -tags web -o "$work/file-encryptor-web" ./cmd/file-encryptor
cp Makefile "$work/"
cd "$work"
# Guard against reintroducing cleanup patterns that match user data.
mkdir bin
for f in archive.enc key_private_123.key test_notes.txt bin/keep.enc; do
    printf 'preserve' > "$f"
done
make clean
for f in archive.enc key_private_123.key test_notes.txt bin/keep.enc; do
    test "$(cat "$f")" = preserve
done
./file-encryptor --version
./file-encryptor-web --version
printf 'test file\0with binary data\n' > sample.bin
cp sample.bin original
for flag in -p --password; do
    if ./file-encryptor -e "$flag" dummy-argument sample.bin > rejection.log 2>&1; then exit 1; fi
    grep -q -- '--password-stdin' rejection.log
    if grep -q dummy-argument rejection.log; then exit 1; fi
done
test ! -e sample.bin.enc
password() { printf '%s\n' 'regression test only'; }
password | ./file-encryptor -e --password-stdin sample.bin
cp sample.bin.enc encrypted
if password | ./file-encryptor -e --password-stdin sample.bin; then exit 1; fi
cmp encrypted sample.bin.enc
if printf 'wrong password\n' | ./file-encryptor -d --password-stdin --force sample.bin.enc; then exit 1; fi
cmp original sample.bin
printf 'keep this output' > sample.bin
if password | ./file-encryptor -d --password-stdin sample.bin.enc; then exit 1; fi
test "$(cat sample.bin)" = 'keep this output'
password | ./file-encryptor -d --password-stdin --force sample.bin.enc
cmp original sample.bin
./file-encryptor --generate-keys --key-name regression
./file-encryptor -e -k regression_public_*.pub original
mv original reference
./file-encryptor -d -k regression_private_*.key original.enc
cmp reference original
echo 'CLI regression checks passed'
