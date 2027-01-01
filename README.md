# File Encryptor 4.3

Encrypt files locally in a browser or on the command line with a password or an RSA public key. The Go CLI streams large files, supports batches and preserves the source files.

**Upgrading from 4.1?** See the [4.2 release notes](CHANGELOG.md) before updating your scripts. Older versions cannot read new files.

## Installation

Download the binary for your platform from [GitHub Releases](https://github.com/sd416/file-encryptor/releases). Verify the download against the accompanying `SHA256SUMS`. For containers, see the [Docker guide](DOCKER.md).

To build from source with Go 1.27.5 or later, run the following commands.

```bash
git clone https://github.com/sd416/file-encryptor.git
cd file-encryptor
make build
./bin/file-encryptor --version
```

## Usage

### Passwords

The terminal prompt hides input and asks for confirmation when encrypting. Keep your password safe. You will need it to recover your files.

```bash
./bin/file-encryptor -e document.pdf
# Output is document.pdf.enc. The source is unchanged.

# Restore in a separate directory to avoid replacing the original.
mkdir recovered
cp document.pdf.enc recovered/
./bin/file-encryptor -d recovered/document.pdf.enc
```

For unattended jobs, pass one password line through standard input. Keep the secret file private and outside the data directory. The CLI rejects `-p` and `--password` to keep secrets out of shell history and process arguments.

```bash
./bin/file-encryptor -e --password-stdin report.pdf < /run/secrets/file_password
```

### RSA keys

```bash
./bin/file-encryptor --generate-keys --key-name archive
# Use the actual timestamped filenames printed by the command.
./bin/file-encryptor -e -k archive_public_YYYYMMDDhhmmss.pub picture.jpg
mkdir -p recovered
cp picture.jpg.enc recovered/
./bin/file-encryptor -d -k archive_private_YYYYMMDDhhmmss.key recovered/picture.jpg.enc
```

Keep a protected backup of the private key. The CLI writes a PEM private key and an OpenSSH public key. You can also generate keys and encrypt in one operation with `--generate-keys -e`.

### Batches and output safety

```bash
./bin/file-encryptor -e --timeout 10m file1.txt file2.jpg file3.pdf
./bin/file-encryptor -d --force document.pdf.enc
./bin/file-encryptor --help
```

Decryption removes the final `.enc` from the current filename. By default an existing output causes an error. **Use `--force` only to intentionally replace an existing output.** A failed password check, interrupted copy or failed integrity check leaves the existing output intact. A batch commits each file independently.

The destination needs space for a temporary copy. The default no-overwrite mode requires filesystem hard link support. On unsupported filesystems, work in a directory on a filesystem that supports hard links. A forced process kill or power loss can leave a private temporary file behind.

### Browser interface

The 4.3 release binaries include the web interface. Run the binary with `--web` and open the displayed loopback URL. To build it yourself, use the following commands.

```bash
make build-web
./bin/file-encryptor-web --web
```

- **Encrypt** one or more files with a password or RSA public key. Download each resulting `.enc` file.
- **Decrypt** with the same password or matching unencrypted private key. Files from 4.1 and 4.2 are supported. The 4.2 CLI can open files produced by this interface.
- **Generate keys** creates a 4096-bit RSA pair in your browser. Save both downloads. The PEM private key is unencrypted. Keep it private and backed up.

Use a current browser with WebAssembly and Web Crypto on loopback or a trusted HTTPS origin. Only use an app served by a host you trust. The local server serves embedded assets and health information. It rejects uploads. The browser runs the CLI file format code in a worker, keeps pending results in browser-managed storage, and releases download links on reset or page exit. Files already downloaded remain on your device.

The browser accepts 100 files per batch, up to 128 MiB for encryption or 130 MiB for decryption to allow for encryption overhead. Key files are limited to 1 MiB. Results appear only when every file succeeds. Cancelling discards the batch. Use the CLI for larger jobs.

## Development

### Build Targets
```bash
make build          # Build CLI version
make build-web      # Build with web UI
make test           # Run Go tests
./run_tests.sh      # Include web build, race checks and CLI regression tests
npm ci              # Browser test dependency only
npx playwright install chromium
make browser-test   # Test the embedded app and CLI together
make lint           # Run linters
make clean          # Clean build artifacts
make dev-setup      # Setup development environment
```

### Project Structure
```
file-encryptor/
├── cmd/file-encryptor/     # CLI and local web server
├── cmd/browser/            # WebAssembly bindings
├── pkg/                    # Core packages
│   ├── crypto/            # Encryption logic
│   ├── logging/           # Logging utilities
│   └── fileops/           # Shared streaming file format and disk operations
├── web/                   # Web UI assets
│   ├── templates/         # HTML templates
│   └── static/           # CSS, JS, images
├── Makefile              # Build automation
└── README.md            # This file
```

## File format and compatibility

New files have a versioned `FENC` header and a random 256-bit file key. [Tink Streaming AEAD](https://developers.google.com/tink/streaming-aead) handles AES-256-GCM with HKDF-SHA-256 and 1 MiB ciphertext segments. The header, including the wrapped file key, is authenticated as associated data. The filename remains visible on disk.

- Passwords use PBKDF2-HMAC-SHA-256 with a random 16-byte salt and 600,000 iterations to derive the AES-256-GCM wrapping key.
- RSA uses OAEP with SHA-256. Generated keys are 4096 bits.
- The read-only 4.1 decoder supports the older AES-CTR format and checks its SHA-256 checksum. Old files retain their original protection until you re-encrypt them.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Guidelines
- Follow Go best practices and conventions
- Add tests for new functionality
- Update documentation as needed
- Ensure all tests pass before submitting

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

This tool is provided as-is, without any warranties. Always ensure you have backups of your important files before encryption. Test the tool with non-critical files first to ensure it meets your requirements.

## Support

- **Documentation**: Check this README and inline help (`--help`)
- **Issues**: Report bugs via GitHub Issues
- **Feature Requests**: Submit enhancement ideas via GitHub Issues
- **Security**: Report security issues privately via email
