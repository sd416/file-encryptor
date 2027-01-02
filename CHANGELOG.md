# File Encryptor 4.3

- Run `--web` on a release binary for local browser encryption, decryption and RSA-4096 key generation. The web UI and Go WebAssembly engine are embedded in the binary.
- The browser reads 4.1 and 4.2 files and writes the 4.2 format. It supports batch selection, progress, cancellation, individual downloads and light and dark themes.
- Removed placeholder upload and key-generation endpoints and the unused Gin API. The server only accepts GET and HEAD requests. It does not receive files or credentials from the app.
- The browser accepts up to 100 files totaling 128 MiB for encryption or 130 MiB for decryption. The CLI remains available for larger files.
- Added Playwright interoperability and local-only request checks.

# File Encryptor 4.2

## Upgrade notes

- **Password arguments have been removed.** Omit the password for a hidden terminal prompt. In scripts, use `--password-stdin` with a pipe or redirected secret file.
- **Outputs are protected by default.** Use `--force` only when you intend to replace a file. Each file is committed separately after successful processing. Failed operations preserve existing files.
- **New files require 4.2 or later.** This release reads 4.1 password and RSA files. Keep the original encrypted files and keys until you have checked the restored data. Decryption removes the last `.enc` suffix from the current name and ignores filename metadata in old files.
- The CLI now uses streaming AES-256-GCM with authenticated headers and a versioned format. Password-based key wrapping uses AES-256-GCM and PBKDF2-HMAC-SHA-256 with 600,000 iterations. RSA key wrapping uses OAEP with SHA-256.
- Cleanup targets preserve user data and keys. Tests use isolated working directories and cover corruption, incorrect passwords, collisions, cancellation, and legacy compatibility.
- Updated Go to 1.27.5, refreshed dependencies and build workflows, and added native macOS and Linux ARM64 downloads.

The release binaries are CLI tools. The optional web interface remains a prototype. Use the CLI for file operations.
