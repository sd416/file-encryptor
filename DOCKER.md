# File Encryptor in Docker

The 4.3 image provides the CLI and browser interface. It runs as UID 1001 in `/data`. Mount only your working directory. On Linux, use `--user "$(id -u):$(id -g)"` if needed for write access.

The runtime image contains the static executable, default configuration and CA certificates. It has no shell or package manager. Run commands directly through the image entrypoint. The numeric user and group are both 1001.

## Local browser interface

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/sd416/file-encryptor:4.3 --web --web-host 0.0.0.0
```

Open http://127.0.0.1:8080. The browser processes files on your device. No volume mount is needed for the web interface.

## Interactive use

```bash
image=ghcr.io/sd416/file-encryptor:4.3
docker pull "$image"
docker run --rm -it -v "$PWD:/data" "$image" -e report.pdf
mkdir recovered
cp report.pdf.enc recovered/
docker run --rm -it -v "$PWD:/data" "$image" -d recovered/report.pdf.enc
```

The prompt hides your password. Existing outputs are protected unless you specify `--force`. See the [upgrade notes](CHANGELOG.md) for file compatibility.

## Automation

Use `-i` without a terminal for standard input. Redirect the password from a protected file outside the mounted directory.

```bash
docker run --rm -i -v "$PWD:/data" "$image" -e --password-stdin file1.txt file2.pdf < /run/secrets/file_password
```

## RSA keys

```bash
docker run --rm -v "$PWD:/data" "$image" --generate-keys --key-name archive
docker run --rm -v "$PWD:/data" "$image" -e -k archive_public_YYYYMMDDhhmmss.pub sample.txt
```

Replace the timestamped name with the actual public key filename. Protect the private key and keep a backup.

## Local build

```bash
docker build -t file-encryptor:4.3 .
docker run --rm file-encryptor:4.3 --version
```
