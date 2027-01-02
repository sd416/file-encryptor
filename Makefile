.PHONY: build test lint clean install coverage docker help web-assets build-web build-all browser-test release

# Build variables
BINARY_NAME=file-encryptor
BUILD_DIR=bin
VERSION?=4.3
GIT_COMMIT?=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME?=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS=-ldflags "-X main.Version=$(VERSION) -X main.GitCommit=$(GIT_COMMIT) -X main.BuildTime=$(BUILD_TIME)"

# Default target
all: build

# Build the application
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/file-encryptor
	@echo "Built $(BUILD_DIR)/$(BINARY_NAME)"

# Build with web UI
web-assets:
	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o web/static/engine.wasm ./cmd/browser
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" web/static/wasm_exec.js

browser-test: build-web build
	npm test

build-web: web-assets
	@echo "Building $(BINARY_NAME) with web UI..."
	@mkdir -p $(BUILD_DIR)
	go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-web ./cmd/file-encryptor
	@echo "Built $(BUILD_DIR)/$(BINARY_NAME)-web"

# Run tests
test:
	@echo "Running tests..."
	go test -v -race ./...

# Run tests with coverage
coverage:
	@echo "Running tests with coverage..."
	go test -v -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

# Lint the code
lint:
	@echo "Running linters..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not found. Install it with: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest"; \
		go vet ./...; \
		gofmt -l cmd pkg; \
	fi

# Security scan
security:
	@echo "Running security scan..."
	@if command -v gosec >/dev/null 2>&1; then \
		gosec ./...; \
	else \
		echo "gosec not found. Install it with: go install github.com/securecodewarrior/gosec/v2/cmd/gosec@latest"; \
	fi

# Clean build artifacts
clean:
	@echo "Cleaning..."
	rm -f web/static/engine.wasm web/static/wasm_exec.js bin/file-encryptor bin/file-encryptor-web bin/file-encryptor-linux-amd64 \
        bin/file-encryptor-darwin-amd64 bin/file-encryptor-darwin-arm64 bin/file-encryptor-linux-arm64 \
        bin/file-encryptor-windows-amd64.exe coverage.out coverage.html

# Install the binary
install: build
	@echo "Installing $(BINARY_NAME) to /usr/local/bin..."
	sudo cp $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/
	@echo "Installed successfully!"

# Build Docker image
docker:
	@echo "Building Docker image..."
	docker build -t $(BINARY_NAME):$(VERSION) .

# Run the test suite script
test-suite:
	@echo "Running comprehensive test suite..."
	./run_tests.sh

# Development setup
dev-setup:
	@echo "Setting up development environment..."
	go mod tidy
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "Installing golangci-lint..."; \
		go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest; \
	fi
	@if ! command -v gosec >/dev/null 2>&1; then \
		echo "Installing gosec..."; \
		go install github.com/securecodewarrior/gosec/v2/cmd/gosec@latest; \
	fi

# Release build (optimized)
release: web-assets
	@echo "Building release version..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -tags web -trimpath $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/file-encryptor
	@echo "Release build complete: $(BUILD_DIR)/$(BINARY_NAME)"

# Cross-platform builds
build-all: web-assets
	@echo "Building for multiple platforms..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./cmd/file-encryptor
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 ./cmd/file-encryptor
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 ./cmd/file-encryptor
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 ./cmd/file-encryptor
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags web $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe ./cmd/file-encryptor
	@echo "Cross-platform builds complete!"

# Show help
help:
	@echo "Available targets:"
	@echo "  build       - Build the application"
	@echo "  build-web   - Build the application with web UI"
	@echo "  browser-test - Test the browser and CLI with Playwright"
	@echo "  test        - Run tests"
	@echo "  coverage    - Run tests with coverage report"
	@echo "  lint        - Run code linters"
	@echo "  security    - Run security scan"
	@echo "  clean       - Clean build artifacts"
	@echo "  install     - Install binary to /usr/local/bin"
	@echo "  docker      - Build Docker image"
	@echo "  test-suite  - Run comprehensive test suite"
	@echo "  dev-setup   - Set up development environment"
	@echo "  release     - Build optimized release version"
	@echo "  build-all   - Build for multiple platforms"
	@echo "  help        - Show this help message"
