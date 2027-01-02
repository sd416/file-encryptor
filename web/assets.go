//go:build web

// Package web bundles the browser client, including the Go runtime built
// alongside the engine by make web-assets. Only these files may be served.
package web

import "embed"

//go:embed templates/index.html static/css/app.css static/js/app.js static/js/worker.js static/folder.svg static/engine.wasm static/wasm_exec.js
var Assets embed.FS
