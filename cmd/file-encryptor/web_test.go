//go:build web

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedWeb(t *testing.T) {
	t.Chdir(t.TempDir())
	h := webHandler()
	for path, content := range map[string]string{"/": "text/html", "/static/engine.wasm": "application/wasm", "/static/wasm_exec.js": "javascript", "/static/js/worker.js": "javascript", "/static/folder.svg": "image/svg+xml", "/health": "application/json"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), content) || w.Body.Len() == 0 {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("unexpected security headers on %s", path)
		}
	}
	for _, path := range []string{"/api/v1/encrypt", "/api/v1/decrypt", "/api/v1/generate-keys", "/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("accepted upload to %s", path)
		}
	}
	for _, path := range []string{"/static/", "/static/js/", "/static/missing.js", "/api/v1/config", "/go.mod"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Errorf("%s: got %d", path, w.Code)
		}
	}
}
