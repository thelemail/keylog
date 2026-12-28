package internal

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelemail/keylog/internal/config"
	"github.com/thelemail/keylog/internal/pkg/postgres"
)

func TestClosedLogOnlyServesReads(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "checkpoint"), []byte("final"), 0o600); err != nil {
		t.Fatal(err)
	}
	for closed, submit := range map[bool]int{true: http.StatusNotFound, false: http.StatusUnauthorized} {
		cfg := config.Config{Log: config.Log{Path: dir, Closed: closed}}
		s := NewServer(&App{Config: cfg, DB: &postgres.Client{}})
		do := func(method, path string) int {
			w := httptest.NewRecorder()
			s.srv.Handler.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader("{}")))
			return w.Code
		}
		if got := do(http.MethodGet, "/checkpoint"); got != http.StatusOK {
			t.Errorf("closed=%v: checkpoint %d", closed, got)
		}
		if got := do(http.MethodPost, "/submit"); got != submit {
			t.Errorf("closed=%v: submit %d, want %d", closed, got, submit)
		}
	}
}
