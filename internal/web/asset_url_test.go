package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetURL_VersionsByContent(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join("static", "css"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("static", "css", "x.css"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := assetURL("css/x.css")
	if !strings.HasPrefix(got, "/static/css/x.css?v=") || len(got) != len("/static/css/x.css?v=")+12 {
		t.Fatalf("assetURL = %q", got)
	}
	if missing := assetURL("css/missing.css"); missing != "/static/css/missing.css" {
		t.Fatalf("missing file: got %q", missing)
	}
}
