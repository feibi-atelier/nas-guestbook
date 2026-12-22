package geo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
)

func TestPrefixOf(t *testing.T) {
	if got := PrefixOf(netip.MustParseAddr("45.148.10.87")); got != "45.148.10.0/24" {
		t.Fatalf("v4 prefix: %s", got)
	}
	if got := PrefixOf(netip.MustParseAddr("2409:8a00:1234:5678::1")); got != "2409:8a00:1234:5678::/64" {
		t.Fatalf("v6 prefix: %s", got)
	}
}

func TestUpdateOnceHotSwapAndRejectGarbage(t *testing.T) {
	src := os.Getenv("GB_XDB_DIR")
	if src == "" {
		t.Skip("GB_XDB_DIR not set")
	}
	dir := t.TempDir()
	g := New(dir) // no databases yet
	if got := g.Lookup(netip.MustParseAddr("223.5.5.5")); got.CountryCode != "??" {
		t.Fatalf("before update want unknown, got %+v", got)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(src)))
	defer srv.Close()
	g.UpdateOnce(context.Background(), srv.URL+"/")
	if got := g.Lookup(netip.MustParseAddr("223.5.5.5")); got.CountryCode != "CN" {
		t.Fatalf("after hot swap want CN, got %+v", got)
	}
	if g.UpdatedAt() == 0 {
		t.Fatal("UpdatedAt not set after swap")
	}
	// Garbage download must keep the working database.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not an xdb"))
	}))
	defer bad.Close()
	g.UpdateOnce(context.Background(), bad.URL+"/")
	g.mu.Lock()
	g.cache = map[netip.Prefix]GeoInfo{}
	g.mu.Unlock()
	if got := g.Lookup(netip.MustParseAddr("223.5.5.5")); got.CountryCode != "CN" {
		t.Fatalf("garbage update broke database: %+v", got)
	}
}
