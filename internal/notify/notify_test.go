package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSendCooldownAndAuth(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got = append(got, m)
		auth = r.Header.Get("Authorization")
		mu.Unlock()
	}))
	defer srv.Close()
	s := New(srv.URL, "secret")
	s.Send("mgmt", "t", "x", "mgmt|1.2.3.4")
	s.Send("mgmt", "t", "x", "mgmt|1.2.3.4") // cooldown: dropped
	s.Send("mgmt", "t", "y", "mgmt|5.6.7.8") // different key: sent
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("want 2 delivered, got %d", len(got))
	}
	if auth != "Bearer secret" {
		t.Fatalf("auth header: %q", auth)
	}
	if got[0]["kind"] != "mgmt" || got[0]["title"] != "t" {
		t.Fatalf("payload: %v", got[0])
	}
}
