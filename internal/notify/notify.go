// Package notify posts alert events to a webhook (e.g. the AstrBot
// guestbook plugin on the same NAS) with per-key cooldown.
package notify

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

type Sender struct {
	URL      string
	Token    string
	Cooldown time.Duration
	Client   *http.Client

	mu   sync.Mutex
	last map[string]time.Time
	now  func() time.Time
}

func New(url, token string) *Sender {
	if url == "" {
		return nil
	}
	return &Sender{URL: url, Token: token, Cooldown: time.Hour,
		Client: &http.Client{Timeout: 10 * time.Second},
		last:   map[string]time.Time{}, now: time.Now}
}

// Send posts one event unless the same key fired within the cooldown.
// Delivery runs in a goroutine so capture never blocks on the webhook.
func (s *Sender) Send(kind, title, text, key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if len(s.last) > 4096 {
		cut := s.now().Add(-s.Cooldown)
		for k, t := range s.last {
			if t.Before(cut) {
				delete(s.last, k)
			}
		}
	}
	if t, ok := s.last[key]; ok && s.now().Sub(t) < s.Cooldown {
		s.mu.Unlock()
		return
	}
	s.last[key] = s.now()
	s.mu.Unlock()
	go s.post(kind, title, text)
}

func (s *Sender) post(kind, title, text string) {
	body, _ := json.Marshal(map[string]string{"kind": kind, "title": title, "text": text})
	req, err := http.NewRequest(http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		log.Printf("notify: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		log.Printf("notify: webhook failed: %v", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("notify: webhook returned %s", resp.Status)
	}
}
