package docker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListeningPortsFiltersDeclared6881(t *testing.T) {
	dir := t.TempDir()
	// 52222 = 0xCBFE listening, 6881 = 0x1AE1 only established (01).
	tcp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:CBFE 00000000:0000 0A\n" +
		"   1: 0100007F:1AE1 0200007F:1234 01\n"
	udp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:E1AD 00000000:0000 07\n" // 57773 bound
	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "udp"), []byte(udp), 0o644); err != nil {
		t.Fatal(err)
	}
	got := listeningPorts(dir)
	if !got["52222/tcp"] {
		t.Fatalf("52222/tcp should be listening: %v", got)
	}
	if got["6881/tcp"] {
		t.Fatalf("6881/tcp is not listening and must be filtered: %v", got)
	}
	if !got["57773/udp"] {
		t.Fatalf("57773/udp should be bound: %v", got)
	}
	if listeningPorts(filepath.Join(dir, "nope")) != nil {
		t.Fatal("unreadable proc dir must return nil (do not filter)")
	}
}

func TestQBPortsFromEnv(t *testing.T) {
	got := qbPortsFromEnv([]string{"WEBUI_PORT=52222", "TORRENTING_PORT=57777", "TZ=Asia/Shanghai"})
	if len(got) != 1 || got[0] != 57777 {
		t.Fatalf("want [57777], got %v", got)
	}
	if got := qbPortsFromEnv([]string{"WEBUI_PORT=52222"}); len(got) != 0 {
		t.Fatalf("no BT port in env must yield none, got %v", got)
	}
}
