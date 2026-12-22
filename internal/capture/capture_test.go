package capture

import (
	"encoding/binary"
	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"github.com/nas-guestbook/nas-guestbook/internal/storage"
	"net/netip"
	"testing"
)

func ethFrame(etherType uint16, payload []byte) []byte {
	frame := make([]byte, 14+len(payload))
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[14:], payload)
	return frame
}

func TestParseIPv4InboundSYN(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 6
	copy(pkt[12:16], []byte{45, 148, 10, 87})
	copy(pkt[16:20], []byte{192, 168, 1, 100})
	binary.BigEndian.PutUint16(pkt[20:22], 51000)
	binary.BigEndian.PutUint16(pkt[22:24], 22)
	pkt[33] = 0x02 // SYN
	locals := map[netip.Addr]bool{netip.MustParseAddr("192.168.1.100"): true}
	p, ok := parseFrame(ethFrame(0x0800, pkt), locals)
	if !ok || !p.inbound || !p.syn || p.localPort != 22 || p.remote.String() != "45.148.10.87" {
		t.Fatalf("unexpected packet: %+v ok=%v", p, ok)
	}
}

func TestParseIPv6OutboundUDP(t *testing.T) {
	pkt := make([]byte, 48)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 8)
	pkt[6] = 17
	src := netip.MustParseAddr("2409:8a00::100").As16()
	dst := netip.MustParseAddr("2600:1700::1").As16()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	binary.BigEndian.PutUint16(pkt[40:42], 6881)
	binary.BigEndian.PutUint16(pkt[42:44], 51413)
	locals := map[netip.Addr]bool{netip.MustParseAddr("2409:8a00::100"): true}
	p, ok := parseFrame(ethFrame(0x86dd, pkt), locals)
	if !ok || p.inbound || p.proto != "udp" || p.localPort != 6881 {
		t.Fatalf("unexpected packet: %+v ok=%v", p, ok)
	}
}

func TestClassifyLANDirection(t *testing.T) {
	agg := &Aggregator{cfg: testCfg()}
	lan := netip.MustParseAddr("192.168.1.50")
	cases := []struct {
		name string
		p    packet
		want string
	}{
		{"device SYN into 8088", packet{remote: lan, localPort: 8088, remotePort: 51000, proto: "tcp", inbound: true, syn: true}, "lan"},
		{"device SYN into unknown 18099", packet{remote: lan, localPort: 18099, remotePort: 51000, proto: "tcp", inbound: true, syn: true}, "lan"},
		{"NAS SYN out to device SMB", packet{remote: lan, localPort: 33298, remotePort: 445, proto: "tcp", inbound: false, syn: true}, "outbound"},
		{"device SYN-ACK answering NAS", packet{remote: lan, localPort: 33298, remotePort: 445, proto: "tcp", inbound: true, synAck: true}, "outbound"},
		{"NAS SYN-ACK answering device", packet{remote: lan, localPort: 8088, remotePort: 51000, proto: "tcp", inbound: false, synAck: true}, "lan"},
		{"NAS UDP out to device DNS", packet{remote: lan, localPort: 46822, remotePort: 53, proto: "udp", inbound: false}, "outbound"},
		{"device UDP reply to NAS ephemeral", packet{remote: lan, localPort: 46822, remotePort: 53, proto: "udp", inbound: true}, "outbound"},
		{"device UDP into unknown service", packet{remote: lan, localPort: 18099, remotePort: 51000, proto: "udp", inbound: true}, "lan"},
	}
	for _, c := range cases {
		if got := agg.classify(c.p, false); got != c.want {
			t.Errorf("%s: classify=%q want %q", c.name, got, c.want)
		}
	}
}

func testCfg() config.Config {
	return config.Config{
		QBPorts:  map[int]bool{6881: true},
		Services: map[int]string{8088: "面板", 445: "SMB"},
	}
}

func TestAlertEventsAndQBExtra(t *testing.T) {
	cfg := config.Config{
		Services:       map[int]string{443: "HTTPS"},
		MgmtPorts:      map[int]bool{3306: true},
		QBPorts:        map[int]bool{},
		NotifyUploadMB: 1,
	}
	a := &Aggregator{cfg: cfg, pending: map[bucketKey]*storage.Bucket{},
		flows: map[flowKey]*flow{}, countries: map[string]bool{}}
	a.Notify = func(kind, title, text, key string) {}
	a.QBExtra = func() map[int]bool { return map[int]bool{57777: true} }
	if got := a.classify(packet{localPort: 57777, proto: "udp", inbound: true}, true); got != "qb" {
		t.Fatalf("auto-detected qB port classify: %s", got)
	}
	remote := netip.MustParseAddr("45.148.10.87")
	b := &storage.Bucket{CountryCode: "NL", Country: "荷兰", City: "阿姆斯特丹"}
	p := packet{remote: remote, localPort: 3306, proto: "tcp", inbound: true, syn: true, bytes: 100}
	ev := a.alertEvents(p, true, "visitor", false, b)
	if len(ev) != 2 || ev[0][0] != "mgmt" || ev[1][0] != "new_country" {
		t.Fatalf("want mgmt+new_country, got %v", ev)
	}
	// Same country again: no new_country. Known flow: no mgmt either.
	if ev := a.alertEvents(p, true, "visitor", true, b); len(ev) != 0 {
		t.Fatalf("known flow must not alert, got %v", ev)
	}
	// Upload threshold: 1 MB.
	up := packet{remote: remote, localPort: 51000, remotePort: 443, proto: "tcp", bytes: 2 << 20}
	ev = a.alertEvents(up, true, "outbound", true, b)
	if len(ev) != 1 || ev[0][0] != "upload" {
		t.Fatalf("want upload alert, got %v", ev)
	}
	if ev := a.alertEvents(up, true, "outbound", true, b); len(ev) != 0 {
		t.Fatalf("upload alert must fire once a day, got %v", ev)
	}
}
