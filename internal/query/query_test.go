package query

import (
	"path/filepath"

	"github.com/nas-guestbook/nas-guestbook/internal/storage"
	"testing"
	"time"
)

// Regression: public upload must include qB seeding even with the qB toggle
// off, country ranking must not count outbound servers as visitors, and
// new-IP / daily-upload must include today before any rollup runs.
func TestTotalsCountriesUploadDaily(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().Truncate(time.Minute).Unix()
	mk := func(ip, cc, country, class string, port int, up, down int64) storage.Bucket {
		return storage.Bucket{TS: now, RemoteIP: ip, Prefix: ip + "/24", CountryCode: cc,
			Country: country, LocalPort: port, Proto: "tcp", Class: class,
			Public: 1, BytesUp: up, BytesDown: down, Conns: 1, Syns: 1}
	}
	err = store.Flush([]storage.Bucket{
		mk("45.148.10.87", "NL", "荷兰", "visitor", 22, 100, 200),
		mk("91.108.4.1", "DE", "德国", "qb", 6881, 100000, 5000),
		mk("8.8.8.8", "US", "美国", "outbound", 53123, 300, 400),
		{TS: now, RemoteIP: "192.168.1.50", Prefix: "192.168.1.0/24", CountryCode: "LAN",
			Country: "局域网", LocalPort: 445, Proto: "tcp", Class: "lan", Public: 0,
			BytesUp: 50000, BytesDown: 7000, Conns: 3},
	})
	if err != nil {
		t.Fatal(err)
	}

	tot, err := New(store.DB()).Totals(1, false, map[int]bool{22: true})
	if err != nil {
		t.Fatal(err)
	}
	if tot.BytesUp != 100400 || tot.BytesDown != 5600 {
		t.Fatalf("bytes must include qB+outbound: up=%d down=%d", tot.BytesUp, tot.BytesDown)
	}
	if tot.Visitors != 1 || tot.Countries != 1 {
		t.Fatalf("visitors/countries inbound only: %+v", tot)
	}
	if tot.NewIPs != 1 {
		t.Fatalf("today's first-seen visitor must count as new: %+v", tot)
	}
	if tot.LanBytesUp != 50000 || tot.LanBytesDown != 7000 || tot.LanDevices != 1 {
		t.Fatalf("LAN totals separate from public: %+v", tot)
	}
	if tot.QBBytesUp != 100000 {
		t.Fatalf("qb upload breakdown: %+v", tot)
	}
	if tot.MgmtAttempts != 1 {
		t.Fatalf("mgmt attempts: %+v", tot)
	}

	countries, err := New(store.DB()).Countries(1, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(countries) != 1 || countries[0].CountryCode != "NL" {
		t.Fatalf("outbound/qB must not pollute country ranking: %+v", countries)
	}
	countriesQB, err := New(store.DB()).Countries(1, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(countriesQB) != 2 {
		t.Fatalf("toggle on adds qB countries only: %+v", countriesQB)
	}

	daily, err := New(store.DB()).UploadDaily(7)
	if err != nil {
		t.Fatal(err)
	}
	if len(daily) != 1 || daily[0].BytesUp != 100400 {
		t.Fatalf("today must appear in daily upload before rollup: %+v", daily)
	}

	services, err := New(store.DB()).Services(1, map[int]bool{445: true, 6881: true})
	if err != nil {
		t.Fatal(err)
	}
	foundLAN := false
	for _, r := range services {
		if r.Class == "lan" && r.LocalPort == 445 {
			foundLAN = true
		}
	}
	if !foundLAN {
		t.Fatalf("LAN service row must appear: %+v", services)
	}
}

// Legacy ephemeral-port pollution (NAS-initiated LAN connections recorded
// under the NAS's own high port as class=lan) must not enter Services,
// while a home device using 8088 or an unknown low port must show, and
// a known high container port is exempt from the filter.
func TestServicesEphemeralFilterAndDetail(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().Truncate(time.Minute).Unix()
	lan := func(ip string, port int, up, down int64) storage.Bucket {
		return storage.Bucket{TS: now, RemoteIP: ip, Prefix: "192.168.1.0/24",
			CountryCode: "LAN", Country: "局域网", LocalPort: port, Proto: "tcp",
			Class: "lan", Public: 0, BytesUp: up, BytesDown: down, Conns: 1}
	}
	err = store.Flush([]storage.Bucket{
		lan("192.168.1.50", 33298, 2_800_000_000, 1000), // legacy pollution, huge
		lan("192.168.1.51", 46822, 166_000, 1000),       // legacy pollution
		lan("192.168.1.52", 8088, 5000, 9000),           // device using panel
		lan("192.168.1.53", 18099, 3000, 4000),          // unknown true service
		lan("192.168.1.54", 50000, 2000, 2000),          // known container port, exempt
		{TS: now, RemoteIP: "45.148.10.87", Prefix: "45.148.10.0/24", CountryCode: "NL",
			Country: "荷兰", LocalPort: 8088, Proto: "tcp", Class: "visitor",
			Public: 1, BytesUp: 100, BytesDown: 200, Conns: 1, Syns: 1},
		{TS: now, RemoteIP: "91.108.4.1", Prefix: "91.108.4.0/24", CountryCode: "DE",
			Country: "德国", LocalPort: 57777, Proto: "tcp", Class: "qb",
			Public: 1, BytesUp: 99999, BytesDown: 1000, Conns: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	known := map[int]bool{8088: true, 50000: true, 57777: true}
	services, err := New(store.DB()).Services(1, known)
	if err != nil {
		t.Fatal(err)
	}
	byPort := map[int]string{}
	for _, r := range services {
		byPort[r.LocalPort] = r.Class
	}
	for _, bad := range []int{33298, 46822} {
		if _, ok := byPort[bad]; ok {
			t.Fatalf("ephemeral pollution port %d must be filtered: %+v", bad, services)
		}
	}
	for _, good := range []int{8088, 18099, 50000, 57777} {
		if _, ok := byPort[good]; !ok {
			t.Fatalf("port %d must show in services: %+v", good, services)
		}
	}
	// 8088 detail: lan + visitor classes, recent IPs include both sides.
	d, err := New(store.DB()).ServiceDetail(1, 8088, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	classes := map[string]int64{}
	for _, c := range d.Classes {
		classes[c.Class] = c.IPs
	}
	if classes["lan"] != 1 || classes["visitor"] != 1 {
		t.Fatalf("8088 detail classes: %+v", d.Classes)
	}
	if len(d.RecentIPs) != 2 {
		t.Fatalf("8088 recent IPs: %+v", d.RecentIPs)
	}
	// Unknown port detail still works.
	d2, err := New(store.DB()).ServiceDetail(1, 18099, "tcp")
	if err != nil || len(d2.Classes) != 1 || d2.Classes[0].Class != "lan" {
		t.Fatalf("18099 detail: %+v err=%v", d2, err)
	}
}

func TestTableForUsesRollups(t *testing.T) {
	for days, want := range map[int]string{1: "minute_stats", 7: "hour_stats", 30: "hour_stats", 365: "hour_stats", 730: "day_stats"} {
		if got := tableFor(days); got != want {
			t.Fatalf("tableFor(%d)=%s want %s", days, got, want)
		}
	}
}
