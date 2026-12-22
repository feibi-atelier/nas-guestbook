package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nas-guestbook/nas-guestbook/internal/config"
)

func insertRow(t *testing.T, s *Store, table string, ts int64, ip string) {
	t.Helper()
	_, err := s.db.Exec(`INSERT INTO `+table+` (`+bucketCols+`)
		VALUES (?,?,?,'CN','中国','','','',443,'tcp','visitor',1,100,200,3,1,1)`,
		ts, ip, ip)
	if err != nil {
		t.Fatalf("insert %s: %v", table, err)
	}
}

func countAt(t *testing.T, s *Store, table string, ts int64) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE bucket_ts=?`, ts).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// Rolling one-year retention: minute 7d, hour 365d, day 365d.
func TestMaintainRetention(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "guestbook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	offsets := map[string]time.Time{
		"d400":  day.AddDate(0, 0, -400),
		"d200":  day.AddDate(0, 0, -200),
		"d8":    day.AddDate(0, 0, -8),
		"today": day,
	}
	for name, ts := range offsets {
		for _, table := range []string{"minute_stats", "hour_stats", "day_stats"} {
			insertRow(t, s, table, ts.Unix(), "203.0.113.1")
			_ = name
		}
	}

	s.maintain(config.Config{MinuteDays: 7, HourDays: 365, DayDays: 365, MaxDBMB: 1024})

	want := map[string]map[string]int{
		// table -> offset -> rows left
		"minute_stats": {"d400": 0, "d200": 0, "d8": 0, "today": 1},
		"hour_stats":   {"d400": 0, "d200": 1, "d8": 1, "today": 1},
		"day_stats":    {"d400": 0, "d200": 1, "d8": 1, "today": 1},
	}
	for table, byOffset := range want {
		for name, rows := range byOffset {
			if got := countAt(t, s, table, offsets[name].Unix()); got != rows {
				t.Errorf("%s %s: got %d rows, want %d", table, name, got, rows)
			}
		}
	}

	// WAL must be truncated after pruning so reported size falls.
	if fi, err := os.Stat(filepath.Join(dir, "guestbook.db-wal")); err == nil && fi.Size() > 64*1024 {
		t.Errorf("wal not truncated: %d bytes", fi.Size())
	}
}

// Quota eats oldest minute data first and leaves hour history alone
// while minute data can cover the overage.
func TestEnforceQuotaMinuteFirst(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "guestbook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Now().AddDate(0, 0, -2).Unix()
	for i := 0; i < 3000; i++ {
		insertRow(t, s, "minute_stats", base+int64(i*60), fmt.Sprintf("203.0.%d.%d", i/256, i%256))
	}
	hourTS := time.Now().AddDate(0, 0, -200).Unix()
	insertRow(t, s, "hour_stats", hourTS, "203.0.113.9")
	insertRow(t, s, "day_stats", hourTS, "203.0.113.9")

	before := s.effectiveBytes()
	if !s.enforceQuota(before / 2) {
		t.Fatal("enforceQuota reported no deletion")
	}
	if got := s.effectiveBytes(); got > before/2 {
		t.Errorf("effective size %d still over cap %d", got, before/2)
	}
	if n := countAt(t, s, "hour_stats", hourTS); n != 1 {
		t.Errorf("hour history touched by quota: %d rows left", n)
	}
	if n := countAt(t, s, "day_stats", hourTS); n != 1 {
		t.Errorf("day history touched by quota: %d rows left", n)
	}
}

// A cap smaller than the empty schema must terminate, emptying minute
// then hour, never day.
func TestEnforceQuotaTinyCapTerminates(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "guestbook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ts := time.Now().Unix()
	for _, table := range []string{"minute_stats", "hour_stats", "day_stats"} {
		insertRow(t, s, table, ts, "203.0.113.1")
	}
	s.enforceQuota(1)
	if n := countAt(t, s, "minute_stats", ts); n != 0 {
		t.Errorf("minute not emptied: %d", n)
	}
	if n := countAt(t, s, "hour_stats", ts); n != 0 {
		t.Errorf("hour not emptied: %d", n)
	}
	if n := countAt(t, s, "day_stats", ts); n != 1 {
		t.Errorf("day must survive quota: %d", n)
	}
}
