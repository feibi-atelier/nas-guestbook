package storage

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math/rand"
	"os"

	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"time"

	_ "modernc.org/sqlite"
)

type Bucket struct {
	TS          int64
	RemoteIP    string
	Prefix      string
	CountryCode string
	Country     string
	Region      string
	City        string
	ISP         string
	LocalPort   int
	Proto       string
	Class       string // visitor | qb | outbound | lan
	Public      int
	BytesUp     int64
	BytesDown   int64
	Packets     int64
	Conns       int64
	Syns        int64
}

type Store struct{ db *sql.DB }

const bucketCols = `bucket_ts, remote_ip, prefix, country_code, country, region, city, isp,
	local_port, proto, class, public, bytes_up, bytes_down, packets, conns, syns`

func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=auto_vacuum(INCREMENTAL)&_pragma=cache_size(-2000)&_pragma=mmap_size(0)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	for _, table := range []string{"minute_stats", "hour_stats", "day_stats"} {
		_, err = db.Exec(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			bucket_ts INTEGER NOT NULL, remote_ip TEXT NOT NULL, prefix TEXT NOT NULL,
			country_code TEXT NOT NULL, country TEXT NOT NULL, region TEXT NOT NULL,
			city TEXT NOT NULL, isp TEXT NOT NULL, local_port INTEGER NOT NULL,
			proto TEXT NOT NULL, class TEXT NOT NULL, public INTEGER NOT NULL,
			bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0,
			packets INTEGER NOT NULL DEFAULT 0, conns INTEGER NOT NULL DEFAULT 0,
			syns INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket_ts, remote_ip, local_port, proto, class))`, table))
		if err != nil {
			return nil, err
		}
		_, _ = db.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_ts ON %s(bucket_ts)`, table, table))
		_, _ = db.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_ip ON %s(remote_ip, bucket_ts)`, table, table))
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying database for the query package.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) Flush(buckets []Bucket) error {
	if len(buckets) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO minute_stats (` + bucketCols + `)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(bucket_ts, remote_ip, local_port, proto, class) DO UPDATE SET
			bytes_up=bytes_up+excluded.bytes_up, bytes_down=bytes_down+excluded.bytes_down,
			packets=packets+excluded.packets, conns=conns+excluded.conns, syns=syns+excluded.syns`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, b := range buckets {
		if _, err := stmt.Exec(b.TS, b.RemoteIP, b.Prefix, b.CountryCode, b.Country, b.Region,
			b.City, b.ISP, b.LocalPort, b.Proto, b.Class, b.Public,
			b.BytesUp, b.BytesDown, b.Packets, b.Conns, b.Syns); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// rollup recomputes one coarse bucket from a finer table. Idempotent.
func (s *Store) rollup(dst, src string, bucketTS, span int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(fmt.Sprintf(`DELETE FROM %s WHERE bucket_ts=?`, dst), bucketTS); err != nil {
		return err
	}
	_, err = tx.Exec(fmt.Sprintf(`INSERT INTO %s (%s)
		SELECT ?, remote_ip, prefix, country_code, country, region, city, isp,
			local_port, proto, class, public,
			SUM(bytes_up), SUM(bytes_down), SUM(packets), SUM(conns), SUM(syns)
		FROM %s WHERE bucket_ts>=? AND bucket_ts<?
		GROUP BY remote_ip, local_port, proto, class`, dst, bucketCols, src),
		bucketTS, bucketTS, bucketTS+span)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MaintenanceLoop(ctx context.Context, cfg config.Config) {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		s.maintain(cfg)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Store) maintain(cfg config.Config) {
	now := time.Now()
	// Roll up the last completed hour and day (plus yesterday, cheap insurance).
	hour := now.Truncate(time.Hour).Add(-time.Hour)
	for i := 0; i < 2; i++ {
		if err := s.rollup("hour_stats", "minute_stats", hour.Add(-time.Duration(i)*time.Hour).Unix(), 3600); err != nil {
			log.Printf("rollup hour: %v", err)
		}
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	for i := 1; i <= 2; i++ {
		if err := s.rollup("day_stats", "hour_stats", day.AddDate(0, 0, -i).Unix(), 86400); err != nil {
			log.Printf("rollup day: %v", err)
		}
	}
	// Retention: rolling window at every granularity (defaults: minute
	// 7 days, hour 365 days, day 365 days), so a full year of history is
	// kept at hour/day resolution while minute detail stays short.
	deleted := false
	for _, r := range []struct {
		table string
		days  int
	}{
		{"minute_stats", cfg.MinuteDays},
		{"hour_stats", cfg.HourDays},
		{"day_stats", cfg.DayDays},
	} {
		if r.days <= 0 {
			continue
		}
		res, err := s.db.Exec(fmt.Sprintf(`DELETE FROM %s WHERE bucket_ts < ?`, r.table),
			now.AddDate(0, 0, -r.days).Unix())
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				deleted = true
			}
		}
	}
	// Quota: if the DB grows past the cap, drop oldest minute data first;
	// only when minute data is exhausted touch hour data (the year of
	// hour history is the last thing to sacrifice). Day data is never
	// dropped by quota, only by its retention window.
	if cfg.MaxDBMB > 0 && s.enforceQuota(cfg.MaxDBMB*1024*1024) {
		deleted = true
	}
	if deleted {
		// Return freed pages (new DBs) and truncate the WAL so the
		// reported DB size actually falls after pruning.
		_, _ = s.db.Exec(`PRAGMA incremental_vacuum(2000)`)
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
}

// effectiveBytes is the DB size excluding free pages. Deleting rows only
// moves pages to the freelist until vacuum, so page_count alone would
// keep the quota loop deleting long after enough was freed.
func (s *Store) effectiveBytes() int64 {
	var pages, free, pageSize int64
	_ = s.db.QueryRow(`PRAGMA page_count`).Scan(&pages)
	_ = s.db.QueryRow(`PRAGMA freelist_count`).Scan(&free)
	_ = s.db.QueryRow(`PRAGMA page_size`).Scan(&pageSize)
	if pageSize == 0 {
		return 0
	}
	return (pages - free) * pageSize
}

// enforceQuota deletes oldest data until the effective size fits capBytes:
// minute chunks first, then hour chunks. Returns whether anything was
// deleted. Stops when both tables are empty rather than looping forever
// on a cap smaller than the empty schema.
func (s *Store) enforceQuota(capBytes int64) bool {
	deleted := false
	for s.effectiveBytes() > capBytes {
		progress := false
		for _, chunk := range []struct {
			table string
			limit int // distinct bucket_ts per chunk
		}{
			{"minute_stats", 1440}, // one day of minutes
			{"hour_stats", 168},    // one week of hours
		} {
			res, err := s.db.Exec(fmt.Sprintf(`DELETE FROM %s WHERE bucket_ts IN
				(SELECT DISTINCT bucket_ts FROM %s ORDER BY bucket_ts LIMIT %d)`,
				chunk.table, chunk.table, chunk.limit))
			if err != nil {
				return deleted
			}
			if n, _ := res.RowsAffected(); n > 0 {
				deleted = true
				progress = true
				break // re-check size before touching the next table
			}
		}
		if !progress {
			break
		}
	}
	return deleted
}

func (s *Store) DBSizeMB(path string) float64 {
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(path + suffix); err == nil {
			total += fi.Size()
		}
	}
	return float64(total) / 1024 / 1024
}

// SeedDemo fills plausible sample data so the UI can be previewed with DEMO=1.
func (s *Store) SeedDemo() error {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM minute_stats`).Scan(&n)
	if n > 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(42))
	type demoIP struct {
		ip, code, country, region, city, isp string
		port                                 int
		class                                string
		weight                               int
	}
	pool := []demoIP{
		{"2409:8a00:1234::9f21", "CN", "中国", "广东", "深圳", "中国移动", 443, "visitor", 30},
		{"223.104.8.21", "CN", "中国", "江苏", "南京", "中国移动", 443, "visitor", 18},
		{"45.148.10.87", "NL", "荷兰", "北荷兰", "阿姆斯特丹", "LeaseWeb", 22, "visitor", 12},
		{"103.86.96.104", "SG", "新加坡", "", "新加坡", "M247", 443, "visitor", 10},
		{"185.220.101.47", "DE", "德国", "黑森", "法兰克福", "Tor Exit", 445, "visitor", 8},
		{"2600:1700:abcd::1201", "US", "美国", "德克萨斯", "达拉斯", "AT&T", 6881, "qb", 25},
		{"91.108.56.130", "NL", "荷兰", "", "阿姆斯特丹", "Telegram", 443, "outbound", 9},
		{"203.0.113.9", "JP", "日本", "东京", "东京", "IIJ", 3306, "visitor", 4},
		{"192.168.1.50", "LAN", "局域网", "", "", "", 445, "lan", 35},
		{"192.168.1.60", "LAN", "局域网", "", "", "", 443, "lan", 20},
	}
	now := time.Now().Truncate(time.Minute)
	var buckets []Bucket
	for m := 0; m < 60*24*3; m += 5 {
		ts := now.Add(-time.Duration(m) * time.Minute).Unix()
		for _, d := range pool {
			if rng.Intn(100) > d.weight {
				continue
			}
			up := int64(rng.Intn(8_000_000) + 2000)
			down := int64(rng.Intn(2_000_000) + 1000)
			if d.class == "visitor" && d.port != 443 {
				up, down = int64(rng.Intn(40000)), int64(rng.Intn(20000))
			}
			buckets = append(buckets, Bucket{
				TS: ts, RemoteIP: d.ip, Prefix: d.ip, CountryCode: d.code, Country: d.country,
				Region: d.region, City: d.city, ISP: d.isp, LocalPort: d.port,
				Proto: "tcp", Class: d.class, Public: map[bool]int{true: 0, false: 1}[d.class == "lan"],
				BytesUp: up, BytesDown: down, Packets: up/1200 + 3,
				Conns: int64(rng.Intn(6)), Syns: int64(rng.Intn(8)),
			})
		}
	}
	if err := s.Flush(buckets); err != nil {
		return err
	}
	// Backfill hour/day rollups for the demo range.
	for h := 0; h < 72; h++ {
		_ = s.rollup("hour_stats", "minute_stats", now.Truncate(time.Hour).Add(-time.Duration(h)*time.Hour).Unix(), 3600)
	}
	return nil
}

// VisitorCountries returns country codes of inbound visitors already on
// record, so new-country alerts do not refire after a restart.
func (s *Store) VisitorCountries() []string {
	rows, err := s.db.Query(`SELECT DISTINCT country_code FROM day_stats
		WHERE class='visitor' AND public=1
		UNION SELECT DISTINCT country_code FROM minute_stats
		WHERE class='visitor' AND public=1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var code string
		if rows.Scan(&code) == nil && code != "" {
			out = append(out, code)
		}
	}
	return out
}

// TodayPublicUpload returns today's public upload bytes from minute data.
func (s *Store) TodayPublicUpload() int64 {
	now := time.Now()
	since := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	var n int64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(bytes_up),0) FROM minute_stats
		WHERE bucket_ts>=? AND public=1`, since).Scan(&n)
	return n
}
