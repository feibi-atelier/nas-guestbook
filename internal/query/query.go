package query

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Queries runs read-only aggregations over the stats tables.
type Queries struct{ db *sql.DB }

func New(db *sql.DB) *Queries { return &Queries{db: db} }

// tableFor picks the coarsest table that still covers the range.
// Retention defaults: minute 7 days, hour 365 days, day 365 days.
// Only "today" needs minute detail; 7/30/365-day views must read the
// hour rollup, not scan millions of minute rows on every refresh.
func tableFor(days int) string {
	switch {
	case days <= 1:
		return "minute_stats"
	case days <= 365:
		return "hour_stats"
	default:
		return "day_stats"
	}
}

func rangeStart(days int) int64 {
	now := time.Now()
	if days <= 1 {
		return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	}
	return now.AddDate(0, 0, -days).Unix()
}

// visitorFilter selects who counts as a "visitor" for IP/country rankings:
// people who connected in, plus qB peers only when the toggle is on.
// Outbound servers the NAS itself contacted never count as visitors.
// Byte totals are NOT filtered by this: public upload/download always
// includes qB seeding, which is usually the bulk of the upload.
func visitorFilter(includeQB bool) string {
	if includeQB {
		return `class IN ('visitor','qb')`
	}
	return `class='visitor'`
}

type Totals struct {
	BytesUp      int64 `json:"bytes_up"`
	BytesDown    int64 `json:"bytes_down"`
	Visitors     int64 `json:"visitors"`
	NewIPs       int64 `json:"new_ips"`
	Countries    int64 `json:"countries"`
	MgmtAttempts int64 `json:"mgmt_attempts"`
	Conns        int64 `json:"conns"`
	LanBytesUp   int64 `json:"lan_bytes_up"`
	LanBytesDown int64 `json:"lan_bytes_down"`
	LanDevices   int64 `json:"lan_devices"`
	QBBytesUp    int64 `json:"qb_bytes_up"`
}

func (q *Queries) Totals(days int, includeQB bool, mgmt map[int]bool) (Totals, error) {
	table, since := tableFor(days), rangeStart(days)
	var t Totals
	// Bytes/conns: all public traffic, qB seeding included, toggle or not.
	// Visitors: inbound only. Countries: inbound, plus qB when toggled on.
	err := q.db.QueryRow(fmt.Sprintf(`SELECT COALESCE(SUM(bytes_up),0), COALESCE(SUM(bytes_down),0),
		COUNT(DISTINCT CASE WHEN class='visitor' THEN remote_ip END),
		COUNT(DISTINCT CASE WHEN %s THEN country_code END),
		COALESCE(SUM(conns),0)
		FROM %s WHERE bucket_ts>=? AND public=1`, visitorFilter(includeQB), table), since).
		Scan(&t.BytesUp, &t.BytesDown, &t.Visitors, &t.Countries, &t.Conns)
	if err != nil {
		return t, err
	}
	// New IPs: first ever seen inside the range. Day table holds the long
	// history; minute table covers today/yesterday before the day rollup.
	_ = q.db.QueryRow(`SELECT COUNT(*) FROM (
		SELECT remote_ip, MIN(bucket_ts) AS first_ts FROM (
			SELECT remote_ip, bucket_ts FROM day_stats WHERE public=1 AND class='visitor'
			UNION ALL
			SELECT remote_ip, bucket_ts FROM minute_stats WHERE public=1 AND class='visitor'
		) GROUP BY remote_ip HAVING first_ts >= ?)`, since).Scan(&t.NewIPs)
	// LAN traffic is recorded too (class=lan, public=0): NAS <-> home devices.
	_ = q.db.QueryRow(fmt.Sprintf(`SELECT COALESCE(SUM(bytes_up),0), COALESCE(SUM(bytes_down),0),
		COUNT(DISTINCT remote_ip) FROM %s WHERE bucket_ts>=? AND public=0`, table), since).
		Scan(&t.LanBytesUp, &t.LanBytesDown, &t.LanDevices)
	_ = q.db.QueryRow(fmt.Sprintf(`SELECT COALESCE(SUM(bytes_up),0) FROM %s
		WHERE bucket_ts>=? AND public=1 AND class='qb'`, table), since).Scan(&t.QBBytesUp)
	if len(mgmt) > 0 {
		ports := make([]string, 0, len(mgmt))
		for p := range mgmt {
			ports = append(ports, fmt.Sprint(p))
		}
		_ = q.db.QueryRow(fmt.Sprintf(`SELECT COALESCE(SUM(syns),0) FROM %s
			WHERE bucket_ts>=? AND public=1 AND class='visitor' AND local_port IN (%s)`,
			table, strings.Join(ports, ",")), since).Scan(&t.MgmtAttempts)
	}
	return t, nil
}

type SeriesPoint struct {
	TS           int64 `json:"ts"`
	BytesUp      int64 `json:"bytes_up"`
	BytesDown    int64 `json:"bytes_down"`
	LanBytesUp   int64 `json:"lan_bytes_up"`
	LanBytesDown int64 `json:"lan_bytes_down"`
}

func (q *Queries) Series(days int) ([]SeriesPoint, error) {
	since := rangeStart(days)
	span := int64(300) // 5-minute points for today
	table := "minute_stats"
	switch {
	case days > 30:
		span, table = 86400, "hour_stats"
	case days > 1:
		span, table = 3600, "hour_stats"
	}
	rows, err := q.db.Query(fmt.Sprintf(`SELECT bucket_ts - bucket_ts %% %d AS ts,
		SUM(CASE WHEN public=1 THEN bytes_up ELSE 0 END),
		SUM(CASE WHEN public=1 THEN bytes_down ELSE 0 END),
		SUM(CASE WHEN public=0 THEN bytes_up ELSE 0 END),
		SUM(CASE WHEN public=0 THEN bytes_down ELSE 0 END)
		FROM %s WHERE bucket_ts>=? GROUP BY ts ORDER BY ts`, span, table), since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SeriesPoint{}
	for rows.Next() {
		var p SeriesPoint
		if err := rows.Scan(&p.TS, &p.BytesUp, &p.BytesDown, &p.LanBytesUp, &p.LanBytesDown); err == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

type CountryRow struct {
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	IPs         int64  `json:"ips"`
	BytesUp     int64  `json:"bytes_up"`
	BytesDown   int64  `json:"bytes_down"`
	Conns       int64  `json:"conns"`
}

func (q *Queries) Countries(days int, includeQB bool, limit int) ([]CountryRow, error) {
	rows, err := q.db.Query(fmt.Sprintf(`SELECT country_code, country,
		COUNT(DISTINCT remote_ip), SUM(bytes_up), SUM(bytes_down), SUM(conns)
		FROM %s WHERE bucket_ts>=? AND public=1 AND %s
		GROUP BY country_code, country ORDER BY COUNT(DISTINCT remote_ip) DESC LIMIT ?`,
		tableFor(days), visitorFilter(includeQB)), rangeStart(days), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CountryRow{}
	for rows.Next() {
		var r CountryRow
		if err := rows.Scan(&r.CountryCode, &r.Country, &r.IPs, &r.BytesUp, &r.BytesDown, &r.Conns); err == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

type IPRow struct {
	RemoteIP    string `json:"remote_ip"`
	Prefix      string `json:"prefix"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	Classes     string `json:"classes"`
	Ports       string `json:"ports"`
	BytesUp     int64  `json:"bytes_up"`
	BytesDown   int64  `json:"bytes_down"`
	Conns       int64  `json:"conns"`
	Syns        int64  `json:"syns"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

func (q *Queries) IPs(days int, search, country, class string, limit int) ([]IPRow, error) {
	where := []string{"bucket_ts>=?", "public=1"}
	args := []any{rangeStart(days)}
	if class != "" {
		where = append(where, "class=?")
		args = append(args, class)
	} else {
		where = append(where, "class IN ('visitor','qb','outbound')")
	}
	if country != "" {
		where = append(where, "country_code=?")
		args = append(args, country)
	}
	if search != "" {
		where = append(where, "(remote_ip LIKE ? OR prefix LIKE ? OR city LIKE ? OR isp LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like, like, like)
	}
	args = append(args, limit)
	rows, err := q.db.Query(fmt.Sprintf(`SELECT remote_ip, prefix, country_code, country, region, city, isp,
		GROUP_CONCAT(DISTINCT class), GROUP_CONCAT(DISTINCT local_port),
		SUM(bytes_up), SUM(bytes_down), SUM(conns), SUM(syns), MIN(bucket_ts), MAX(bucket_ts)
		FROM %s WHERE %s GROUP BY remote_ip
		ORDER BY SUM(bytes_up)+SUM(bytes_down) DESC LIMIT ?`,
		tableFor(days), strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IPRow{}
	for rows.Next() {
		var r IPRow
		if err := rows.Scan(&r.RemoteIP, &r.Prefix, &r.CountryCode, &r.Country, &r.Region,
			&r.City, &r.ISP, &r.Classes, &r.Ports, &r.BytesUp, &r.BytesDown,
			&r.Conns, &r.Syns, &r.FirstSeen, &r.LastSeen); err == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

type ServiceRow struct {
	Name      string `json:"name,omitempty"`
	LocalPort int    `json:"local_port"`
	Proto     string `json:"proto"`
	Class     string `json:"class"`
	IPs       int64  `json:"ips"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
	Conns     int64  `json:"conns"`
	Syns      int64  `json:"syns"`
	// Per-class byte split when rows are merged by port for display.
	VisitorBytes int64 `json:"visitor_bytes,omitempty"`
	LanBytes     int64 `json:"lan_bytes,omitempty"`
	QBBytes      int64 `json:"qb_bytes,omitempty"`
}

// ephemeralFilter drops legacy pollution rows: high local ports recorded
// as lan/visitor before direction-based classification existed (the NAS's
// own ephemeral port when it connected out). Known service/container/qB/
// custom/management ports are exempt, and unknown low ports (a home
// device using an unlisted NAS service) are kept.
func ephemeralFilter(known map[int]bool) string {
	ports := make([]int, 0, len(known))
	for p := range known {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	exempt := ""
	if len(ports) > 0 {
		parts := make([]string, len(ports))
		for i, p := range ports {
			parts[i] = fmt.Sprint(p)
		}
		exempt = fmt.Sprintf(" AND local_port NOT IN (%s)", strings.Join(parts, ","))
	}
	return fmt.Sprintf("NOT (local_port>=32768 AND class IN ('lan','visitor')%s)", exempt)
}

func (q *Queries) Services(days int, known map[int]bool) ([]ServiceRow, error) {
	rows, err := q.db.Query(fmt.Sprintf(`SELECT local_port, proto, class,
		COUNT(DISTINCT remote_ip), SUM(bytes_up), SUM(bytes_down), SUM(conns), SUM(syns)
		FROM %s WHERE bucket_ts>=? AND class IN ('visitor','qb','lan') AND %s
		GROUP BY local_port, proto, class
		ORDER BY SUM(bytes_up)+SUM(bytes_down) DESC LIMIT 50`, tableFor(days), ephemeralFilter(known)), rangeStart(days))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServiceRow{}
	for rows.Next() {
		var r ServiceRow
		if err := rows.Scan(&r.LocalPort, &r.Proto, &r.Class, &r.IPs, &r.BytesUp,
			&r.BytesDown, &r.Conns, &r.Syns); err == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

type ServiceClassStat struct {
	Class     string `json:"class"`
	IPs       int64  `json:"ips"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
	Conns     int64  `json:"conns"`
	Syns      int64  `json:"syns"`
}

type ServiceIPRow struct {
	RemoteIP    string `json:"remote_ip"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	Class       string `json:"class"`
	BytesUp     int64  `json:"bytes_up"`
	BytesDown   int64  `json:"bytes_down"`
	Conns       int64  `json:"conns"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

type ServiceDetail struct {
	LocalPort int                `json:"local_port"`
	Proto     string             `json:"proto"`
	Classes   []ServiceClassStat `json:"classes"`
	RecentIPs []ServiceIPRow     `json:"recent_ips"`
}

// ServiceDetail aggregates one local port: per-class (visitor/lan/qb)
// IP counts and bytes, plus the most recently seen remote IPs.
func (q *Queries) ServiceDetail(days, port int, proto string) (*ServiceDetail, error) {
	table, since := tableFor(days), rangeStart(days)
	d := &ServiceDetail{LocalPort: port, Proto: proto,
		Classes: []ServiceClassStat{}, RecentIPs: []ServiceIPRow{}}
	rows, err := q.db.Query(fmt.Sprintf(`SELECT class,
		COUNT(DISTINCT remote_ip), SUM(bytes_up), SUM(bytes_down), SUM(conns), SUM(syns)
		FROM %s WHERE bucket_ts>=? AND local_port=? AND proto=?
		AND class IN ('visitor','qb','lan')
		GROUP BY class ORDER BY SUM(bytes_up)+SUM(bytes_down) DESC`, table), since, port, proto)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ServiceClassStat
		if err := rows.Scan(&r.Class, &r.IPs, &r.BytesUp, &r.BytesDown, &r.Conns, &r.Syns); err == nil {
			d.Classes = append(d.Classes, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	irows, err := q.db.Query(fmt.Sprintf(`SELECT remote_ip, country_code, country, region, city, isp, class,
		SUM(bytes_up), SUM(bytes_down), SUM(conns), MIN(bucket_ts), MAX(bucket_ts)
		FROM %s WHERE bucket_ts>=? AND local_port=? AND proto=?
		AND class IN ('visitor','qb','lan')
		GROUP BY remote_ip, class ORDER BY MAX(bucket_ts) DESC LIMIT 50`, table), since, port, proto)
	if err != nil {
		return nil, err
	}
	defer irows.Close()
	for irows.Next() {
		var r ServiceIPRow
		if err := irows.Scan(&r.RemoteIP, &r.CountryCode, &r.Country, &r.Region, &r.City,
			&r.ISP, &r.Class, &r.BytesUp, &r.BytesDown, &r.Conns, &r.FirstSeen, &r.LastSeen); err == nil {
			d.RecentIPs = append(d.RecentIPs, r)
		}
	}
	return d, irows.Err()
}

type IPDetail struct {
	IP       IPRow         `json:"ip"`
	Daily    []SeriesPoint `json:"daily"`
	Services []ServiceRow  `json:"services"`
}

func (q *Queries) IPDetail(ip string, days int) (*IPDetail, error) {
	table, since := tableFor(days), rangeStart(days)
	var d IPDetail
	err := q.db.QueryRow(fmt.Sprintf(`SELECT remote_ip, prefix, country_code, country, region, city, isp,
		GROUP_CONCAT(DISTINCT class), GROUP_CONCAT(DISTINCT local_port),
		SUM(bytes_up), SUM(bytes_down), SUM(conns), SUM(syns), MIN(bucket_ts), MAX(bucket_ts)
		FROM %s WHERE remote_ip=? AND bucket_ts>=? GROUP BY remote_ip`, table), ip, since).
		Scan(&d.IP.RemoteIP, &d.IP.Prefix, &d.IP.CountryCode, &d.IP.Country, &d.IP.Region,
			&d.IP.City, &d.IP.ISP, &d.IP.Classes, &d.IP.Ports, &d.IP.BytesUp, &d.IP.BytesDown,
			&d.IP.Conns, &d.IP.Syns, &d.IP.FirstSeen, &d.IP.LastSeen)
	if err != nil {
		return nil, err
	}
	rows, err := q.db.Query(fmt.Sprintf(`SELECT bucket_ts - bucket_ts %% 86400 AS ts,
		SUM(bytes_up), SUM(bytes_down) FROM %s
		WHERE remote_ip=? AND bucket_ts>=? GROUP BY ts ORDER BY ts`, table), ip, since)
	if err == nil {
		defer rows.Close()
		d.Daily = []SeriesPoint{}
		for rows.Next() {
			var p SeriesPoint
			if err := rows.Scan(&p.TS, &p.BytesUp, &p.BytesDown); err == nil {
				d.Daily = append(d.Daily, p)
			}
		}
	}
	srows, err := q.db.Query(fmt.Sprintf(`SELECT local_port, proto, class, 1,
		SUM(bytes_up), SUM(bytes_down), SUM(conns), SUM(syns)
		FROM %s WHERE remote_ip=? AND bucket_ts>=?
		GROUP BY local_port, proto, class ORDER BY SUM(bytes_up)+SUM(bytes_down) DESC`, table), ip, since)
	if err == nil {
		defer srows.Close()
		d.Services = []ServiceRow{}
		for srows.Next() {
			var r ServiceRow
			if err := srows.Scan(&r.LocalPort, &r.Proto, &r.Class, &r.IPs, &r.BytesUp,
				&r.BytesDown, &r.Conns, &r.Syns); err == nil {
				d.Services = append(d.Services, r)
			}
		}
	}
	return &d, nil
}

type DayUpload struct {
	Date      string `json:"date"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
}

func (q *Queries) UploadDaily(days int) ([]DayUpload, error) {
	// Minute table for recent ranges so today shows up immediately instead
	// of waiting for the hourly rollup; hour table for longer ranges.
	// Aggregate by local calendar date in Go (bucket_ts % 86400 is UTC).
	table := "minute_stats"
	if days > 90 {
		table = "hour_stats"
	}
	rows, err := q.db.Query(fmt.Sprintf(`SELECT bucket_ts, SUM(bytes_up), SUM(bytes_down)
		FROM %s WHERE bucket_ts>=? AND public=1
		GROUP BY bucket_ts ORDER BY bucket_ts`, table), rangeStart(days))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayUpload{}
	for rows.Next() {
		var ts, up, down int64
		if err := rows.Scan(&ts, &up, &down); err != nil {
			continue
		}
		date := time.Unix(ts, 0).Format("2006-01-02")
		if n := len(out); n > 0 && out[n-1].Date == date {
			out[n-1].BytesUp += up
			out[n-1].BytesDown += down
		} else {
			out = append(out, DayUpload{date, up, down})
		}
	}
	return out, rows.Err()
}
