package api

import (
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/nas-guestbook/nas-guestbook/internal/capture"
	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"github.com/nas-guestbook/nas-guestbook/internal/docker"
	"github.com/nas-guestbook/nas-guestbook/internal/geo"
	"github.com/nas-guestbook/nas-guestbook/internal/query"
	"github.com/nas-guestbook/nas-guestbook/internal/storage"
)

type App struct {
	Cfg     config.Config
	Store   *storage.Store
	Queries *query.Queries
	Agg     *capture.Aggregator
	Capture *capture.Capture
	Docker  *docker.Ports
	Geo     *geo.Geo
	Index   []byte
	Version string
	MCP     http.HandlerFunc

	ovMu    sync.Mutex
	ovCache map[string]ovEntry
}

type ovEntry struct {
	at   time.Time
	body []byte
}

// serviceNames merges built-in names, Docker container names (from the
// optional socket), and user SERVICE_PORTS overrides (highest priority).
func (a *App) serviceNames() map[int]string {
	out := map[int]string{}
	for port, name := range a.Cfg.Services {
		out[port] = name
	}
	for port, name := range a.Docker.PortNames() {
		if !a.Cfg.CustomServices[port] {
			out[port] = name
		}
	}
	return out
}

func (a *App) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.index)
	mux.HandleFunc("GET /api/overview", a.overview)
	mux.HandleFunc("GET /api/countries", a.countries)
	mux.HandleFunc("GET /api/ips", a.ips)
	mux.HandleFunc("GET /api/ip", a.ipDetail)
	mux.HandleFunc("GET /api/services", a.services)
	mux.HandleFunc("GET /api/service", a.serviceDetail)
	mux.HandleFunc("GET /api/current", a.current)
	mux.HandleFunc("GET /api/export.csv", a.exportCSV)
	mux.HandleFunc("GET /api/theme", a.themeInfo)
	mux.HandleFunc("GET /theme-media", a.themeMedia)
	mux.HandleFunc("POST /api/theme", a.themeUpload)
	mux.HandleFunc("DELETE /api/theme", a.themeDelete)
	mux.HandleFunc("POST /mcp", a.MCP)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
	return a.auth(mux)
}

func (a *App) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/mcp" {
			next.ServeHTTP(w, r) // MCP has its own token check
			return
		}
		if a.Cfg.Password != "" {
			_, pass, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(a.Cfg.Password)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="NasGuestbook"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func daysParam(r *http.Request) int {
	d, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if d <= 0 {
		return 1
	}
	if d > 3650 {
		return 3650
	}
	return d
}

func (a *App) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(a.Index)
}

func (a *App) overview(w http.ResponseWriter, r *http.Request) {
	days := daysParam(r)
	includeQB := r.URL.Query().Get("qb") == "1"
	// The panel auto-refreshes every 30s; serve a 60s cache so the
	// aggregation queries run at most once a minute per view.
	key := fmt.Sprintf("%d|%v", days, includeQB)
	a.ovMu.Lock()
	if e, ok := a.ovCache[key]; ok && time.Since(e.at) < time.Minute {
		a.ovMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(e.body)
		return
	}
	a.ovMu.Unlock()
	totals, err := a.Queries.Totals(days, includeQB, a.Cfg.MgmtPorts)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	series, _ := a.Queries.Series(days)
	countries, _ := a.Queries.Countries(days, includeQB, 10)
	services := a.mergedServices(days)
	status, iface := a.Capture.Status()
	body, _ := json.Marshal(map[string]any{
		"totals": totals, "series": series, "countries": countries, "services": services,
		"capture_status": status, "iface": iface, "version": a.Version, "docker_status": a.Docker.Status(),
		"db_mb": a.Store.DBSizeMB(filepath.Join(a.Cfg.DataDir, "guestbook.db")),
		"retention": map[string]int64{
			"minute_days": int64(a.Cfg.MinuteDays), "hour_days": int64(a.Cfg.HourDays),
			"day_days": int64(a.Cfg.DayDays), "max_db_mb": a.Cfg.MaxDBMB,
		},
		"service_names": a.serviceNames(), "qb_ports": keysOf(a.qbPorts()),
		"geo_updated": a.geoUpdated(),
		"mgmt_ports":  keysOf(a.Cfg.MgmtPorts),
	})
	a.ovMu.Lock()
	if a.ovCache == nil {
		a.ovCache = map[string]ovEntry{}
	}
	a.ovCache[key] = ovEntry{at: time.Now(), body: body}
	a.ovMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a *App) qbPorts() map[int]bool {
	out := map[int]bool{}
	for p := range a.Cfg.QBPorts {
		out[p] = true
	}
	for p := range a.Docker.QBPorts() {
		out[p] = true
	}
	return out
}

func (a *App) geoUpdated() int64 {
	if a.Geo == nil {
		return 0
	}
	return a.Geo.UpdatedAt()
}

func keysOf(m map[int]bool) []int {
	out := []int{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func (a *App) countries(w http.ResponseWriter, r *http.Request) {
	rows, err := a.Queries.Countries(daysParam(r), r.URL.Query().Get("qb") == "1", 100)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, rows)
}

func (a *App) ips(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := a.Queries.IPs(daysParam(r), q.Get("q"), q.Get("country"), q.Get("class"), limit)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, rows)
}

func (a *App) ipDetail(w http.ResponseWriter, r *http.Request) {
	d, err := a.Queries.IPDetail(r.URL.Query().Get("ip"), daysParam(r))
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	writeJSON(w, d)
}

func (a *App) services(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"services": a.mergedServices(daysParam(r)), "names": a.serviceNames()})
}

// mergedServices returns one row per port/proto with per-class byte
// split, plus zero-traffic rows for container ports known via Docker.
func (a *App) mergedServices(days int) []query.ServiceRow {
	rows, _ := a.Queries.Services(days, a.knownPorts())
	names := a.serviceNames()
	merged := map[string]*query.ServiceRow{}
	var order []string
	for _, r := range rows {
		key := fmt.Sprintf("%d/%s", r.LocalPort, r.Proto)
		m, ok := merged[key]
		if !ok {
			cp := r
			cp.Class = "mixed"
			if r.Class == "qb" {
				cp.Name = "qB 做种"
			} else if n := names[r.LocalPort]; n != "" {
				cp.Name = n
			}
			merged[key] = &cp
			order = append(order, key)
			m = &cp
		} else {
			m.IPs += r.IPs
			m.BytesUp += r.BytesUp
			m.BytesDown += r.BytesDown
			m.Conns += r.Conns
			m.Syns += r.Syns
		}
		switch r.Class {
		case "visitor":
			m.VisitorBytes += r.BytesUp + r.BytesDown
		case "lan":
			m.LanBytes += r.BytesUp + r.BytesDown
		case "qb":
			m.QBBytes += r.BytesUp + r.BytesDown
		}
	}
	out := make([]query.ServiceRow, 0, len(order))
	for _, k := range order {
		out = append(out, *merged[k])
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BytesUp+out[i].BytesDown > out[j].BytesUp+out[j].BytesDown
	})
	var idle []query.ServiceRow
	for _, cp := range a.Docker.ContainerPorts() {
		if _, ok := merged[fmt.Sprintf("%d/%s", cp.Port, cp.Proto)]; ok {
			continue
		}
		name := cp.Name
		if a.Cfg.CustomServices[cp.Port] {
			name = names[cp.Port]
		}
		idle = append(idle, query.ServiceRow{Name: name, LocalPort: cp.Port,
			Proto: cp.Proto, Class: "container"})
	}
	sort.Slice(idle, func(i, j int) bool { return idle[i].LocalPort < idle[j].LocalPort })
	return append(out, idle...)
}

// knownPorts is every port exempt from the ephemeral-port filter:
// built-in/custom/management/qB plus Docker container ports.
func (a *App) knownPorts() map[int]bool {
	out := a.Cfg.KnownPorts()
	for _, cp := range a.Docker.ContainerPorts() {
		out[cp.Port] = true
	}
	for p := range a.Docker.QBPorts() {
		out[p] = true
	}
	return out
}

func (a *App) serviceDetail(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || port <= 0 || port > 65535 {
		http.Error(w, "bad port", http.StatusBadRequest)
		return
	}
	proto := r.URL.Query().Get("proto")
	if proto != "udp" {
		proto = "tcp"
	}
	d, err := a.Queries.ServiceDetail(daysParam(r), port, proto)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	name := a.serviceNames()[port]
	writeJSON(w, map[string]any{"name": name, "local_port": d.LocalPort, "proto": d.Proto,
		"classes": d.Classes, "recent_ips": d.RecentIPs})
}

func (a *App) current(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.Agg.Current())
}

func (a *App) exportCSV(w http.ResponseWriter, r *http.Request) {
	rows, err := a.Queries.IPs(daysParam(r), "", "", "", 1000)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=guestbook-ips.csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ip", "prefix", "country_code", "country", "region", "city", "isp",
		"classes", "ports", "bytes_up", "bytes_down", "conns", "syns", "first_seen", "last_seen"})
	for _, row := range rows {
		_ = cw.Write([]string{row.RemoteIP, row.Prefix, row.CountryCode, row.Country, row.Region,
			row.City, row.ISP, row.Classes, row.Ports,
			strconv.FormatInt(row.BytesUp, 10), strconv.FormatInt(row.BytesDown, 10),
			strconv.FormatInt(row.Conns, 10), strconv.FormatInt(row.Syns, 10),
			strconv.FormatInt(row.FirstSeen, 10), strconv.FormatInt(row.LastSeen, 10)})
	}
	cw.Flush()
}
