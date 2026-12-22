package geo

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

type GeoInfo struct {
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
}

// Geo looks up country/region/city/ISP from offline ip2region xdb files.
// No visitor IP ever leaves the NAS.
type Geo struct {
	dataDir string
	v4      atomic.Pointer[xdb.Searcher]
	v6      atomic.Pointer[xdb.Searcher]
	updated atomic.Int64 // unix seconds of newest xdb file in use
	mu      sync.Mutex
	cache   map[netip.Prefix]GeoInfo
}

func New(dataDir string) *Geo {
	g := &Geo{dataDir: dataDir, cache: map[netip.Prefix]GeoInfo{}}
	g.load(xdb.IPv4, "ip2region_v4.xdb")
	g.load(xdb.IPv6, "ip2region_v6.xdb")
	return g
}

func (g *Geo) load(version *xdb.Version, name string) bool {
	path := filepath.Join(g.dataDir, name)
	s, err := xdb.NewWithFileOnly(version, path)
	if err != nil {
		log.Printf("geo: %s unavailable (%v); countries will show as unknown", name, err)
		return false
	}
	if version == xdb.IPv4 {
		g.v4.Store(s)
	} else {
		g.v6.Store(s)
	}
	if fi, err := os.Stat(path); err == nil {
		for {
			cur := g.updated.Load()
			if fi.ModTime().Unix() <= cur || g.updated.CompareAndSwap(cur, fi.ModTime().Unix()) {
				break
			}
		}
	}
	return true
}

// UpdatedAt returns when the offline database in use was last updated.
func (g *Geo) UpdatedAt() int64 { return g.updated.Load() }

const xdbBaseURL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/"

// UpdateLoop checks the upstream ip2region repo every interval and hot
// swaps in newer xdb files without a restart. Failures keep the old
// database and retry next cycle.
func (g *Geo) UpdateLoop(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.UpdateOnce(ctx, xdbBaseURL)
		}
	}
}

// UpdateOnce downloads both xdb files from baseURL and swaps in any that
// changed and validate. Exported for tests with a local server.
func (g *Geo) UpdateOnce(ctx context.Context, baseURL string) {
	client := &http.Client{Timeout: 5 * time.Minute}
	for _, f := range []struct {
		version *xdb.Version
		name    string
	}{{xdb.IPv4, "ip2region_v4.xdb"}, {xdb.IPv6, "ip2region_v6.xdb"}} {
		if err := g.updateFile(ctx, client, baseURL+f.name, f.version, f.name); err != nil {
			log.Printf("geo: update %s: %v (keeping old database)", f.name, err)
		}
	}
}

func (g *Geo) updateFile(ctx context.Context, client *http.Client, url string, version *xdb.Version, name string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download returned %s", resp.Status)
	}
	tmp := filepath.Join(g.dataDir, name+".tmp")
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, io.LimitReader(resp.Body, 256<<20))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(tmp)
		return fmt.Errorf("download incomplete: %v %v", copyErr, closeErr)
	}
	// Validate before swapping: must open as xdb and answer a probe.
	probe, err := xdb.NewWithFileOnly(version, tmp)
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a valid xdb: %w", err)
	}
	probeIP := "223.5.5.5"
	if version == xdb.IPv6 {
		probeIP = "2409:8a00::1"
	}
	if _, err := probe.Search(probeIP); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded xdb failed probe: %w", err)
	}
	dst := filepath.Join(g.dataDir, name)
	if sameFile(tmp, dst) {
		os.Remove(tmp)
		return nil
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	if !g.load(version, name) {
		return fmt.Errorf("reload after update failed")
	}
	g.mu.Lock()
	g.cache = map[netip.Prefix]GeoInfo{}
	g.mu.Unlock()
	log.Printf("geo: %s updated", name)
	return nil
}

func sameFile(a, b string) bool {
	hash := func(path string) ([32]byte, bool) {
		f, err := os.Open(path)
		if err != nil {
			return [32]byte{}, false
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return [32]byte{}, false
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		return sum, true
	}
	ha, oka := hash(a)
	hb, okb := hash(b)
	return oka && okb && ha == hb
}

func PrefixOf(ip netip.Addr) string {
	if ip.Is4() || ip.Is4In6() {
		b := ip.Unmap().As4()
		return netip.AddrFrom4([4]byte{b[0], b[1], b[2], 0}).String() + "/24"
	}
	b := ip.As16()
	for i := 8; i < 16; i++ {
		b[i] = 0
	}
	return netip.AddrFrom16(b).String() + "/64"
}

func (g *Geo) Lookup(ip netip.Addr) GeoInfo {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return GeoInfo{CountryCode: "LAN", Country: "局域网"}
	}
	bits := 64
	if ip.Is4() || ip.Is4In6() {
		bits = 24
		ip = ip.Unmap()
	}
	key := netip.PrefixFrom(ip, bits).Masked()
	g.mu.Lock()
	info, ok := g.cache[key]
	g.mu.Unlock()
	if ok {
		return info
	}
	info = GeoInfo{CountryCode: "??", Country: "未知"}
	var raw string
	var err error
	if ip.Is4() || ip.Is4In6() {
		if s := g.v4.Load(); s != nil {
			raw, err = s.Search(ip.Unmap().String())
		}
	} else if s := g.v6.Load(); s != nil {
		raw, err = s.Search(ip.String())
	}
	if err == nil && raw != "" {
		// Format: Country|Province|City|ISP|iso-alpha2-code, "0" means empty.
		parts := strings.Split(raw, "|")
		get := func(i int) string {
			if i < len(parts) && parts[i] != "0" {
				return parts[i]
			}
			return ""
		}
		info.Country = get(0)
		info.Region = get(1)
		info.City = get(2)
		info.ISP = get(3)
		info.CountryCode = get(4)
		if info.Country == "" {
			info.Country = "未知"
		}
		if info.CountryCode == "" {
			info.CountryCode = "??"
		}
	}
	g.mu.Lock()
	if len(g.cache) > 5000 {
		g.cache = map[netip.Prefix]GeoInfo{}
	}
	g.cache[key] = info
	g.mu.Unlock()
	return info
}
