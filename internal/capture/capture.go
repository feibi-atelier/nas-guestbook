package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"github.com/nas-guestbook/nas-guestbook/internal/geo"
	"github.com/nas-guestbook/nas-guestbook/internal/storage"
)

type packet struct {
	remote     netip.Addr
	localPort  int
	remotePort int
	proto      string
	inbound    bool // remote -> NAS
	bytes      int64
	syn        bool // TCP SYN without ACK
	synAck     bool
}

type flowKey struct {
	proto      string
	remote     netip.Addr
	remotePort int
	localPort  int
}

type bucketKey struct {
	ts     int64
	remote netip.Addr
	port   int
	proto  string
	class  string
}

type flow struct {
	class string
	first time.Time
	last  time.Time
	up    int64
	down  int64
}

// Aggregator folds packets into per-minute buckets and flushes to SQLite.
// NotifyFunc receives alert events: kind is mgmt/new_country/upload,
// key identifies the cooldown bucket (IP, country code, or date).
type NotifyFunc func(kind, title, text, key string)

type Aggregator struct {
	store *storage.Store
	geo   *geo.Geo
	cfg   config.Config

	// QBExtra supplies auto-detected qB ports (docker env) on top of the
	// manual QB_PORTS config. Notify, when set, receives alert events.
	QBExtra func() map[int]bool
	Notify  NotifyFunc

	mu        sync.Mutex
	pending   map[bucketKey]*storage.Bucket
	flows     map[flowKey]*flow
	countries map[string]bool // visitor country codes already seen
	upDay     string
	upYear    int
	upYearDay int
	upBytes   int64
	upAlerted bool
}

func NewAggregator(store *storage.Store, g *geo.Geo, cfg config.Config) *Aggregator {
	a := &Aggregator{store: store, geo: g, cfg: cfg,
		pending: map[bucketKey]*storage.Bucket{}, flows: map[flowKey]*flow{},
		countries: map[string]bool{}}
	if store != nil {
		for _, code := range store.VisitorCountries() {
			a.countries[code] = true
		}
		now := time.Now()
		a.upYear, a.upYearDay = now.Year(), now.YearDay()
		a.upDay = now.Format("2006-01-02")
		a.upBytes = store.TodayPublicUpload()
		a.upAlerted = cfg.NotifyUploadMB > 0 && a.upBytes >= cfg.NotifyUploadMB<<20
	}
	return a
}

func (a *Aggregator) Add(p packet) {
	now := time.Now()
	public := p.remote.IsGlobalUnicast() && !p.remote.IsPrivate()
	fk := flowKey{p.proto, p.remote, p.remotePort, p.localPort}

	a.mu.Lock()
	f, known := a.flows[fk]
	if !known || now.Sub(f.last) > 10*time.Minute {
		f = &flow{first: now, class: a.classify(p, public)}
		a.flows[fk] = f
		known = false
	}
	f.last = now
	if p.inbound {
		f.down += p.bytes
	} else {
		f.up += p.bytes
	}
	class := f.class

	// Record the meaningful service port: local port for inbound
	// visitors/qB/LAN, remote port for outbound (local side is an
	// ephemeral port that changes every connection).
	svcPort := p.localPort
	if class == "outbound" {
		svcPort = p.remotePort
	}
	bucketTS := now.Truncate(time.Minute).Unix()
	key := bucketKey{bucketTS, p.remote, svcPort, p.proto, class}
	b, ok := a.pending[key]
	if !ok {
		info := a.geo.Lookup(p.remote)
		pub := 0
		if public {
			pub = 1
		}
		b = &storage.Bucket{TS: bucketTS, RemoteIP: p.remote.String(), Prefix: geo.PrefixOf(p.remote),
			CountryCode: info.CountryCode, Country: info.Country, Region: info.Region,
			City: info.City, ISP: info.ISP, LocalPort: svcPort, Proto: p.proto,
			Class: class, Public: pub}
		a.pending[key] = b
	}
	if p.inbound {
		b.BytesDown += p.bytes
	} else {
		b.BytesUp += p.bytes
	}
	b.Packets++
	if p.syn || p.synAck {
		b.Syns++
		b.Conns++
	} else if p.proto == "udp" && !known {
		b.Conns++
	}
	events := a.alertEvents(p, public, class, known, b)
	a.mu.Unlock()
	if a.Notify != nil {
		for _, e := range events {
			a.Notify(e[0], e[1], e[2], e[3])
		}
	}
}

// alertEvents builds notification events for one packet. Caller holds mu.
// Content never includes the NAS's own public address.
func (a *Aggregator) alertEvents(p packet, public bool, class string, knownFlow bool, b *storage.Bucket) [][4]string {
	if a.Notify == nil {
		return nil
	}
	var out [][4]string
	if public && class == "visitor" && !knownFlow {
		if a.cfg.MgmtPorts[p.localPort] {
			out = append(out, [4]string{"mgmt", "访客簿：管理端口被访问",
				fmt.Sprintf("%s（%s %s）正在访问管理端口 %d/%s", p.remote, b.Country, b.City, p.localPort, p.proto),
				"mgmt|" + p.remote.String()})
		}
		if b.CountryCode != "" && b.CountryCode != "??" && !a.countries[b.CountryCode] {
			a.countries[b.CountryCode] = true
			out = append(out, [4]string{"new_country", "访客簿：新国家访客",
				fmt.Sprintf("首次出现来自 %s 的访客 %s（%s %s），访问端口 %d/%s", b.Country, p.remote, b.Region, b.City, p.localPort, p.proto),
				"country|" + b.CountryCode})
		}
	}
	if public && !p.inbound && a.cfg.NotifyUploadMB > 0 {
		now := time.Now()
		if now.YearDay() != a.upYearDay || now.Year() != a.upYear {
			a.upYear, a.upYearDay = now.Year(), now.YearDay()
			a.upDay = now.Format("2006-01-02")
			a.upBytes, a.upAlerted = 0, false
		}
		day := a.upDay
		a.upBytes += p.bytes
		if !a.upAlerted && a.upBytes >= a.cfg.NotifyUploadMB<<20 {
			a.upAlerted = true
			out = append(out, [4]string{"upload", "访客簿：今日公网上传超阈值",
				fmt.Sprintf("今日公网上传已达 %d MB（阈值 %d MB）", a.upBytes>>20, a.cfg.NotifyUploadMB),
				"upload|" + day})
		}
	}
	return out
}

func (a *Aggregator) isQBPort(port int) bool {
	if a.cfg.QBPorts[port] {
		return true
	}
	return a.QBExtra != nil && a.QBExtra()[port]
}

func (a *Aggregator) classify(p packet, public bool) string {
	if a.isQBPort(p.localPort) {
		return "qb"
	}
	if !public {
		return a.classifyLAN(p)
	}
	if p.syn && p.inbound {
		return "visitor"
	}
	if p.syn && !p.inbound {
		return "outbound"
	}
	if p.synAck {
		// SYN-ACK inbound: remote answering our SYN -> we initiated.
		// SYN-ACK outbound: we answer a visitor's SYN -> they initiated.
		if p.inbound {
			return "outbound"
		}
		return "visitor"
	}
	if _, isService := a.cfg.Services[p.localPort]; isService {
		return "visitor"
	}
	// No SYN seen (capture started mid-flow, or UDP): an inbound packet
	// to a random local port is far more likely a reply to our own
	// outbound connection (e.g. P2P peer) than an unsolicited visitor,
	// especially behind CGNAT where unsolicited IPv4 cannot arrive.
	return "outbound"
}

// classifyLAN separates home devices connecting INTO a NAS service
// ("lan", recorded under the local service port) from the NAS itself
// connecting OUT to a home device ("outbound", recorded under the
// remote service port). Without this, every NAS-initiated LAN
// connection polluted the service list with its ephemeral local port.
func (a *Aggregator) classifyLAN(p packet) string {
	if p.syn {
		if p.inbound {
			return "lan"
		}
		return "outbound"
	}
	if p.synAck {
		if p.inbound {
			return "outbound"
		}
		return "lan"
	}
	// No SYN seen (UDP, or capture started mid-flow): infer from which
	// side looks like a service port. Known services and low ports on
	// our side mean devices are using a NAS service; an ephemeral
	// local port talking to a service port means we initiated.
	_, localSvc := a.cfg.Services[p.localPort]
	if localSvc || p.localPort < 32768 {
		if p.remotePort >= 32768 || p.inbound {
			return "lan"
		}
	}
	if p.localPort >= 32768 && p.remotePort < 32768 {
		return "outbound"
	}
	if p.inbound {
		return "lan"
	}
	return "outbound"
}

func (a *Aggregator) Run(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			a.flush()
			return
		case <-tick.C:
			a.flush()
		}
	}
}

func (a *Aggregator) flush() {
	a.mu.Lock()
	if len(a.pending) == 0 {
		a.mu.Unlock()
		return
	}
	buckets := make([]storage.Bucket, 0, len(a.pending))
	for _, b := range a.pending {
		buckets = append(buckets, *b)
	}
	a.pending = map[bucketKey]*storage.Bucket{}
	// Prune stale flows.
	cutoff := time.Now().Add(-15 * time.Minute)
	for k, f := range a.flows {
		if f.last.Before(cutoff) {
			delete(a.flows, k)
		}
	}
	a.mu.Unlock()
	if err := a.store.Flush(buckets); err != nil {
		log.Printf("flush: %v", err)
	}
}

type CurrentFlow struct {
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	LocalPort  int    `json:"local_port"`
	Proto      string `json:"proto"`
	Class      string `json:"class"`
	BytesUp    int64  `json:"bytes_up"`
	BytesDown  int64  `json:"bytes_down"`
	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
}

func (a *Aggregator) Current() []CurrentFlow {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]CurrentFlow, 0, len(a.flows))
	for k, f := range a.flows {
		out = append(out, CurrentFlow{k.remote.String(), k.remotePort, k.localPort, k.proto,
			f.class, f.up, f.down, f.first.Unix(), f.last.Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// Capture reads raw frames from one physical interface via AF_PACKET.
// It only ever sees traffic to/from this NAS itself.
type Capture struct {
	cfg    config.Config
	agg    *Aggregator
	mu     sync.RWMutex
	status string
	iface  string
}

func New(cfg config.Config, agg *Aggregator) *Capture {
	return &Capture{cfg: cfg, agg: agg, status: "starting"}
}

func (c *Capture) SetStatus(s string) {
	c.mu.Lock()
	c.status = s
	c.mu.Unlock()
}

func (c *Capture) Status() (string, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status, c.iface
}

func defaultIface() string {
	// IPv4 default route from /proc/net/route (destination 00000000).
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) > 1 && fields[1] == "00000000" {
				return fields[0]
			}
		}
	}
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback == 0 && ifc.Flags&net.FlagUp != 0 &&
			!strings.HasPrefix(ifc.Name, "docker") && !strings.HasPrefix(ifc.Name, "veth") &&
			!strings.HasPrefix(ifc.Name, "br-") {
			return ifc.Name
		}
	}
	return ""
}

func localAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
					out[addr.Unmap()] = true
				}
			}
		}
	}
	return out
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (c *Capture) Run(ctx context.Context) {
	name := c.cfg.Iface
	if name == "" {
		name = defaultIface()
	}
	if name == "" {
		c.SetStatus("no interface found; set IFACE")
		log.Printf("capture: no interface found, set IFACE")
		return
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		c.SetStatus("interface " + name + " not found")
		log.Printf("capture: %v", err)
		return
	}
	const ethPAll = 0x0003
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		c.SetStatus("socket failed: " + err.Error() + " (needs NET_RAW / host network)")
		log.Printf("capture: socket: %v (container needs cap_add NET_RAW and network_mode host)", err)
		return
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifc.Index}); err != nil {
		c.SetStatus("bind failed: " + err.Error())
		log.Printf("capture: bind: %v", err)
		return
	}
	// Wake up periodically so ctx cancellation is noticed.
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	c.mu.Lock()
	c.iface = name
	c.status = "capturing"
	c.mu.Unlock()
	log.Printf("capture: listening on %s", name)

	locals := localAddrs()
	refresh := time.Now()
	buf := make([]byte, 65536)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		if time.Since(refresh) > time.Minute {
			locals = localAddrs()
			refresh = time.Now()
		}
		if p, ok := parseFrame(buf[:n], locals); ok {
			c.agg.Add(p)
		}
	}
}

func parseFrame(frame []byte, locals map[netip.Addr]bool) (packet, bool) {
	if len(frame) < 14 {
		return packet{}, false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for etherType == 0x8100 || etherType == 0x88a8 { // VLAN tags
		if len(frame) < off+4 {
			return packet{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	payload := frame[off:]
	switch etherType {
	case 0x0800:
		return parseIPv4(payload, locals)
	case 0x86dd:
		return parseIPv6(payload, locals)
	}
	return packet{}, false
}

func finish(src, dst netip.Addr, protoNum byte, l4 []byte, total int, locals map[netip.Addr]bool) (packet, bool) {
	srcLocal, dstLocal := locals[src], locals[dst]
	if srcLocal == dstLocal {
		return packet{}, false // neither or both local: not NAS internet traffic
	}
	p := packet{bytes: int64(total), inbound: dstLocal}
	if p.inbound {
		p.remote = src
	} else {
		p.remote = dst
	}
	if p.remote.IsMulticast() || p.remote.IsUnspecified() {
		return packet{}, false
	}
	switch protoNum {
	case 6: // TCP
		if len(l4) < 20 {
			return packet{}, false
		}
		p.proto = "tcp"
		sport := int(binary.BigEndian.Uint16(l4[0:2]))
		dport := int(binary.BigEndian.Uint16(l4[2:4]))
		flags := l4[13]
		p.syn = flags&0x02 != 0 && flags&0x10 == 0
		p.synAck = flags&0x02 != 0 && flags&0x10 != 0
		if p.inbound {
			p.remotePort, p.localPort = sport, dport
		} else {
			p.localPort, p.remotePort = sport, dport
		}
	case 17: // UDP
		if len(l4) < 8 {
			return packet{}, false
		}
		p.proto = "udp"
		sport := int(binary.BigEndian.Uint16(l4[0:2]))
		dport := int(binary.BigEndian.Uint16(l4[2:4]))
		if p.inbound {
			p.remotePort, p.localPort = sport, dport
		} else {
			p.localPort, p.remotePort = sport, dport
		}
	default:
		return packet{}, false
	}
	return p, true
}

func parseIPv4(b []byte, locals map[netip.Addr]bool) (packet, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return packet{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return packet{}, false
	}
	frag := binary.BigEndian.Uint16(b[6:8])
	if frag&0x1fff != 0 {
		return packet{}, false // non-first fragment has no ports
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total == 0 || total > len(b) {
		total = len(b)
	}
	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	return finish(src, dst, b[9], b[ihl:total], total, locals)
}

func parseIPv6(b []byte, locals map[netip.Addr]bool) (packet, bool) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return packet{}, false
	}
	payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
	next := b[6]
	src := netip.AddrFrom16([16]byte(b[8:24]))
	dst := netip.AddrFrom16([16]byte(b[24:40]))
	off := 40
	for {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(b) < off+2 {
				return packet{}, false
			}
			next, off = b[off], off+(int(b[off+1])+1)*8
		case 44: // fragment
			if len(b) < off+8 || binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
				return packet{}, false
			}
			next, off = b[off], off+8
		default:
			total := 40 + payloadLen
			if payloadLen == 0 || total > len(b) {
				total = len(b)
			}
			if off > total {
				return packet{}, false
			}
			return finish(src, dst, next, b[off:total], total, locals)
		}
		if off > len(b) {
			return packet{}, false
		}
	}
}
