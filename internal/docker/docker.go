package docker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Optional Docker socket integration: map host ports to container names so
// the panel can say "3000 (new-api)" instead of just "3000". Read-only use:
// only GET /containers/json and GET /containers/{id}/json are ever called.
// If the socket is not mounted, this silently does nothing.
type Ports struct {
	sock    string
	procDir string // /proc/net override for tests
	mu      sync.Mutex
	cache   map[int]string
	ports   []ContainerPort
	qbPorts map[int]bool
	at      time.Time
	status  string
}

// Status reports whether the socket is reachable, for the panel header.
func (d *Ports) Status() string {
	if d == nil || d.sock == "" {
		return "off"
	}
	if _, err := os.Stat(d.sock); err != nil {
		return "sock missing"
	}
	d.PortNames()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.status != "" {
		return d.status
	}
	return "unknown"
}

func New(sock string) *Ports {
	if sock == "off" || sock == "none" {
		sock = ""
	}
	return &Ports{sock: sock, procDir: "/proc/net", qbPorts: map[int]bool{}}
}

func (d *Ports) client() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", d.sock)
			},
		},
	}
}

type container struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
	Ports []struct {
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
}

func (d *Ports) get(path string, out any) bool {
	resp, err := d.client().Get("http://docker" + path)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	return json.NewDecoder(resp.Body).Decode(out) == nil
}

// ContainerPort is one host port owned by a container.
type ContainerPort struct {
	Port  int
	Proto string
	Name  string
}

// ContainerPorts returns every known container host port, cached a minute.
func (d *Ports) ContainerPorts() []ContainerPort {
	names := d.PortNames()
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]ContainerPort, 0, len(d.ports))
	for _, p := range d.ports {
		if names[p.Port] == p.Name {
			out = append(out, p)
		}
	}
	return out
}

// QBPorts returns qBittorrent BT ports auto-detected from container
// environment (TORRENTING_PORT etc.), cached with the container list.
func (d *Ports) QBPorts() map[int]bool {
	if d == nil || d.sock == "" {
		return nil
	}
	d.PortNames()
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[int]bool{}
	for p := range d.qbPorts {
		out[p] = true
	}
	return out
}

// PortNames returns host port -> container name, cached for a minute.
func (d *Ports) PortNames() map[int]string {
	if d == nil || d.sock == "" {
		return nil
	}
	if _, err := os.Stat(d.sock); err != nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cache != nil && time.Since(d.at) < time.Minute {
		return d.cache
	}
	var containers []container
	if !d.get("/containers/json", &containers) {
		d.status = "sock error"
		return d.cache
	}
	out := map[int]string{}
	qb := map[int]bool{}
	listening := listeningPorts(d.procDir)
	var ports []ContainerPort
	seenPort := map[string]bool{}
	addPort := func(port int, proto, name string) {
		if proto == "" {
			proto = "tcp"
		}
		if _, exists := out[port]; !exists {
			out[port] = name
		}
		key := strconv.Itoa(port) + "/" + proto
		if !seenPort[key] {
			seenPort[key] = true
			ports = append(ports, ContainerPort{Port: port, Proto: proto, Name: name})
		}
	}
	for _, c := range containers {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		if name == "" {
			name = c.Image
		}
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				addPort(p.PublicPort, p.Type, name)
			}
		}
		isQB := strings.Contains(strings.ToLower(name+" "+c.Image), "qbittorrent")
		if c.HostConfig.NetworkMode == "host" || isQB {
			var inspect struct {
				Config struct {
					ExposedPorts map[string]any `json:"ExposedPorts"`
					Env          []string       `json:"Env"`
				} `json:"Config"`
			}
			if d.get("/containers/"+c.ID+"/json", &inspect) {
				if isQB {
					for _, p := range qbPortsFromEnv(inspect.Config.Env) {
						qb[p] = true
					}
				}
				// Host-network containers have no port mappings; their
				// image-declared ExposedPorts are only a claim (qB images
				// declare 6881 even when configured for another port), so
				// only list declared ports actually listening on the host.
				if c.HostConfig.NetworkMode == "host" {
					for key := range inspect.Config.ExposedPorts {
						parts := strings.SplitN(key, "/", 2)
						if n, err := strconv.Atoi(parts[0]); err == nil {
							proto := "tcp"
							if len(parts) == 2 {
								proto = parts[1]
							}
							if listening == nil || listening[strconv.Itoa(n)+"/"+proto] {
								addPort(n, proto, name)
							}
						}
					}
				}
			}
		}
	}
	d.cache = out
	d.ports = ports
	d.qbPorts = qb
	d.at = time.Now()
	d.status = "ok " + strconv.Itoa(len(containers)) + " containers"
	return out
}

var qbEnvKeys = map[string]bool{
	"TORRENTING_PORT": true, "QB_TORRENTING_PORT": true,
	"TORRENT_PORT": true, "BT_PORT": true, "QBITTORRENT_PORT": true,
}

// qbPortsFromEnv extracts the BT listen port from qBittorrent container
// environment variables. Returns nothing when unset: never guess a port.
func qbPortsFromEnv(env []string) []int {
	var out []int
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !qbEnvKeys[strings.ToUpper(strings.TrimSpace(k))] {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	return out
}

// listeningPorts reads the kernel socket tables under procDir and returns
// "port/proto" for sockets in listen state (TCP LISTEN, UDP unconnected).
// Returns nil when the tables cannot be read, meaning "unknown, do not
// filter" rather than hiding every declared port.
func listeningPorts(procDir string) map[string]bool {
	out := map[string]bool{}
	read := 0
	for _, f := range []struct{ name, proto string }{
		{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"},
	} {
		raw, err := os.ReadFile(procDir + "/" + f.name)
		if err != nil {
			continue
		}
		read++
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// local_address is HEXIP:HEXPORT; st is socket state.
			_, hexPort, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			st := fields[3]
			if f.proto == "tcp" && st != "0A" { // LISTEN
				continue
			}
			if f.proto == "udp" && st != "07" { // unconnected/bound
				continue
			}
			if n, err := strconv.ParseInt(hexPort, 16, 32); err == nil && n > 0 {
				out[strconv.Itoa(int(n))+"/"+f.proto] = true
			}
		}
	}
	if read == 0 {
		return nil
	}
	return out
}
