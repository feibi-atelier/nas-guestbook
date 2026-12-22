package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Addr           string
	DataDir        string
	Iface          string
	Password       string
	MCPToken       string
	QBPorts        map[int]bool
	Services       map[int]string
	MgmtPorts      map[int]bool
	MinuteDays     int
	HourDays       int
	DayDays        int
	MaxDBMB        int64
	Demo           bool
	DisableCapture bool
	DockerSock     string
	CustomServices map[int]bool
	NotifyURL      string
	NotifyToken    string
	NotifyUploadMB int64
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil {
		return v
	}
	return def
}

func parsePorts(s string) map[int]bool {
	out := map[int]bool{}
	for _, p := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n < 65536 {
			out[n] = true
		}
	}
	return out
}

// Load reads configuration from environment variables.
func Load() Config {
	services := map[int]string{
		21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 445: "SMB",
		3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 8080: "Web 服务",
		8088: "面板", 9000: "Web 服务", 18088: "访客簿", 32400: "Plex",
	}
	custom := map[int]bool{}
	for _, item := range strings.Split(os.Getenv("SERVICE_PORTS"), ",") {
		kv := strings.SplitN(strings.TrimSpace(item), "=", 2)
		if len(kv) == 2 {
			if n, err := strconv.Atoi(strings.TrimSpace(kv[0])); err == nil {
				services[n] = strings.TrimSpace(kv[1])
				custom[n] = true
			}
		}
	}
	return Config{
		Addr:           env("ADDR", "0.0.0.0:18088"),
		DataDir:        env("DATA_DIR", "/data"),
		Iface:          os.Getenv("IFACE"),
		Password:       os.Getenv("PASSWORD"),
		MCPToken:       os.Getenv("MCP_TOKEN"),
		QBPorts:        parsePorts(os.Getenv("QB_PORTS")),
		Services:       services,
		MgmtPorts:      parsePorts(env("MGMT_PORTS", "21,22,445,3306,5432,6379")),
		MinuteDays:     envInt("RETENTION_MINUTE_DAYS", 7),
		HourDays:       envInt("RETENTION_HOUR_DAYS", 365),
		DayDays:        envInt("RETENTION_DAY_DAYS", 365),
		MaxDBMB:        int64(envInt("MAX_DB_MB", 1024)),
		Demo:           os.Getenv("DEMO") == "1",
		DisableCapture: os.Getenv("DISABLE_CAPTURE") == "1",
		DockerSock:     env("DOCKER_SOCK", "/var/run/docker.sock"),
		CustomServices: custom,
		NotifyURL:      os.Getenv("NOTIFY_WEBHOOK_URL"),
		NotifyToken:    os.Getenv("NOTIFY_TOKEN"),
		NotifyUploadMB: int64(envInt("NOTIFY_UPLOAD_MB", 10240)),
	}
}

// KnownPorts returns every port that counts as a real service for
// filtering purposes: built-in/custom service names, management ports
// and qB ports. Callers may add Docker container ports on top.
func (c Config) KnownPorts() map[int]bool {
	out := map[int]bool{}
	for p := range c.Services {
		out[p] = true
	}
	for p := range c.MgmtPorts {
		out[p] = true
	}
	for p := range c.QBPorts {
		out[p] = true
	}
	return out
}
