// Package config loads and validates MetaCore configuration from the
// environment (FR-12). Secure-by-default is enforced here (NFR-2): plaintext
// gRPC is only possible with an explicit double opt-in — PROFILE=dev AND
// GRPC_ALLOW_INSECURE=true — and never on a non-loopback bind address.
package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Config is the validated runtime configuration of MetaCore.
type Config struct {
	// Core
	DBDSN        string // required
	BindAddr     string // METACORE_BIND_ADDR, default 127.0.0.1:50051
	HealthAddr   string // HEALTH_BIND_ADDR, default :9090
	Profile      string // "" (production) or "dev"
	OperatorID   string // CN allowed to call EnqueueTask, default "metacore-ops"
	AgentAPIKey  string // optional dev fallback for agent identity (metadata)
	VectorDim    int    // VECTOR_DIM, default 768 (must match swarm_memory DDL)
	HNSWEFSearch int    // HNSW_EF_SEARCH, default 100

	// TLS (CWE-319, S-1, NFR-2)
	TLSEnabled  bool
	TLSCertPath string
	TLSKeyPath  string
	TLSCAPath   string

	// Insecure plaintext — explicitly requested AND dev profile required.
	AllowInsecureExplicit bool

	// Swarm lifecycle (FR-5, FR-8)
	HeartbeatInterval time.Duration
	SuspectAfter      time.Duration // 3 x heartbeat
	InactiveAfter     time.Duration // 10 x heartbeat
	MemoryTTLDays     int

	// Task queue (FR-6, NFR-5)
	TaskMaxAttempts  int
	TaskClaimTimeout time.Duration
	FetchTaskQPS     float64 // per agent
	SyncMemoryRPS    float64 // global
	FetchTaskMaxWait time.Duration

	// Background loops
	ReaperInterval   time.Duration
	MemoryGCInterval time.Duration
}

// DevProfile reports whether the explicit development profile is active.
// Everything else (including an empty PROFILE) behaves as production.
func (c *Config) DevProfile() bool { return c.Profile == "dev" }

// InsecurePlaintextAllowed implements NFR-2: plaintext gRPC requires BOTH the
// explicit GRPC_ALLOW_INSECURE=true AND PROFILE=dev.
func (c *Config) InsecurePlaintextAllowed() bool {
	return c.AllowInsecureExplicit && c.DevProfile()
}

// RequireMTLS reports whether the configuration demands client certificates.
// Production (non-dev) with TLS must configure a CA (NFR-3).
func (c *Config) RequireMTLS() bool {
	tlsActive := c.TLSEnabled || c.TLSCertPath != "" || c.TLSKeyPath != ""
	return !c.DevProfile() && tlsActive
}

// Validate enforces the secure-by-default rules (NFR-2, NFR-3).
func (c *Config) Validate() error {
	if c.DBDSN == "" {
		return fmt.Errorf("DB_DSN is required (postgres://user:pass@host:5432/db?sslmode=require)")
	}

	tlsConfigured := c.TLSEnabled || c.TLSCertPath != "" || c.TLSKeyPath != "" || c.TLSCAPath != ""
	if tlsConfigured {
		if c.TLSCertPath == "" || c.TLSKeyPath == "" {
			return fmt.Errorf("GRPC_TLS_CERT_PATH and GRPC_TLS_KEY_PATH must be set when TLS is enabled")
		}
		if c.RequireMTLS() && c.TLSCAPath == "" {
			return fmt.Errorf("production profile requires mTLS: set GRPC_TLS_CA_PATH (or PROFILE=dev for local development)")
		}
		return nil
	}

	// No TLS configured (CWE-319, S-1): refuse to run plaintext unless the
	// explicit dev double opt-in is present.
	if !c.AllowInsecureExplicit {
		return fmt.Errorf("TLS is not configured and plaintext gRPC is disabled by default; " +
			"configure GRPC_ENABLE_TLS/GRPC_TLS_* or set PROFILE=dev and GRPC_ALLOW_INSECURE=true explicitly for local development")
	}
	if !c.DevProfile() {
		return fmt.Errorf("GRPC_ALLOW_INSECURE=true is only permitted with PROFILE=dev; " +
			"refusing to start plaintext gRPC outside the development profile")
	}
	if err := requireLoopback(c.BindAddr); err != nil {
		return fmt.Errorf("development plaintext profile must bind loopback only: %w", err)
	}
	return nil
}

// requireLoopback rejects non-loopback bind addresses for plaintext mode.
// An empty host (":50051") binds ALL interfaces and is rejected as well.
func requireLoopback(bindAddr string) error {
	host, _, err := net.SplitHostPort(bindAddr)
	if err != nil {
		return fmt.Errorf("invalid bind address %q: %w", bindAddr, err)
	}
	if host == "" {
		return fmt.Errorf("address %q binds all interfaces; plaintext mode requires an explicit loopback address", bindAddr)
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	return fmt.Errorf("address %q is not loopback", bindAddr)
}

// Load builds the configuration from the environment. The getenv parameter
// allows tests to inject values; pass os.LookupEnv in production.
func Load(getenv func(string) (string, bool)) (*Config, error) {
	c := &Config{
		DBDSN:        envString(getenv, "DB_DSN", ""),
		BindAddr:     envString(getenv, "METACORE_BIND_ADDR", "127.0.0.1:50051"),
		HealthAddr:   envString(getenv, "HEALTH_BIND_ADDR", ":9090"),
		Profile:      strings.ToLower(envString(getenv, "PROFILE", "")),
		OperatorID:   envString(getenv, "METACORE_OPERATOR_ID", "metacore-ops"),
		AgentAPIKey:  envString(getenv, "METACORE_AGENT_API_KEY", ""),
		VectorDim:    envInt(getenv, "VECTOR_DIM", 768),
		HNSWEFSearch: envInt(getenv, "HNSW_EF_SEARCH", 100),

		TLSEnabled:  envBool(getenv, "GRPC_ENABLE_TLS"),
		TLSCertPath: envString(getenv, "GRPC_TLS_CERT_PATH", ""),
		TLSKeyPath:  envString(getenv, "GRPC_TLS_KEY_PATH", ""),
		TLSCAPath:   envString(getenv, "GRPC_TLS_CA_PATH", ""),

		// S-1: the previous default was `true`; plaintext now requires an
		// explicit opt-in (empty value is treated as false).
		AllowInsecureExplicit: envBoolExplicit(getenv, "GRPC_ALLOW_INSECURE"),

		HeartbeatInterval: time.Duration(envInt(getenv, "HEARTBEAT_INTERVAL_S", 60)) * time.Second,
		MemoryTTLDays:     envInt(getenv, "MEMORY_TTL_DAYS", 90),

		TaskMaxAttempts:  envInt(getenv, "TASK_MAX_ATTEMPTS", 3),
		TaskClaimTimeout: time.Duration(envInt(getenv, "TASK_CLAIM_TIMEOUT_MIN", 10)) * time.Minute,
		FetchTaskQPS:     float64(envInt(getenv, "FETCH_TASK_QPS", 10)),
		SyncMemoryRPS:    float64(envInt(getenv, "SYNC_MEMORY_RPS", 100)),
		FetchTaskMaxWait: time.Duration(envInt(getenv, "FETCH_TASK_MAX_WAIT_S", 60)) * time.Second,

		ReaperInterval:   time.Duration(envInt(getenv, "REAPER_INTERVAL_S", 30)) * time.Second,
		MemoryGCInterval: time.Duration(envInt(getenv, "MEMORY_GC_INTERVAL_S", 900)) * time.Second,
	}

	c.SuspectAfter = 3 * c.HeartbeatInterval
	c.InactiveAfter = 10 * c.HeartbeatInterval

	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// --- env helpers -----------------------------------------------------------

func envString(getenv func(string) (string, bool), key, def string) string {
	if v, ok := getenv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envInt(getenv func(string) (string, bool), key string, def int) int {
	v, ok := getenv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func envBool(getenv func(string) (string, bool), key string) bool {
	if v, ok := getenv(key); ok {
		return isTrue(v)
	}
	return false
}

// envBoolExplicit reports whether the variable was explicitly set to a
// truthy value. Used for GRPC_ALLOW_INSECURE: the default (unset or false)
// is a refusal.
func envBoolExplicit(getenv func(string) (string, bool), key string) bool {
	v, ok := getenv(key)
	if !ok {
		return false
	}
	return isTrue(v)
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return true
	}
	return false
}
