package config

import (
	"strings"
	"testing"
	"time"
)

// envMap builds a getenv function over a map.
func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func baseEnv() map[string]string {
	return map[string]string{
		"DB_DSN":              "postgres://u:p@127.0.0.1:5432/swarm?sslmode=disable",
		"PROFILE":             "dev",
		"GRPC_ALLOW_INSECURE": "true", // explicit plaintext opt-in for unit tests
	}
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(envMap(baseEnv()))
	if err != nil {
		t.Fatalf("dev profile with plaintext opt-in must load: %v", err)
	}
	if c.BindAddr != "127.0.0.1:50051" || c.HealthAddr != ":9090" {
		t.Errorf("unexpected defaults: %s %s", c.BindAddr, c.HealthAddr)
	}
	if c.VectorDim != 768 || c.HNSWEFSearch != 100 {
		t.Errorf("unexpected vector defaults: %d %d", c.VectorDim, c.HNSWEFSearch)
	}
	if c.HeartbeatInterval != 60*time.Second || c.SuspectAfter != 180*time.Second || c.InactiveAfter != 600*time.Second {
		t.Errorf("unexpected lifecycle defaults: %v", c.HeartbeatInterval)
	}
	if c.TaskMaxAttempts != 3 || c.TaskClaimTimeout != 10*time.Minute {
		t.Errorf("unexpected task defaults: %d %v", c.TaskMaxAttempts, c.TaskClaimTimeout)
	}
	if c.FetchTaskQPS != 10 || c.SyncMemoryRPS != 100 {
		t.Errorf("unexpected rate limits: %v %v", c.FetchTaskQPS, c.SyncMemoryRPS)
	}
	if c.OperatorID != "metacore-ops" {
		t.Errorf("unexpected operator id: %s", c.OperatorID)
	}
}

// TestSecureByDefault is the S-1 regression: the old default
// (GRPC_ALLOW_INSECURE=true) made plaintext gRPC the default. Now the
// service refuses to start without TLS unless explicitly told otherwise.
func TestSecureByDefault(t *testing.T) {
	env := baseEnv()
	env["GRPC_ALLOW_INSECURE"] = "" // unset-equivalent
	_, err := Load(envMap(env))
	if err == nil {
		t.Fatal("no TLS and no explicit insecure opt-in must be rejected")
	}

	env["GRPC_ALLOW_INSECURE"] = "true"
	env["PROFILE"] = "" // production: explicit insecure is still not enough
	_, err = Load(envMap(env))
	if err == nil {
		t.Fatal("GRPC_ALLOW_INSECURE=true outside the dev profile must be rejected")
	}

	env["PROFILE"] = "dev" // double opt-in: allowed, loopback only
	c, err := Load(envMap(env))
	if err != nil {
		t.Fatalf("dev double opt-in must be accepted: %v", err)
	}
	if !c.InsecurePlaintextAllowed() {
		t.Fatal("plaintext must be allowed here")
	}

	// Non-loopback bind in plaintext mode is rejected.
	env["METACORE_BIND_ADDR"] = "0.0.0.0:50051"
	if _, err := Load(envMap(env)); err == nil {
		t.Fatal("plaintext dev on a public bind address must be rejected")
	}
	env["METACORE_BIND_ADDR"] = "10.0.0.5:50051"
	if _, err := Load(envMap(env)); err == nil {
		t.Fatal("plaintext dev on a private bind address must be rejected")
	}
	env["METACORE_BIND_ADDR"] = "[::1]:50051"
	if _, err := Load(envMap(env)); err != nil {
		t.Fatalf("loopback IPv6 must be allowed: %v", err)
	}
}

func TestLoadRequiresDBDSN(t *testing.T) {
	if _, err := Load(envMap(map[string]string{})); err == nil || !strings.Contains(err.Error(), "DB_DSN") {
		t.Fatalf("missing DB_DSN must fail clearly: %v", err)
	}
}

func TestTLSValidation(t *testing.T) {
	// TLS without cert/key
	env := baseEnv()
	delete(env, "PROFILE")
	env["GRPC_ENABLE_TLS"] = "true"
	env["DB_DSN"] = "postgres://u:p@db:5432/swarm?sslmode=require"
	if _, err := Load(envMap(env)); err == nil {
		t.Fatal("TLS without cert/key must fail")
	}

	// Production TLS without CA (no mTLS) must fail (NFR-3).
	env["GRPC_TLS_CERT_PATH"] = "/certs/metacore.pem"
	env["GRPC_TLS_KEY_PATH"] = "/certs/metacore.key"
	if _, err := Load(envMap(env)); err == nil || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("production TLS without CA must demand mTLS, got: %v", err)
	}

	// With CA: valid.
	env["GRPC_TLS_CA_PATH"] = "/certs/ca.pem"
	c, err := Load(envMap(env))
	if err != nil {
		t.Fatalf("valid mTLS config must load: %v", err)
	}
	if !c.RequireMTLS() {
		t.Fatal("production TLS must require mTLS")
	}

	// Dev profile with TLS but no CA: allowed (local development).
	env["PROFILE"] = "dev"
	c, err = Load(envMap(env))
	if err != nil {
		t.Fatalf("dev TLS without CA must load: %v", err)
	}
	if c.RequireMTLS() {
		t.Fatal("dev profile does not require mTLS")
	}
}

func TestProfileNormalization(t *testing.T) {
	env := baseEnv()
	env["GRPC_ALLOW_INSECURE"] = "true"
	env["PROFILE"] = "DEV"
	c, err := Load(envMap(env))
	if err != nil {
		t.Fatalf("PROFILE=DEV must be treated as dev: %v", err)
	}
	if !c.DevProfile() {
		t.Fatal("DevProfile must be case-insensitive")
	}
}

func TestInvalidBindAddress(t *testing.T) {
	if err := requireLoopback("bad"); err == nil {
		t.Fatal("invalid bind address must fail")
	}
	if err := requireLoopback("127.0.0.1:50051"); err != nil {
		t.Fatalf("loopback must pass: %v", err)
	}
	if err := requireLoopback("localhost:50051"); err != nil {
		t.Fatalf("localhost must pass: %v", err)
	}
	if err := requireLoopback(":50051"); err == nil {
		t.Fatal("empty host (all interfaces) must fail in plaintext mode")
	}
}
