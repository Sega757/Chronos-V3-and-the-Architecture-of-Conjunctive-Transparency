package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"metacore/internal/config"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
)

// noopService satisfies pb.MetaCoreServer.
type noopService struct {
	pb.UnimplementedMetaCoreServer
}

// genCert writes a self-signed key pair for the transport tests (the same
// shape as scripts/gen-certs.sh produces for development).
func genCert(t *testing.T, dir string) (certPath, keyPath, caPath string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "metacore"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"metacore", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, der []byte, key *ecdsa.PrivateKey) (string, string) {
		certFile := filepath.Join(dir, name+".pem")
		keyFile := filepath.Join(dir, name+".key")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		return certFile, keyFile
	}
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = write("metacore", srvDER, srvKey)
	return
}

func devConfig(certPath, keyPath, caPath string) *config.Config {
	return &config.Config{
		Profile:               "dev",
		DBDSN:                 "postgres://test",
		BindAddr:              "127.0.0.1:50051",
		TLSEnabled:            certPath != "",
		TLSCertPath:           certPath,
		TLSKeyPath:            keyPath,
		TLSCAPath:             caPath,
		AllowInsecureExplicit: true,
	}
}

// TestNewServerInitialization — TLS with certificates (FR-1, NFR-1):
// the server constructs and the service is registered.
func TestNewServerInitialization(t *testing.T) {
	dir := t.TempDir()
	cert, key, ca := genCert(t, dir)
	srv, err := New(Options{
		Config: devConfig(cert, key, ca), Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{},
	})
	if err != nil {
		t.Fatalf("unexpected error during server creation: %v", err)
	}
	if srv == nil {
		t.Fatal("expected non-nil gRPC server instance")
	}
	srv.Stop()
}

// TestNewServerDisallowedInsecureMode — original regression test (S-1
// semantics): insecure mode without the dev profile is refused.
func TestNewServerDisallowedInsecureMode(t *testing.T) {
	cfg := devConfig("", "", "")
	cfg.Profile = "" // production: no TLS, insecure explicitly requested
	_, err := New(Options{Config: cfg, Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{}})
	if err == nil {
		t.Fatal("expected error when insecure mode is disabled and TLS is off")
	}
}

// TestNewServerMissingTLSCertAndKey — original regression test.
func TestNewServerMissingTLSCertAndKey(t *testing.T) {
	cfg := devConfig("", "", "")
	cfg.TLSEnabled = true
	_, err := New(Options{Config: cfg, Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{}})
	if err == nil {
		t.Fatal("expected error when TLS is enabled without cert/key paths")
	}
}

// TestNewServerBadCertPath — loadTLSCredentials failure path.
func TestNewServerBadCertPath(t *testing.T) {
	cfg := devConfig("/nonexistent/cert.pem", "/nonexistent/key.pem", "")
	_, err := New(Options{Config: cfg, Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{}})
	if err == nil {
		t.Fatal("expected error for unreadable certificate paths")
	}
}

// TestNewServerPlaintextDevAccepted — the explicit dev double opt-in.
func TestNewServerPlaintextDevAccepted(t *testing.T) {
	srv, err := New(Options{
		Config: devConfig("", "", ""), Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{},
	})
	if err != nil {
		t.Fatalf("dev plaintext must be accepted: %v", err)
	}
	srv.Stop()
}

// TestServeBindFailure — listener errors surface.
func TestServeBindFailure(t *testing.T) {
	dir := t.TempDir()
	cert, key, ca := genCert(t, dir)
	srv, err := New(Options{
		Config: devConfig(cert, key, ca), Logger: slog.Default(), Metrics: metrics.New(), Service: &noopService{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	// Port 1 is privileged and not available in the sandbox.
	if err := Serve(srv, "127.0.0.1:1"); err == nil {
		t.Fatal("expected bind failure")
	}
}

// TestTLSPolicy — TLS 1.2 minimum and mTLS with CA (CWE-319, NFR-3).
func TestTLSPolicy(t *testing.T) {
	dir := t.TempDir()
	cert, key, ca := genCert(t, dir)

	cfg, err := buildTLSConfig(cert, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion must be TLS 1.2, got %x", cfg.MinVersion)
	}
	if cfg.ClientAuth != tls.NoClientCert {
		t.Fatalf("without CA no client auth may be enforced, got %v", cfg.ClientAuth)
	}

	cfg, err = buildTLSConfig(cert, key, ca)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("CA configured: client certificates must be required, got %v", cfg.ClientAuth)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("CA pool must be populated")
	}
}
