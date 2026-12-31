package metacore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func testCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestIdentityFromContextMTLS(t *testing.T) {
	cert := testCert(t, "worker-9")
	ctx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}},
		},
	})
	id := identityFromContext(ctx)
	if !id.FromCert || id.CN != "worker-9" {
		t.Fatalf("got %+v, want CN=worker-9 FromCert=true", id)
	}
}

func TestIdentityFromContextUnverified(t *testing.T) {
	// PeerCertificates present but VerifiedChains empty (unverified peer):
	// the identity must NOT be trusted.
	cert := testCert(t, "attacker")
	ctx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
		},
	})
	if id := identityFromContext(ctx); id.FromCert || id.CN != "" {
		t.Fatalf("unverified certificate must not establish identity, got %+v", id)
	}
}

func TestIdentityFromContextPlain(t *testing.T) {
	for _, ctx := range []context.Context{
		context.Background(),
		peer.NewContext(context.Background(), &peer.Peer{}),
		metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-metacore-agent-api-key", "x")),
	} {
		if id := identityFromContext(ctx); id.FromCert || id.CN != "" {
			t.Fatalf("context without a verified peer must carry no identity, got %+v", id)
		}
	}
}

func TestAPIKeyMatches(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-metacore-agent-api-key", "k1"))
	if !apiKeyMatches(ctx, "k1") {
		t.Fatal("matching key expected")
	}
	if apiKeyMatches(ctx, "other") {
		t.Fatal("mismatched key must fail")
	}
	if !apiKeyMatches(ctx, "") {
		t.Fatal("empty configured key disables the check")
	}
	if apiKeyMatches(context.Background(), "k1") {
		t.Fatal("missing metadata must fail")
	}
	dup := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("x-metacore-agent-api-key", "a", "x-metacore-agent-api-key", "b"))
	if apiKeyMatches(dup, "a") {
		t.Fatal("duplicated header values must fail closed")
	}
}

func TestPeerAddr(t *testing.T) {
	if peerAddr(context.Background()) != "" {
		t.Fatal("plain context has no peer address")
	}
}
