package metacore

import (
	"context"
	"math"
	"net"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestL2Normalize(t *testing.T) {
	v := []float32{3, 4}
	l2Normalize(v)
	if math.Abs(float64(v[0])-0.6) > 1e-6 || math.Abs(float64(v[1])-0.8) > 1e-6 {
		t.Fatalf("expected [0.6 0.8], got %v", v)
	}
	var norm float64
	for _, x := range v {
		norm += float64(x) * float64(x)
	}
	if math.Abs(norm-1) > 1e-6 {
		t.Fatalf("normalized vector must have unit norm, got %f", norm)
	}
}

func TestValidateVector(t *testing.T) {
	// Correct length, finite, non-zero.
	if err := validateVector(unitVec(768), 768); err != nil {
		t.Fatalf("valid vector rejected: %v", err)
	}
	// Wrong length.
	if code(t, validateVector(unitVec(4), 768)) != codes.InvalidArgument {
		t.Error("wrong length must be INVALID_ARGUMENT")
	}
	// NaN / Inf.
	nan := unitVec(768)
	nan[5] = float32(math.NaN())
	if code(t, validateVector(nan, 768)) != codes.InvalidArgument {
		t.Error("NaN must be INVALID_ARGUMENT")
	}
	inf := unitVec(768)
	inf[5] = float32(math.Inf(1))
	if code(t, validateVector(inf, 768)) != codes.InvalidArgument {
		t.Error("Inf must be INVALID_ARGUMENT")
	}
	// Zero norm.
	if code(t, validateVector(make([]float32, 768), 768)) != codes.InvalidArgument {
		t.Error("zero-norm must be INVALID_ARGUMENT")
	}
}

func TestValidateTaskURL(t *testing.T) {
	if err := validateTaskURL("https://example.com/a?b=1"); err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	for _, raw := range []string{"", "ftp://example.com/x", "https://"} {
		if code(t, validateTaskURL(raw)) != codes.InvalidArgument {
			t.Errorf("url %q must be INVALID_ARGUMENT", raw)
		}
	}
}

func TestPeerAddrWithPeer(t *testing.T) {
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 5555}})
	if got := peerAddr(ctx); got != "10.1.2.3:5555" {
		t.Fatalf("peerAddr = %q, want 10.1.2.3:5555", got)
	}
}

func unitVec(n int) []float32 {
	v := make([]float32, n)
	v[0] = 1
	return v
}

func code(t *testing.T, err error) codes.Code {
	t.Helper()
	if err == nil {
		return codes.OK
	}
	return status.Code(err)
}
