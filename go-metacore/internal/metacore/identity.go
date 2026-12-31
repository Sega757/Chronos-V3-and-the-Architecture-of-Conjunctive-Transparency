package metacore

import (
	"context"
	"crypto/subtle"
	"strings"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// agentAPIKeyMetadata is the dev-profile fallback for agent identification
// (FR-12 / NFR-3 reserve path): the caller presents the shared
// METACORE_AGENT_API_KEY in gRPC metadata. Production always uses mTLS.
const agentAPIKeyMetadata = "x-metacore-agent-api-key"

// Identity is the authenticated identity of an RPC caller (NFR-3).
type Identity struct {
	// CN is the CommonName of the VERIFIED client certificate. It maps to the
	// agent designation, which MetaCore resolves to agent_id in the registry.
	CN string
	// FromCert is true when the identity was established by mTLS.
	FromCert bool
}

// identityFromContext extracts the caller identity: the client certificate
// CN when mTLS is active (empty otherwise — the dev API-key path is
// validated separately by apiKeyMatches).
func identityFromContext(ctx context.Context) Identity {
	id := Identity{}
	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			// Only certificates that chain to the configured CA reach
			// VerifiedChains — an unverified CN is never trusted.
			if len(ti.State.VerifiedChains) > 0 && len(ti.State.VerifiedChains[0]) > 0 {
				cert := ti.State.VerifiedChains[0][0]
				id.CN = strings.TrimSpace(cert.Subject.CommonName)
				id.FromCert = id.CN != ""
			}
		}
	}
	return id
}

// peerAddr returns the remote address for audit records ("" when unknown).
func peerAddr(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

// apiKeyMatches validates the presented dev API key in constant time —
// the comparison is on a shared secret (NFR-3). When no key is configured
// the dev profile runs explicitly unauthenticated (warned at startup) — the
// transport already guaranteed PROFILE=dev + loopback bind.
func apiKeyMatches(ctx context.Context, expected string) bool {
	if expected == "" {
		return true
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return false
	}
	vals := md.Get(agentAPIKeyMetadata)
	if len(vals) != 1 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(vals[0]), []byte(expected)) == 1
}
