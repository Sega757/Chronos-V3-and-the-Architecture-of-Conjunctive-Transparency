// Package server constructs the gRPC server of MetaCore (FR-1): the
// transport hardening of the original main.go — message/stream limits,
// keepalive policy, TLS/mTLS, graceful shutdown (CWE-319, CWE-400, NFR-1) —
// plus metrics, logging and recovery interceptors.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"metacore/internal/config"
	"metacore/internal/metacore/pb"
	"metacore/internal/metrics"
)

// Options for constructing the server.
type Options struct {
	Config  *config.Config
	Logger  *slog.Logger
	Metrics *metrics.Metrics
	Service pb.MetaCoreServer
}

// New builds the gRPC server, applies the hardened transport options,
// configures TLS/mTLS and registers the MetaCore service (FR-1 — the
// registration that was previously commented out, audit F-1).
func New(opts Options) (*grpc.Server, error) {
	srvOpts := append(transportOptions(),
		grpc.ChainUnaryInterceptor(
			recoveryInterceptor(opts.Logger),
			metricsInterceptor(opts.Metrics),
			loggingInterceptor(opts.Logger),
		))

	tlsActive := opts.Config.TLSEnabled || opts.Config.TLSCertPath != "" || opts.Config.TLSKeyPath != ""
	if tlsActive {
		creds, err := loadTLSCredentials(opts.Config.TLSCertPath, opts.Config.TLSKeyPath, opts.Config.TLSCAPath)
		if err != nil {
			return nil, err
		}
		srvOpts = append(srvOpts, grpc.Creds(creds))
	} else if !opts.Config.InsecurePlaintextAllowed() {
		// Defense in depth: config.Load already validated this (NFR-2).
		return nil, fmt.Errorf("insecure gRPC connections are disabled (GRPC_ALLOW_INSECURE=false) and TLS is not configured")
	}

	srv := grpc.NewServer(srvOpts...)
	pb.RegisterMetaCoreServer(srv, opts.Service)
	return srv, nil
}

// Serve blocks serving gRPC until Stop/GracefulStop.
func Serve(srv *grpc.Server, bindAddr string) error {
	listener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("failed to bind network listener: %w", err)
	}
	err = srv.Serve(listener)
	if err == grpc.ErrServerStopped {
		return nil
	}
	return err
}

// transportOptions mirrors the original newServer hardening (NFR-1).
func transportOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.MaxConcurrentStreams(100),
		grpc.MaxRecvMsgSize(4 * 1024 * 1024),
		grpc.MaxSendMsgSize(4 * 1024 * 1024),
		// HTTP/2 ping flood and idle connection DoS mitigation (CWE-400)
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             5 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle: 5 * time.Minute,
		}),
	}
}

// loadTLSCredentials keeps the audited original policy (CWE-319): TLS 1.2+,
// mTLS with RequireAndVerifyClientCert whenever a CA is configured.
func loadTLSCredentials(certPath, keyPath, caPath string) (credentials.TransportCredentials, error) {
	tlsConfig, err := buildTLSConfig(certPath, keyPath, caPath)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(tlsConfig), nil
}

// buildTLSConfig constructs the tls.Config (split out for policy tests).
func buildTLSConfig(certPath, keyPath, caPath string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load server key pair: %w", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	if caPath != "" {
		caCert, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to append CA certificate to pool")
		}
		tlsConfig.ClientCAs = certPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsConfig, nil
}

// --- interceptors ------------------------------------------------------------

// recoveryInterceptor converts panics into Internal errors (CWE-248).
func recoveryInterceptor(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Error("panic recovered in handler", "method", info.FullMethod, "panic", r)
				err = status.Error(codes.Internal, "internal server error")
			}
		}()
		return handler(ctx, req)
	}
}

// metricsInterceptor records request counts and latency histograms (NFR-13).
func metricsInterceptor(m *metrics.Metrics) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		code := codes.OK
		if err != nil {
			code = status.Code(err)
		}
		m.RPCRequests.WithLabelValues(info.FullMethod, code.String()).Inc()
		m.RPCDuration.WithLabelValues(info.FullMethod).Observe(time.Since(start).Seconds())
		return resp, err
	}
}

// loggingInterceptor emits structured JSON logs per RPC (NFR-15): method,
// code, duration and peer; never payload bodies, URLs or secrets.
func loggingInterceptor(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		code := codes.OK
		if err != nil {
			code = status.Code(err)
		}
		remote := ""
		if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
			remote = p.Addr.String()
		}
		log.Info("rpc", "method", info.FullMethod, "code", code.String(),
			"duration_ms", time.Since(start).Milliseconds(), "peer", remote)
		return resp, err
	}
}
