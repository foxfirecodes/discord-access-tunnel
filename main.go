package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

var (
	signedPath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+/?$`)
	jwtShape   = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

type config struct {
	listen          string
	origin          url.URL
	accessURL       url.URL
	routes          map[string]struct{}
	publicKey       ed25519.PublicKey
	maxSignatureAge time.Duration
	upstreamTimeout time.Duration
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := parseConfig(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger, cfg); err != nil && ctx.Err() == nil {
		logger.Error(err.Error())
		os.Exit(1)
	}
}

func parseConfig(args []string) (config, error) {
	cfg := config{routes: make(map[string]struct{})}
	flags := flag.NewFlagSet("discord-access-tunnel", flag.ContinueOnError)
	flags.StringVar(&cfg.listen, "listen", "127.0.0.1:8787", "local HTTP listen address")
	flags.DurationVar(&cfg.maxSignatureAge, "max-signature-age", 5*time.Minute, "maximum Discord signature clock skew")
	flags.DurationVar(&cfg.upstreamTimeout, "upstream-timeout", 2500*time.Millisecond, "deadline for the upstream response, measured from request arrival")
	endpointArg := flags.String("endpoint", "", "full HTTPS URL of a single protected webhook endpoint")
	originArg := flags.String("origin", "", "HTTPS origin of the protected app (use with --signed-route)")
	accessArg := flags.String("access-url", "", "same-origin URL for cloudflared Access login (defaults to --endpoint or --origin)")
	keyArg := flags.String("discord-public-key", "", "Discord application's Ed25519 public key (hex)")
	flags.Func("signed-route", "exact POST path for signed Discord requests (repeatable)", func(route string) error {
		if !validSignedRoute(route) {
			return errors.New("expected a literal absolute path, such as /hooks/events")
		}
		cfg.routes[route] = struct{}{}
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return config{}, err
	}
	if flags.NArg() != 0 {
		return config{}, errors.New("unexpected positional arguments")
	}
	if cfg.upstreamTimeout <= 0 || cfg.maxSignatureAge <= 0 {
		return config{}, errors.New("timeouts and signature age must be positive")
	}

	if *endpointArg != "" {
		if *originArg != "" || len(cfg.routes) > 0 {
			return config{}, errors.New("--endpoint cannot be combined with --origin or --signed-route")
		}
		endpoint, err := parseHTTPSURL(*endpointArg)
		if err != nil || (endpoint.Path != "" && !validSignedRoute(endpoint.EscapedPath())) {
			return config{}, errors.New("--endpoint must be an HTTPS URL with a literal webhook path, such as https://app.example.com/hooks/events")
		}
		if endpoint.Path == "" {
			endpoint.Path = "/"
		}
		cfg.routes[endpoint.Path] = struct{}{}
		cfg.accessURL = *endpoint
		cfg.origin = *endpoint
		cfg.origin.Path = "/"
	} else {
		if len(cfg.routes) == 0 {
			return config{}, errors.New("provide --endpoint or --origin with at least one --signed-route")
		}
		origin, err := parseHTTPSOrigin(*originArg)
		if err != nil {
			return config{}, errors.New("--origin must be an HTTPS origin, such as https://app.example.com")
		}
		cfg.origin = *origin
		cfg.accessURL = *origin
	}
	if *accessArg != "" {
		accessURL, err := parseHTTPSURL(*accessArg)
		if err != nil || !strings.EqualFold(accessURL.Hostname(), cfg.origin.Hostname()) ||
			accessURL.Port() != cfg.origin.Port() {
			return config{}, errors.New("--access-url must be an HTTPS URL on the same origin as the upstream")
		}
		cfg.accessURL = *accessURL
	}
	publicKey, err := hex.DecodeString(*keyArg)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return config{}, errors.New("--discord-public-key must contain 64 hex characters")
	}
	cfg.publicKey = ed25519.PublicKey(publicKey)
	return cfg, nil
}

func validSignedRoute(route string) bool {
	return route == "/" || (signedPath.MatchString(route) && path.Clean(route) == strings.TrimSuffix(route, "/"))
}

func parseHTTPSOrigin(raw string) (*url.URL, error) {
	u, err := parseHTTPSURL(raw)
	if err != nil || (u.Path != "" && u.EscapedPath() != "/") {
		return nil, errors.New("expected an HTTPS origin")
	}
	u.Path = "/"
	return u, nil
}

func parseHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, errors.New("expected an HTTPS URL without user info, query, or fragment")
	}
	if u.Port() == "443" {
		u.Host = u.Host[:len(u.Host)-len(":443")]
	}
	return u, nil
}

func run(ctx context.Context, logger *slog.Logger, cfg config) error {
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return fmt.Errorf("open listener: %w", err)
	}
	defer listener.Close()

	logger.Info("checking Cloudflare Access", "access_url", cfg.accessURL.String())
	token, expires, err := authenticateAccess(ctx, cfg.accessURL.String())
	if err != nil {
		return err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	server := &http.Server{
		Handler: &webhookProxy{
			config:    cfg,
			token:     token,
			expires:   expires,
			logger:    logger,
			transport: transport,
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	routes := slices.Sorted(maps.Keys(cfg.routes))
	logger.Info("relay ready", "listen", listener.Addr().String(), "upstream", cfg.origin.String(),
		"routes", strings.Join(routes, ", "), "session_expires", expires.UTC())
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	select {
	case err := <-serveDone:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	}
}

func authenticateAccess(ctx context.Context, accessURL string) (string, time.Time, error) {
	// cloudflared checks its cached session and prompts on stderr if it needs a browser login.
	cmd := exec.CommandContext(ctx, "cloudflared", "access", "login", "--no-verbose", accessURL)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return "", time.Time{}, errors.New("install cloudflared and add it to PATH to sign in to Cloudflare Access")
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("cloudflared Access login failed: %w", err)
	}
	token := strings.TrimSpace(string(stdout))
	if !jwtShape.MatchString(token) {
		return "", time.Time{}, errors.New("cloudflared did not return an Access JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	var claims struct {
		Expires int64 `json:"exp"`
	}
	// Access validates the JWT. Read exp locally to stop sending stale credentials.
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Expires <= 0 {
		return "", time.Time{}, errors.New("cloudflared Access JWT has no valid expiry")
	}
	expires := time.Unix(claims.Expires, 0)
	if !time.Now().Before(expires) {
		return "", time.Time{}, errors.New("cloudflared returned an expired Access session")
	}
	return token, expires, nil
}
