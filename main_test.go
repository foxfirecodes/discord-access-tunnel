package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseConfig(t *testing.T) {
	base := []string{
		"--origin", "https://app.example.com",
		"--signed-route", "/hooks/events",
		"--discord-public-key", strings.Repeat("a4", 32),
	}
	cfg, err := parseConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.accessURL.String(); got != "https://app.example.com/" {
		t.Fatalf("default Access URL is %q", got)
	}

	cfg, err = parseConfig(append(base,
		"--access-url", "https://app.example.com:443/hooks",
		"--signed-route", "/hooks/interactions",
		"--listen", "127.0.0.1:9000",
		"--max-signature-age", "1m",
		"--upstream-timeout", "2s",
	))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.accessURL.String() != "https://app.example.com/hooks" || len(cfg.routes) != 2 ||
		cfg.listen != "127.0.0.1:9000" || cfg.maxSignatureAge != time.Minute || cfg.upstreamTimeout != 2*time.Second {
		t.Fatalf("unexpected configuration: %+v", cfg)
	}
}

func TestParseEndpoint(t *testing.T) {
	key := strings.Repeat("a4", 32)
	cfg, err := parseConfig([]string{
		"--endpoint", "https://app.example.com:443/hooks/events/",
		"--discord-public-key", key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.origin.String() != "https://app.example.com/" || cfg.accessURL.String() != "https://app.example.com/hooks/events/" {
		t.Fatalf("unexpected upstream and Access URLs: %s, %s", &cfg.origin, &cfg.accessURL)
	}
	if _, ok := cfg.routes["/hooks/events/"]; !ok || len(cfg.routes) != 1 {
		t.Fatalf("unexpected routes: %v", cfg.routes)
	}

	cfg, err = parseConfig([]string{
		"--endpoint", "https://app.example.com",
		"--discord-public-key", key,
		"--access-url", "https://app.example.com/sign-in",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.routes["/"]; !ok || len(cfg.routes) != 1 {
		t.Fatalf("unexpected routes: %v", cfg.routes)
	}
	if cfg.accessURL.String() != "https://app.example.com/sign-in" {
		t.Fatalf("unexpected Access URL: %s", &cfg.accessURL)
	}
}

func TestParseConfigRejectsUnsafeDestinationsAndRoutes(t *testing.T) {
	base := []string{
		"--origin", "https://app.example.com",
		"--signed-route", "/hooks/events",
		"--discord-public-key", strings.Repeat("a4", 32),
	}
	for _, tt := range []struct {
		name, option, value string
	}{
		{"HTTP origin", "--origin", "http://app.example.com"},
		{"origin with a path", "--origin", "https://app.example.com/hooks"},
		{"origin with user info", "--origin", "https://user@app.example.com"},
		{"different Access host", "--access-url", "https://other.example.com/hooks"},
		{"different Access port", "--access-url", "https://app.example.com:8443/hooks"},
		{"Access URL with a query", "--access-url", "https://app.example.com/hooks?token=test"},
		{"dot segment", "--signed-route", "/hooks/../events"},
		{"encoded separator", "--signed-route", "/hooks%2fevents"},
		{"query on signed route", "--signed-route", "/hooks?event=1"},
		{"unrestricted route", "--signed-route", "/*"},
		{"zero signature age", "--max-signature-age", "0s"},
		{"zero upstream timeout", "--upstream-timeout", "0s"},
		{"invalid public key", "--discord-public-key", "test"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseConfig(append(base, tt.option, tt.value)); err == nil {
				t.Fatalf("accepted %s %q", tt.option, tt.value)
			}
		})
	}
}

func TestParseEndpointRejectsUnsafeOrConflictingOptions(t *testing.T) {
	base := []string{"--discord-public-key", strings.Repeat("a4", 32)}
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"HTTP endpoint", []string{"--endpoint", "http://app.example.com/hooks"}},
		{"encoded path", []string{"--endpoint", "https://app.example.com/hooks%2fevents"}},
		{"dot segment", []string{"--endpoint", "https://app.example.com/hooks/../events"}},
		{"query", []string{"--endpoint", "https://app.example.com/hooks?event=1"}},
		{"origin override", []string{"--endpoint", "https://app.example.com/hooks", "--origin", "https://app.example.com"}},
		{"additional route", []string{"--endpoint", "https://app.example.com/hooks", "--signed-route", "/other"}},
		{"different Access host", []string{"--endpoint", "https://app.example.com/hooks", "--access-url", "https://other.example.com/hooks"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseConfig(append(base, tt.args...)); err == nil {
				t.Fatal("accepted invalid endpoint configuration")
			}
		})
	}
}
