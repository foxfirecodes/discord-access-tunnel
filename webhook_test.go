package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const eventsPath = "/hooks/events"

func TestWebhookForwarding(t *testing.T) {
	type received struct {
		method, target, body string
		headers              http.Header
	}
	requests := make(chan received, 2)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- received{r.Method, r.RequestURI, string(body), r.Header.Clone()}
		w.Header().Set("Cf-Ray", "example-ray")
		w.Header().Set("Set-Cookie", "private-session=secret")
		if r.URL.Path == "/hooks/redirect" {
			http.Redirect(w, r, "/private", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()

	proxy, key := testProxy(t)
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy.origin = *target
	proxy.transport = origin.Client().Transport
	proxy.routes["/hooks/redirect"] = struct{}{}
	var audit bytes.Buffer
	proxy.logger = slog.New(slog.NewTextHandler(&audit, nil))

	body := "{ \"type\": 0, \"text\": \"original ☃\" }\n"
	request := signedRequest(key, eventsPath, body, time.Now())
	request.Header.Set(accessTokenHeader, "caller-supplied-token")
	request.Header.Set("Authorization", "Bearer caller-supplied-token")
	request.Header.Set("Cookie", "caller=cookie")
	request.Header.Set("X-Forwarded-Host", "elsewhere.invalid")
	request.Header.Set("Cf-Access-Jwt-Assertion", "caller-supplied-assertion")
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("unexpected response: %d %v %q", response.Code, response.Header(), response.Body)
	}
	got := <-requests
	if got.method != http.MethodPost || got.target != eventsPath || got.body != body {
		t.Fatalf("unexpected upstream request: %+v", got)
	}
	if got.headers.Get(accessTokenHeader) != proxy.token ||
		got.headers.Get(signatureTimestamp) != request.Header.Get(signatureTimestamp) ||
		got.headers.Get(signatureEd25519) != request.Header.Get(signatureEd25519) {
		t.Fatalf("unexpected upstream credentials or signature: %v", got.headers)
	}
	for _, header := range []string{"Authorization", "Cookie", "X-Forwarded-Host", "Cf-Access-Jwt-Assertion"} {
		if got.headers.Get(header) != "" {
			t.Errorf("forwarded caller header %s", header)
		}
	}
	if log := audit.String(); !strings.Contains(log, "upstream_ray=example-ray") ||
		strings.Contains(log, proxy.token) || strings.Contains(log, request.Header.Get(signatureEd25519)) ||
		strings.Contains(log, "original") {
		t.Fatalf("unexpected audit log: %q", log)
	}

	response = httptest.NewRecorder()
	proxy.ServeHTTP(response, signedRequest(key, "/hooks/redirect", body, time.Now()))
	if response.Code != http.StatusBadGateway || response.Header().Get("Location") != "" {
		t.Fatalf("unexpected redirect response: %d %v", response.Code, response.Header())
	}
	if len(requests) != 1 || (<-requests).target != "/hooks/redirect" {
		t.Fatal("relay followed an upstream redirect")
	}
}

func TestUpstreamDiagnostics(t *testing.T) {
	for _, tt := range []struct {
		name     string
		err      error
		bodyErr  error
		location string
		result   string
	}{
		{name: "DNS", err: &net.DNSError{Err: "no such host"}, result: "upstream_dns_error"},
		{name: "connect", err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}, result: "upstream_connect_error"},
		{name: "TLS", err: &tls.CertificateVerificationError{Err: errors.New("unknown authority")}, result: "upstream_tls_error"},
		{name: "request deadline", err: context.DeadlineExceeded, result: "upstream_timeout"},
		{name: "response deadline", bodyErr: context.DeadlineExceeded, result: "upstream_timeout"},
		{name: "Access redirect", location: "https://team.example.com/cdn-cgi/access/login/app?state=private-state", result: "access_login_required"},
		{name: "app redirect", location: "/sign-in?state=private-state", result: "upstream_redirect"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxy, key := testProxy(t)
			var audit bytes.Buffer
			proxy.logger = slog.New(slog.NewTextHandler(&audit, nil))
			proxy.transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				if tt.err != nil {
					return nil, tt.err
				}
				header := make(http.Header)
				header.Set("Cf-Ray", "example-ray")
				if tt.location != "" {
					header.Set("Location", tt.location)
					return &http.Response{StatusCode: http.StatusFound, Header: header, Body: http.NoBody}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(iotest.ErrReader(tt.bodyErr))}, nil
			})
			assertStatus(t, proxy, signedRequest(key, eventsPath, `{"type":0}`, time.Now()), http.StatusBadGateway)
			if log := audit.String(); !strings.Contains(log, "result="+tt.result+" ") || strings.Contains(log, "private-state") {
				t.Fatalf("unexpected log: %s", log)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookRejection(t *testing.T) {
	proxy, key := testProxy(t)
	for _, tt := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"wrong route", func(r *http.Request) { r.RequestURI = "/private" }, http.StatusNotFound},
		{"encoded route", func(r *http.Request) { r.RequestURI = "/hooks/%65vents" }, http.StatusNotFound},
		{"query string", func(r *http.Request) { r.RequestURI += "?action=other" }, http.StatusNotFound},
		{"wrong method", func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"missing signature", func(r *http.Request) { r.Header.Del(signatureEd25519) }, http.StatusUnauthorized},
		{"duplicate signature", func(r *http.Request) { r.Header.Add(signatureEd25519, r.Header.Get(signatureEd25519)) }, http.StatusUnauthorized},
		{"tampered body", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{"type":1}`)) }, http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := signedRequest(key, eventsPath, `{"type":0}`, time.Now())
			tt.edit(request)
			assertStatus(t, proxy, request, tt.status)
		})
	}
	t.Run("old signature", func(t *testing.T) {
		assertStatus(t, proxy, signedRequest(key, eventsPath, `{"type":0}`, time.Now().Add(-10*time.Minute)), http.StatusUnauthorized)
	})
	t.Run("oversize body without content length", func(t *testing.T) {
		request := signedRequest(key, eventsPath, strings.Repeat("a", maxWebhookBytes+1), time.Now())
		request.ContentLength = -1
		assertStatus(t, proxy, request, http.StatusRequestEntityTooLarge)
	})
	t.Run("expired Access session", func(t *testing.T) {
		proxy.expires = time.Now().Add(-time.Minute)
		assertStatus(t, proxy, signedRequest(key, eventsPath, `{"type":0}`, time.Now()), http.StatusServiceUnavailable)
	})
}

func testProxy(t *testing.T) (*webhookProxy, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &webhookProxy{
		config: config{
			origin:          url.URL{Scheme: "https", Host: "app.example.com"},
			routes:          map[string]struct{}{eventsPath: {}},
			publicKey:       public,
			maxSignatureAge: 5 * time.Minute,
			upstreamTimeout: 2500 * time.Millisecond,
		},
		token:   "test-access-session",
		expires: time.Now().Add(time.Hour),
		logger:  slog.New(slog.DiscardHandler),
	}, private
}

func signedRequest(key ed25519.PrivateKey, target, body string, now time.Time) *http.Request {
	timestamp := strconv.FormatInt(now.Unix(), 10)
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	request.Header.Set(signatureTimestamp, timestamp)
	request.Header.Set(signatureEd25519, hex.EncodeToString(ed25519.Sign(key, []byte(timestamp+body))))
	return request
}

func assertStatus(t *testing.T, proxy *webhookProxy, request *http.Request, status int) {
	t.Helper()
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("got %d, want %d: %s", response.Code, status, response.Body)
	}
}
