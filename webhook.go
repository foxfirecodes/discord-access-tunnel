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
	"strconv"
	"strings"
	"time"
)

const (
	signatureTimestamp = "X-Signature-Timestamp"
	signatureEd25519   = "X-Signature-Ed25519"
	accessTokenHeader  = "Cf-Access-Token"
	accessLoginPath    = "/cdn-cgi/access/login"
	maxWebhookBytes    = 1 << 20
)

type webhookProxy struct {
	config
	token     string
	expires   time.Time
	logger    *slog.Logger
	transport http.RoundTripper
}

func (p *webhookProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	status, route, result, ray := p.forward(w, r, start)
	fields := []any{"method", r.Method, "route", route, "status", status,
		"result", result, "upstream_ray", ray, "elapsed_ms", time.Since(start).Milliseconds()}
	switch result {
	case "unknown_route":
		fields = append(fields, "hint", "check the Discord URL against the configured routes")
	case "access_login_required":
		fields = append(fields, "hint", "check the Access login URL and restart the relay to sign in again")
	case "session_expired":
		fields = append(fields, "hint", "restart the relay to sign in again and leave the public tunnel running")
	}
	p.logger.Info("webhook request", fields...)
}

func (p *webhookProxy) forward(w http.ResponseWriter, r *http.Request, start time.Time) (status int, route, result, ray string) {
	w.Header().Set("Cache-Control", "no-store")
	// Discord signs the timestamp and body. Match the request target literally.
	if _, allowed := p.routes[r.RequestURI]; !allowed {
		http.NotFound(w, r)
		return http.StatusNotFound, "", "unknown_route", ""
	}
	route = r.RequestURI
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return http.StatusMethodNotAllowed, route, "method_not_allowed", ""
	}
	timestamp, signature, ok := discordSignature(r.Header, start, p.maxSignatureAge)
	if !ok {
		http.Error(w, "invalid Discord signature", http.StatusUnauthorized)
		return http.StatusUnauthorized, route, "invalid_signature", ""
	}
	if r.ContentLength > maxWebhookBytes {
		http.Error(w, "webhook body too large", http.StatusRequestEntityTooLarge)
		return http.StatusRequestEntityTooLarge, route, "request_too_large", ""
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "webhook body too large", http.StatusRequestEntityTooLarge)
			return http.StatusRequestEntityTooLarge, route, "request_too_large", ""
		}
		http.Error(w, "could not read webhook body", http.StatusBadRequest)
		return http.StatusBadRequest, route, "request_read_error", ""
	}
	if !ed25519.Verify(p.publicKey, append([]byte(timestamp), body...), signature) {
		http.Error(w, "invalid Discord signature", http.StatusUnauthorized)
		return http.StatusUnauthorized, route, "invalid_signature", ""
	}
	if !time.Now().Before(p.expires) {
		http.Error(w, "Cloudflare Access session expired", http.StatusServiceUnavailable)
		return http.StatusServiceUnavailable, route, "session_expired", ""
	}

	ctx, cancel := context.WithDeadline(r.Context(), start.Add(p.upstreamTimeout))
	defer cancel()
	target := p.origin
	target.Path = route
	upstream, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "could not create upstream request", http.StatusBadGateway)
		return http.StatusBadGateway, route, "upstream_request_error", ""
	}
	upstream.Header.Set("Content-Type", "application/json")
	upstream.Header.Set(signatureTimestamp, timestamp)
	upstream.Header.Set(signatureEd25519, r.Header.Get(signatureEd25519))
	upstream.Header.Set(accessTokenHeader, p.token)

	// RoundTrip keeps the Access credential bound to the configured destination.
	response, err := p.transport.RoundTrip(upstream)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return http.StatusBadGateway, route, upstreamErrorResult(err, "upstream_request_error"), ""
	}
	defer response.Body.Close()
	ray = response.Header.Get("Cf-Ray")
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		http.Error(w, "upstream returned a redirect", http.StatusBadGateway)
		if response.StatusCode == http.StatusFound {
			location, err := response.Location()
			if err == nil && (location.Path == accessLoginPath || strings.HasPrefix(location.Path, accessLoginPath+"/")) {
				return http.StatusBadGateway, route, "access_login_required", ray
			}
		}
		return http.StatusBadGateway, route, "upstream_redirect", ray
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxWebhookBytes+1))
	if err != nil || len(payload) > maxWebhookBytes {
		http.Error(w, "could not read upstream response", http.StatusBadGateway)
		return http.StatusBadGateway, route, upstreamErrorResult(err, "upstream_response_error"), ray
	}
	for _, name := range []string{"Content-Type", "Retry-After"} {
		if value := response.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return response.StatusCode, route, "response_write_error", ray
		}
	}
	return response.StatusCode, route, "forwarded", ray
}

func upstreamErrorResult(err error, fallback string) string {
	var dnsError *net.DNSError
	var certificateError *tls.CertificateVerificationError
	var recordError tls.RecordHeaderError
	var networkError net.Error
	var operationError *net.OpError
	switch {
	case errors.As(err, &dnsError):
		return "upstream_dns_error"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
		return "upstream_timeout"
	case errors.As(err, &certificateError), errors.As(err, &recordError):
		return "upstream_tls_error"
	case errors.As(err, &operationError) && operationError.Op == "dial":
		return "upstream_connect_error"
	default:
		return fallback
	}
}

func discordSignature(headers http.Header, now time.Time, maxAge time.Duration) (timestamp string, signature []byte, ok bool) {
	timestamps := headers.Values(signatureTimestamp)
	signatures := headers.Values(signatureEd25519)
	if len(timestamps) != 1 || len(signatures) != 1 || len(signatures[0]) != 2*ed25519.SignatureSize {
		return "", nil, false
	}
	timestamp = timestamps[0]
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || seconds <= 0 || strconv.FormatInt(seconds, 10) != timestamp ||
		now.Sub(time.Unix(seconds, 0)).Abs() > maxAge {
		return "", nil, false
	}
	signature, err = hex.DecodeString(signatures[0])
	return timestamp, signature, err == nil
}
