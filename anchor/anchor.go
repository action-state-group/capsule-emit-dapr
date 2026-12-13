// SPDX-License-Identifier: Apache-2.0
//
// Package anchor submits a capsule_id to a SCITT-style anchor service
// (POST {"capsule_id": "<64-hex>"} to /v1/digest, matching capsule-anchor's
// simple digest surface) and reports the outcome.
//
// Anchoring failure is always non-fatal: the capsule this PoC exports is a
// complete, valid, self_attested Agent Action Capsule with or without a
// successful anchor call. A caller should log a failed Result and continue
// treating the capsule as self_attested rather than abort the export.
package anchor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// DefaultURL is the anchor endpoint this PoC targets by default.
const DefaultURL = "https://anchor.agentactioncapsule.org/v1/digest"

// DefaultTimeout bounds both the HTTP round trip and the response body
// read (see Anchor).
const DefaultTimeout = 10 * time.Second

// DefaultRetryWindow is the retry window the CLI uses: longer than a Cloud SQL
// maintenance (about 90 s) on the hosted witness, so a capsule exported
// meanwhile is still anchored.
const DefaultRetryWindow = 3 * time.Minute

// maxResponseBytes bounds how much of the response body Anchor will ever
// read, regardless of what Content-Length claims or how long the server
// keeps the connection open.
const maxResponseBytes = 64 * 1024

// Config configures Anchor. Every field is optional.
type Config struct {
	// URL overrides DefaultURL.
	URL string

	// Timeout overrides DefaultTimeout. It spans BOTH the HTTP fetch
	// (connect through response headers) and the subsequent response
	// body read: Anchor derives a single context.WithTimeout and uses it
	// for both http.Client.Do and the io.ReadAll of the (limited)
	// response body, so a server that responds promptly but then stalls
	// mid-body cannot hang the caller past Timeout.
	Timeout time.Duration

	// RetryWindow is how long Anchor keeps retrying after the service
	// answers 429, 502, 503 or 504, or the request fails to connect, such
	// as during Cloud SQL maintenance, when the witness answers 503 with
	// Retry-After. Zero (the default) tries once. /v1/digest is idempotent
	// (an identical capsule_id returns the original receipt), so a retry
	// cannot add a second log entry. Timeout bounds each attempt, the
	// window bounds the whole call.
	RetryWindow time.Duration

	// Sleep and Now are test hooks for the retry wait; they default to a
	// context-aware sleep and time.Now.
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time

	// Client overrides the http.Client used to make the request
	// (primarily for tests).
	Client *http.Client
}

// Result reports the outcome of an anchor attempt. Anchored is true only
// when the anchor service accepted the capsule_id and returned a receipt;
// Err is non-nil whenever Anchored is false, and callers should treat a
// non-nil Err as informational, not fatal: the capsule remains a valid,
// self_attested Agent Action Capsule.
type Result struct {
	Anchored bool
	URL      string

	// EntryHash, LeafIndex, TreeSize, ReceiptB64 are populated only when
	// Anchored is true; they mirror capsule-anchor's /v1/digest response
	// shape.
	EntryHash  string
	LeafIndex  int64
	TreeSize   int64
	ReceiptB64 string

	Err error
}

type digestRequest struct {
	CapsuleID string `json:"capsule_id"`
}

type digestResponse struct {
	ReceiptB64 string `json:"receipt_b64"`
	EntryHash  string `json:"entry_hash"`
	LeafIndex  int64  `json:"leaf_index"`
	TreeSize   int64  `json:"tree_size"`
}

// Retry backoff: 1 s doubling to 30 s, raised to the service's Retry-After.
const (
	retryBase = time.Second
	retryCap  = 30 * time.Second
)

// Anchor POSTs capsuleID to the configured anchor endpoint. It never
// returns an error via panic and never blocks longer than cfg.Timeout per
// attempt (or DefaultTimeout), nor longer than cfg.RetryWindow in all when
// that is set: the returned Result always has Anchored=false and a
// descriptive Err on any failure — invalid input, network failure,
// timeout, non-200 response, or an unparseable response body.
func Anchor(ctx context.Context, capsuleID string, cfg Config) Result {
	now, sleep := cfg.Now, cfg.Sleep
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepContext
	}
	deadline := now().Add(cfg.RetryWindow)
	delay := retryBase
	for {
		res, retryable, retryAfter := anchorOnce(ctx, capsuleID, cfg)
		if res.Anchored || !retryable || ctx.Err() != nil {
			return res
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 || retryAfter > remaining {
			return res // out of window, or the service asked for longer than we may wait
		}
		wait := delay
		if retryAfter > wait {
			wait = retryAfter // a valid Retry-After is never shortened by the cap
		}
		if wait > remaining {
			wait = remaining // one last attempt at the end of the window
		}
		if err := sleep(ctx, wait); err != nil {
			return res
		}
		if delay *= 2; delay > retryCap {
			delay = retryCap
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryAfterOf reads Retry-After as delta-seconds or an HTTP-date; zero when
// absent or unreadable.
func retryAfterOf(h http.Header, now time.Time) time.Duration {
	v := h.Get("Retry-After")
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

// anchorOnce makes one attempt and says whether a failure is worth retrying
// (the service said to come back, or no answer came) and how long it asked
// to wait.
func anchorOnce(ctx context.Context, capsuleID string, cfg Config) (Result, bool, time.Duration) {
	anchorURL := cfg.URL
	if anchorURL == "" {
		anchorURL = DefaultURL
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := cfg.Client
	if client == nil {
		client = http.DefaultClient
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, err := json.Marshal(digestRequest{CapsuleID: capsuleID})
	if err != nil {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("encoding anchor request: %w", err)}, false, 0
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, anchorURL, bytes.NewReader(body))
	if err != nil {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("building anchor request: %w", err)}, false, 0
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("anchoring failed (capsule remains valid and self_attested): %w", err)}, true, 0
	}
	defer resp.Body.Close()

	// The context deadline set above bounds this read too: once it fires,
	// the underlying transport unblocks any in-flight Read on resp.Body
	// with a context error, so a slow-body server cannot hold this call
	// open past Timeout.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("reading anchor response (capsule remains valid and self_attested): %w", err)}, true, 0
	}

	if resp.StatusCode != http.StatusOK {
		failed := Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("anchor service returned HTTP %d: %s", resp.StatusCode, truncate(data, 300))}
		switch resp.StatusCode {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return failed, true, retryAfterOf(resp.Header, time.Now())
		}
		return failed, false, 0
	}

	var parsed digestResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("parsing anchor response: %w", err)}, false, 0
	}

	return Result{
		Anchored:   true,
		URL:        anchorURL,
		EntryHash:  parsed.EntryHash,
		LeafIndex:  parsed.LeafIndex,
		TreeSize:   parsed.TreeSize,
		ReceiptB64: parsed.ReceiptB64,
	}, false, 0
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "...(truncated)"
}
