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
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

	// RetryWindow is how long after the first attempt a retry may still
	// start (so a call lasts at most RetryWindow plus one Timeout). Anchor
	// keeps retrying after the service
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
// attempt (or DefaultTimeout); with cfg.RetryWindow set, no retry starts
// after the window (nor after ctx's own deadline): the returned Result always has Anchored=false and a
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
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d // the caller's own deadline ends the window too
	}
	delay := retryBase
	for {
		res, retryable, retryAfter := anchorOnce(ctx, capsuleID, cfg, now)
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
		last := wait >= remaining
		if last {
			wait = remaining // one last attempt at the end of the window
		}
		if err := sleep(ctx, wait); err != nil {
			res.Err = fmt.Errorf("%w; retry wait ended: %w", res.Err, err)
			return res
		}
		if !last && now().After(deadline) {
			return res // woke after the window (a stalled process): the scheduled attempt is no longer due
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
// absent, unreadable or already past. A number too large for a Duration is
// returned as the largest Duration, so the caller sees it exceeds any window.
func retryAfterOf(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	secs, err := strconv.ParseUint(v, 10, 64)
	if errors.Is(err, strconv.ErrRange) && strings.Trim(v, "0123456789") == "" {
		return time.Duration(math.MaxInt64) // all digits, beyond uint64
	}
	if err == nil {
		if secs > uint64(math.MaxInt64/int64(time.Second)) {
			return time.Duration(math.MaxInt64)
		}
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
func anchorOnce(ctx context.Context, capsuleID string, cfg Config, now func() time.Time) (Result, bool, time.Duration) {
	anchorURL := cfg.URL
	if anchorURL == "" {
		anchorURL = DefaultURL
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if u, err := url.Parse(anchorURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("anchor URL %q is not an http(s) URL", anchorURL)}, false, 0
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
		// A response together with an error means the client refused it on
		// purpose (CheckRedirect): retrying would meet the same refusal.
		// (Client.Do has already closed that response's body.)
		return Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("anchoring failed (capsule remains valid and self_attested): %w", err)}, resp == nil, 0
	}
	defer resp.Body.Close()

	// The context deadline set above bounds this read too: once it fires,
	// the underlying transport unblocks any in-flight Read on resp.Body
	// with a context error, so a slow-body server cannot hold this call
	// open past Timeout.
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if readErr != nil {
		// The status and headers arrived before the body broke: they still
		// decide whether to retry and how long to wait. A 200 whose body was
		// lost is retried (the endpoint is idempotent); any other status that
		// is not a retryable refusal is final.
		failed := Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("reading anchor response (HTTP %d; capsule remains valid and self_attested): %w", resp.StatusCode, readErr)}
		if resp.StatusCode == http.StatusOK || retryableStatus(resp.StatusCode) {
			return failed, true, retryAfterOf(resp.Header, now())
		}
		return failed, false, 0
	}

	if resp.StatusCode != http.StatusOK {
		failed := Result{Anchored: false, URL: anchorURL, Err: fmt.Errorf("anchor service returned HTTP %d: %s", resp.StatusCode, truncate(data, 300))}
		if retryableStatus(resp.StatusCode) {
			return failed, true, retryAfterOf(resp.Header, now())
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

func retryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
