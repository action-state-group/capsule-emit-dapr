// SPDX-License-Identifier: Apache-2.0
package anchor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a clock whose Sleep advances it, so a retry test never waits.
type fakeClock struct {
	t     time.Time
	slept []time.Duration
}

func (c *fakeClock) now() time.Time { return c.t }
func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.slept = append(c.slept, d)
	c.t = c.t.Add(d)
	return nil
}

func okReceipt(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(digestResponse{ReceiptB64: "ZmFrZQ==", EntryHash: "ab", LeafIndex: 1, TreeSize: 2})
}

func TestAnchor_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req digestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("server: decoding request: %v", err)
		}
		if req.CapsuleID != "aa11" {
			t.Errorf("server: got capsule_id %q, want aa11", req.CapsuleID)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(digestResponse{
			ReceiptB64: "ZmFrZS1yZWNlaXB0",
			EntryHash:  "deadbeef",
			LeafIndex:  3,
			TreeSize:   4,
		})
	}))
	defer srv.Close()

	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL})
	if !res.Anchored {
		t.Fatalf("Anchor: expected success, got Err=%v", res.Err)
	}
	if res.LeafIndex != 3 || res.TreeSize != 4 || res.EntryHash != "deadbeef" {
		t.Errorf("Anchor: unexpected result %+v", res)
	}
}

func TestAnchor_NonFatalOnServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"detail":"bad capsule_id"}`))
	}))
	defer srv.Close()

	res := Anchor(context.Background(), "not-hex", Config{URL: srv.URL})
	if res.Anchored {
		t.Fatal("Anchor: expected failure, got success")
	}
	if res.Err == nil {
		t.Fatal("Anchor: expected a non-nil Err on failure")
	}
}

func TestAnchor_TimeoutSpansFetchAndBodyRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Write headers/partial body promptly, then stall well past the
		// configured timeout before finishing the body. A timeout that only
		// bounded the initial fetch (not the body read) would let this test
		// hang for the full stall duration.
		flusher, ok := w.(http.Flusher)
		w.Write([]byte(`{"entry_hash":`))
		if ok {
			flusher.Flush()
		}
		time.Sleep(2 * time.Second)
		w.Write([]byte(`"deadbeef","leaf_index":1,"tree_size":1,"receipt_b64":"x"}`))
	}))
	defer srv.Close()

	start := time.Now()
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, Timeout: 200 * time.Millisecond})
	elapsed := time.Since(start)

	if res.Anchored {
		t.Fatal("Anchor: expected failure due to timeout, got success")
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("Anchor: took %v, expected the timeout (~200ms) to bound the body read, not the server's 2s stall", elapsed)
	}
}

func TestAnchor_ConnectionFailureNonFatal(t *testing.T) {
	res := Anchor(context.Background(), "aa11", Config{URL: "http://127.0.0.1:1", Timeout: 500 * time.Millisecond})
	if res.Anchored {
		t.Fatal("Anchor: expected failure connecting to a closed port")
	}
	if res.Err == nil {
		t.Fatal("Anchor: expected a non-nil Err")
	}
}

func TestAnchor_RetriesA503UntilTheServiceRecovers(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 3 {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		okReceipt(w)
	}))
	defer srv.Close()

	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || calls.Load() != 4 {
		t.Fatalf("want anchored on the 4th call, got Anchored=%v calls=%d err=%v", res.Anchored, calls.Load(), res.Err)
	}
	for _, d := range clk.slept {
		if d < 5*time.Second {
			t.Errorf("waited %v, less than Retry-After 5s: %v", d, clk.slept)
		}
	}
}

func TestAnchor_RecoversAfterANinetySecondOutage(t *testing.T) {
	clk := &fakeClock{t: time.Unix(0, 0)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if clk.t.Sub(time.Unix(0, 0)) < 170*time.Second {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		okReceipt(w)
	}))
	defer srv.Close()
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored {
		t.Fatalf("a service back after 170 s must be anchored inside the 3 minute window: %v", res.Err)
	}
	if clk.t.Sub(time.Unix(0, 0)) > 180*time.Second {
		t.Fatalf("a retry started after the 180 s window: clock at %v", clk.t.Sub(time.Unix(0, 0)))
	}
}

func TestAnchor_Retries429HonouringRetryAfterOverTheBackoffCap(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "90") // longer than the 30 s backoff cap
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		okReceipt(w)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || len(clk.slept) != 1 || clk.slept[0] != 90*time.Second {
		t.Fatalf("want one 90s wait then success, got anchored=%v slept=%v", res.Anchored, clk.slept)
	}
}

func TestAnchor_GivesUpWhenRetryAfterIsBeyondTheWindow(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || res.Err == nil || calls.Load() != 1 || len(clk.slept) != 0 {
		t.Fatalf("want the first failure returned without waiting, got anchored=%v calls=%d slept=%v err=%v", res.Anchored, calls.Load(), clk.slept, res.Err)
	}
}

func TestAnchor_NoRetryWindowTriesOnce(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL})
	if res.Anchored || calls.Load() != 1 {
		t.Fatalf("zero RetryWindow must try once, got calls=%d", calls.Load())
	}
}

func TestAnchor_DoesNotRetryARefusal(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "nothex", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || calls.Load() != 1 {
		t.Fatalf("a 400 is final, got calls=%d", calls.Load())
	}
}

func TestAnchor_RetriesAfterAResponseLostMidBody(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("{")) // the connection ends before the body does
			return
		}
		okReceipt(w) // the idempotent endpoint returns the original receipt
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || calls.Load() != 2 {
		t.Fatalf("want anchored on the 2nd call, got anchored=%v calls=%d err=%v", res.Anchored, calls.Load(), res.Err)
	}
}

func TestAnchor_ARetriedAttemptKeepsItsOwnTimeout(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(300 * time.Millisecond) // a delayed response past the per-attempt timeout
			return
		}
		okReceipt(w)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, Timeout: 50 * time.Millisecond, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || calls.Load() != 2 {
		t.Fatalf("a timed-out attempt must be retried, got anchored=%v calls=%d err=%v", res.Anchored, calls.Load(), res.Err)
	}
}

func TestAnchor_ALastingOutageStopsAtTheWindowEnd(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || clk.t.Sub(time.Unix(0, 0)) != 180*time.Second || calls.Load() < 5 {
		t.Fatalf("want a final attempt exactly at 180 s, got anchored=%v clock=%v calls=%d", res.Anchored, clk.t.Sub(time.Unix(0, 0)), calls.Load())
	}
}

func TestAnchor_TheCallersDeadlineEndsTheWindow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Now()}
	ctx, cancel := context.WithDeadline(context.Background(), clk.t.Add(5*time.Second))
	defer cancel()
	res := Anchor(ctx, "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || len(clk.slept) != 0 {
		t.Fatalf("a 90 s Retry-After past the caller's 5 s deadline must not be waited for, slept=%v", clk.slept)
	}
}

func TestAnchor_ASleepErrorIsReportedWithTheLastFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	boom := errors.New("sleep broke")
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute,
		Sleep: func(context.Context, time.Duration) error { return boom }})
	if res.Anchored || res.Err == nil || !errors.Is(res.Err, boom) || !strings.Contains(res.Err.Error(), "HTTP 503") {
		t.Fatalf("want both the 503 and the sleep error, got %v", res.Err)
	}
}

func TestAnchor_ABrokenBodyKeepsItsStatusAndRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch n {
		case 1: // a 503 with Retry-After whose body is cut off
			w.Header().Set("Retry-After", "90")
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("x"))
		default:
			okReceipt(w)
		}
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || len(clk.slept) != 1 || clk.slept[0] != 90*time.Second {
		t.Fatalf("want the 90 s Retry-After honoured despite the cut body, got anchored=%v slept=%v", res.Anchored, clk.slept)
	}
}

func TestAnchor_ABrokenBodyOnARefusalIsFinal(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("x"))
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "nothex", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || calls.Load() != 1 {
		t.Fatalf("a 400 with a cut body is final, got calls=%d", calls.Load())
	}
}

func TestAnchor_AnUnsupportedURLIsFinal(t *testing.T) {
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: "ftp://example.invalid/x", RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || res.Err == nil || len(clk.slept) != 0 {
		t.Fatalf("a non-http URL must fail at once, got err=%v slept=%v", res.Err, clk.slept)
	}
}

func TestRetryAfterOf(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := func(v string) http.Header { return http.Header{"Retry-After": []string{v}} }
	cases := []struct {
		name string
		v    string
		want time.Duration
	}{
		{"absent", "", 0},
		{"seconds", "7", 7 * time.Second},
		{"future date", now.Add(45 * time.Second).UTC().Format(http.TimeFormat), 45 * time.Second},
		{"past date", now.Add(-time.Hour).UTC().Format(http.TimeFormat), 0},
		{"negative", "-5", 0},
		{"garbage", "soon", 0},
		{"overflowing seconds", "9223372037", time.Duration(1<<63 - 1)},
		{"beyond uint64", "9223372036854775808000", time.Duration(1<<63 - 1)},
	}
	for _, c := range cases {
		got := retryAfterOf(h(c.v), now)
		if got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnchor_ARefusedRedirectIsFinal(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects refused") }}
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, Client: client, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || calls.Load() != 1 || len(clk.slept) != 0 {
		t.Fatalf("a refused redirect must not be retried, got calls=%d slept=%v", calls.Load(), clk.slept)
	}
}

func TestAnchor_AHugeRetryAfterSendsOneRequest(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "9223372036854775808000")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if res.Anchored || calls.Load() != 1 || len(clk.slept) != 0 {
		t.Fatalf("an out-of-range Retry-After exceeds the window, got calls=%d slept=%v", calls.Load(), clk.slept)
	}
}

func TestAnchor_AMalformedRetryAfterIsIgnoredNotInfinite(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "9223372036854775808000x")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		okReceipt(w)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: clk.sleep})
	if !res.Anchored || len(clk.slept) != 1 || clk.slept[0] != time.Second {
		t.Fatalf("a malformed Retry-After falls back to the 1 s backoff, got anchored=%v slept=%v", res.Anchored, clk.slept)
	}
}

func TestAnchor_AStalledProcessDoesNotStartAScheduledAttemptPastTheWindow(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clk := &fakeClock{t: time.Unix(0, 0)}
	stall := func(_ context.Context, d time.Duration) error {
		clk.slept = append(clk.slept, d)
		clk.t = clk.t.Add(d)
		if len(clk.slept) == 8 { // the 8th wait (a 30 s backoff step) is overrun by a stalled process
			clk.t = clk.t.Add(time.Hour)
		}
		return nil
	}
	res := Anchor(context.Background(), "aa11", Config{URL: srv.URL, RetryWindow: 3 * time.Minute, Now: clk.now, Sleep: stall})
	if res.Anchored || calls.Load() != 8 {
		t.Fatalf("no attempt may start after the window when a wait overran it, got calls=%d", calls.Load())
	}
}
