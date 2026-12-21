package relay

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestRateLimit_RefusalCarriesRetryAfter(t *testing.T) {
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	// Burst of 1 and a very slow refill: the second request is refused.
	server := NewServerWithRateLimit(store, testPostToken, rate.Limit(0.01), 1)
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	first, err := http.Get(ts.URL + "/alerts/guardian-1")
	if err != nil {
		t.Fatal(err)
	}
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", first.StatusCode)
	}

	second, err := http.Get(ts.URL + "/alerts/guardian-1")
	if err != nil {
		t.Fatal(err)
	}
	second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", second.StatusCode)
	}
	secs, err := strconv.Atoi(second.Header.Get("Retry-After"))
	if err != nil || secs < 1 {
		t.Fatalf("Retry-After = %q, want a whole number of seconds of at least 1", second.Header.Get("Retry-After"))
	}
	// 1 token per 100 seconds: the wait should be close to that.
	if secs < 90 || secs > 101 {
		t.Fatalf("Retry-After = %d, want about 100", secs)
	}
}

func TestRateLimit_RefusedRequestsDoNotGoIntoDebt(t *testing.T) {
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServerWithRateLimit(store, testPostToken, rate.Limit(0.01), 1)
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	http.Get(ts.URL + "/alerts/guardian-1") // uses the only token
	var waits []int
	for i := 0; i < 5; i++ {
		resp, err := http.Get(ts.URL + "/alerts/guardian-1")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		waits = append(waits, secs)
	}
	for _, w := range waits {
		if w > 101 {
			t.Fatalf("waits grew with each refusal: %v (refusals must give their token back)", waits)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"", defaultRetryWait},
		{"soon", defaultRetryWait},
		{"0", defaultRetryWait},
		{"-4", defaultRetryWait},
		{"5", 5 * time.Second},
		{" 7 ", 7 * time.Second},
		{"999", maxRetryWait},
	}
	for _, c := range cases {
		if got := retryAfter(c.header); got != c.want {
			t.Errorf("retryAfter(%q) = %v, want %v", c.header, got, c.want)
		}
	}
}

func newLimitedClient(t *testing.T, h http.Handler) (*Client, *[]time.Duration) {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	c := NewClient(ts.URL, testPostToken)
	var waits []time.Duration
	c.sleep = func(d time.Duration) { waits = append(waits, d) }
	return c, &waits
}

func TestClient_PostWaitsAndRetriesWhenRateLimited(t *testing.T) {
	var calls int32
	c, waits := newLimitedClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 2 {
			w.Header().Set("Retry-After", "2")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))

	if err := c.Post("guardian-1", []byte("blob")); err != nil {
		t.Fatalf("Post failed: %v", err)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Fatalf("relay saw %d requests, want 3", calls)
	}
	if len(*waits) != 2 || (*waits)[0] != 2*time.Second || (*waits)[1] != 2*time.Second {
		t.Fatalf("waits = %v, want two waits of 2s", *waits)
	}
}

func TestClient_PostGivesUpAfterRepeatedRateLimiting(t *testing.T) {
	var calls int32
	c, waits := newLimitedClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	}))

	err := c.Post("guardian-1", []byte("blob"))
	if err == nil {
		t.Fatal("Post should fail when the relay never stops rate limiting")
	}
	if int(calls) != maxPostAttempts {
		t.Fatalf("relay saw %d requests, want %d", calls, maxPostAttempts)
	}
	if len(*waits) != maxPostAttempts-1 {
		t.Fatalf("slept %d times, want %d", len(*waits), maxPostAttempts-1)
	}
}

func TestClient_PostDoesNotRetryOtherErrors(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusBadRequest, http.StatusInternalServerError} {
		var calls int32
		c, waits := newLimitedClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			http.Error(w, "no", status)
		}))
		if err := c.Post("guardian-1", []byte("blob")); err == nil {
			t.Fatalf("status %d: Post should fail", status)
		}
		if calls != 1 || len(*waits) != 0 {
			t.Fatalf("status %d: %d requests and %d waits, want 1 and 0", status, calls, len(*waits))
		}
	}
}

// The case that motivated this: more guardians than the relay's burst.
// Every post must land, exactly once each, even though some are refused
// on the way.
func TestClient_PostsToMoreGuardiansThanTheBurstAllowed(t *testing.T) {
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServerWithRateLimit(store, testPostToken, rate.Limit(200), 3)
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	c := NewClient(ts.URL, testPostToken)
	c.sleep = func(time.Duration) { time.Sleep(20 * time.Millisecond) }

	const guardians = 15
	for i := 0; i < guardians; i++ {
		id := fmt.Sprintf("guardian-%d", i)
		if err := c.Post(id, []byte("blob-"+id)); err != nil {
			t.Fatalf("Post to %s failed: %v", id, err)
		}
	}
	for i := 0; i < guardians; i++ {
		blobs, err := store.List(fmt.Sprintf("guardian-%d", i), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(blobs) != 1 {
			t.Fatalf("guardian-%d has %d alerts, want exactly 1", i, len(blobs))
		}
	}
}
