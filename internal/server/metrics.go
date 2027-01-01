package server

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bloopdex/wardreeve/internal/api"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The Prometheus text format is a few lines; a client library would bring twenty packages.

var buckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 10}

type series struct {
	counts []uint64
	sum    float64
	status map[int]uint64
}

type metrics struct {
	limited atomic.Int64
	mu      sync.Mutex
	by      map[string]*series
}

func (m *metrics) request(area string, status int, took time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.by == nil {
		m.by = map[string]*series{}
	}
	s := m.by[area]
	if s == nil {
		s = &series{counts: make([]uint64, len(buckets)+1), status: map[int]uint64{}}
		m.by[area] = s
	}
	i, _ := slices.BinarySearch(buckets, took.Seconds())
	s.counts[i]++
	s.sum += took.Seconds()
	s.status[status]++
}

func (a *App) serveMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	head := func(name, typ, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ) }
	one := func(name, typ, help string, v any) { head(name, typ, help); fmt.Fprintf(&b, "%s %v\n", name, v) }

	a.metrics.mu.Lock()
	areas := slices.Sorted(maps.Keys(a.metrics.by))
	head("wardreeve_http_requests_total", "counter", "Answered requests.")
	for _, x := range areas {
		for _, st := range slices.Sorted(maps.Keys(a.metrics.by[x].status)) {
			fmt.Fprintf(&b, "wardreeve_http_requests_total{area=%q,status=\"%d\"} %d\n", x, st, a.metrics.by[x].status[st])
		}
	}
	head("wardreeve_http_request_seconds", "histogram", "Time to answer.")
	for _, x := range areas {
		s, n := a.metrics.by[x], uint64(0)
		for i, le := range buckets {
			n += s.counts[i]
			fmt.Fprintf(&b, "wardreeve_http_request_seconds_bucket{area=%q,le=\"%v\"} %d\n", x, le, n)
		}
		n += s.counts[len(buckets)]
		fmt.Fprintf(&b, "wardreeve_http_request_seconds_bucket{area=%q,le=\"+Inf\"} %d\nwardreeve_http_request_seconds_sum{area=%q} %v\nwardreeve_http_request_seconds_count{area=%q} %d\n", x, n, x, s.sum, x, n)
	}
	a.metrics.mu.Unlock()

	one("wardreeve_tenant_limited_total", "counter", "Requests refused because their tenant had used up its limit.", a.metrics.limited.Load())
	p := a.DB.Pool.Stat()
	one("wardreeve_db_connections", "gauge", "Open connections to the database.", p.TotalConns())
	one("wardreeve_db_connections_busy", "gauge", "Connections in use.", p.AcquiredConns())
	one("wardreeve_db_connections_max", "gauge", "Size of the pool.", p.MaxConns())
	one("wardreeve_db_wait_seconds_total", "counter", "Time spent waiting for a connection.", p.EmptyAcquireWaitTime().Seconds())
	one("wardreeve_deliveries_total", "counter", "Messages delivered by this instance.", a.Worker.Delivered.Load())
	one("wardreeve_delivery_failures_total", "counter", "Attempts that failed and are repeated.", a.Worker.Failed.Load())
	one("wardreeve_deliveries_given_up_total", "counter", "Messages given up.", a.Worker.GaveUp.Load())
	if a.Config.Jobs { // elsewhere it would look like jobs that never ran
		one("wardreeve_jobs_last_success_timestamp_seconds", "gauge", "When this instance last completed the background jobs without an error.", a.Worker.LastJobs.Load())
		one("wardreeve_jobs_failed_total", "counter", "Background jobs of a tenant that failed on this instance.", a.Worker.JobsFailed.Load())
	}
	one("wardreeve_decision_log_dropped_total", "counter", "Decisions that could not be logged because the buffer was full.", a.OAuth.Authz.Dropped.Load())
	var waiting, oldest float64
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	err := a.DB.InPlatform(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM now() - min(created_at)), 0)::float8 FROM outbox WHERE done_at IS NULL`).Scan(&waiting, &oldest)
	})
	up := 0
	if err == nil {
		up = 1
		one("wardreeve_outbox_waiting", "gauge", "Messages waiting for delivery.", waiting)
		one("wardreeve_outbox_oldest_seconds", "gauge", "Age of the oldest of them.", oldest)
	}
	if a.certificates != nil {
		one("wardreeve_tls_certificate_expires_timestamp_seconds", "gauge", "When the first certificate ends that is in use now.", a.certificates.ends().Unix())
	}
	one("wardreeve_db_up", "gauge", "Whether the database answered.", up)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	one("go_goroutines", "gauge", "Goroutines.", runtime.NumGoroutine())
	one("go_memstats_alloc_bytes", "gauge", "Memory in use.", mem.Alloc)
	version := a.API.Version
	if i, ok := debug.ReadBuildInfo(); ok {
		version += " " + i.GoVersion
	}
	head("wardreeve_build_info", "gauge", "Version.")
	fmt.Fprintf(&b, "wardreeve_build_info{version=%q} 1\n", version)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write([]byte(b.String()))
}

// platform is what the console shows the platform's administrators about this instance.
func (a *App) platform(ctx context.Context) (api.Platform, error) {
	c, s := a.Config, a.DB.Pool.Stat()
	out := api.Platform{StartedAt: a.started.UTC(), Go: runtime.Version(), Connections: api.Connections{Open: s.TotalConns(), Busy: s.AcquiredConns(), Max: s.MaxConns()},
		Dropped: a.OAuth.Authz.Dropped.Load(), Requests: []api.RequestStatus{}, Configured: []api.Configured{
			{Name: "https", On: c.Public.Scheme == "https"}, {Name: "production mode", On: !c.Dev}, {Name: "email", On: a.Worker.Email != nil}, {Name: "text messages", On: a.Worker.SMS != nil},
			{Name: "client certificates", On: c.MTLSURL != ""}, {Name: "metrics", On: c.Metrics != ""}, {Name: "background work on this instance", On: c.Jobs},
			{Name: "trusted proxies", On: len(c.Proxies) > 0}, {Name: "limit on requests", On: c.RateLimit > 0}}}
	start := time.Now()
	if err := a.DB.InPlatform(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT current_setting('server_version'), (SELECT max(version) FROM schema_migrations), pg_database_size(current_database()), (SELECT count(*) FROM tenants)`).
			Scan(&out.PostgreSQL, &out.Schema, &out.DatabaseSize, &out.Tenants)
	}); err != nil {
		return out, err
	}
	out.DatabaseMS = float64(time.Since(start).Microseconds()) / 1000
	a.metrics.mu.Lock()
	defer a.metrics.mu.Unlock()
	for _, x := range slices.Sorted(maps.Keys(a.metrics.by)) {
		s := a.metrics.by[x]
		r := api.RequestStatus{Area: x}
		for status, n := range s.status {
			r.Count += n
			if status >= 500 {
				r.Failed += n
			}
		}
		r.MeanMS = s.sum * 1000 / float64(r.Count)
		for i, below := 0, uint64(0); i < len(buckets); i++ {
			r.P95MS = buckets[i] * 1000
			if below += s.counts[i]; float64(below) >= 0.95*float64(r.Count) {
				break
			}
		}
		out.Requests = append(out.Requests, r)
	}
	return out, nil
}

// limiter counts requests per address and minute. It protects one instance from being kept busy;
// guesses at secrets are counted in the database, for all instances together.
type limiter struct {
	max int

	mu     sync.Mutex
	minute int64
	seen   map[netip.Prefix]int
}

// allowances counts the requests of each tenant against what its operator allows. Tenants are known by the
// names they are reached under, so that a request too many is refused before it costs a query.
type allowances struct {
	mu     sync.Mutex
	minute int64
	names  map[string]uuid.UUID
	of     map[uuid.UUID]*allowance
}

type allowance struct{ max, used int }

// take counts a request to a name, and reports whether it is within the limit as last learned.
func (l *allowances) take(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now().Unix() / 60; now != l.minute {
		l.minute = now
		for _, a := range l.of {
			a.used = 0
		}
	}
	a := l.of[l.names[name]]
	if a == nil {
		return true
	}
	a.used++
	return a.max == 0 || a.used <= a.max
}

// learn notes a name that exists and its limit.
func (l *allowances) learn(name string, id uuid.UUID, max int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.of == nil || len(l.names) > 100000 {
		l.names, l.of = map[string]uuid.UUID{}, map[uuid.UUID]*allowance{}
	}
	if l.of[id] == nil {
		l.of[id] = &allowance{used: 1}
	}
	l.names[name], l.of[id].max = id, max
}

func newLimiter(max int) *limiter { return &limiter{max: max} }

func (l *limiter) allow(ip string) bool {
	if l.max == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	bits := 32
	if addr.Is6() {
		bits = 64 // one customer
	}
	key, _ := addr.Prefix(bits)
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now().Unix() / 60; now != l.minute || len(l.seen) > 1<<20 {
		l.minute, l.seen = now, map[netip.Prefix]int{}
	}
	l.seen[key]++
	return l.seen[key] <= l.max
}
