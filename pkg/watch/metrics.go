package watch

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Metrics counts what the service does, in the Prometheus text format
type Metrics struct {
	mu     sync.Mutex
	values map[string]map[string]float64 // by name and labels
}

var help = []struct{ name, kind, text string }{
	{"rwa_watch_last_success_timestamp_seconds", "gauge", "When the last check of the target ended without an error."},
	{"rwa_watch_last_block", "gauge", "The last checked block."},
	{"rwa_watch_last_block_timestamp_seconds", "gauge", "The time of the last checked block."},
	{"rwa_watch_check_failures_total", "counter", "Checks that ended with an error."},
	{"rwa_watch_events_total", "counter", "Events found."},
	{"rwa_watch_delivery_failures_total", "counter", "Attempts to deliver an event that failed."},
	{"rwa_watch_undelivered_events", "gauge", "Events waiting for delivery."},
}

var quote = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n")

func labels(pairs []string) string {
	var list []string
	for i := 0; i+1 < len(pairs); i += 2 {
		list = append(list, pairs[i]+"=\""+quote.Replace(pairs[i+1])+"\"")
	}
	return "{" + strings.Join(list, ",") + "}"
}

func (m *Metrics) change(name string, pairs []string, f func(float64) float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.values == nil {
		m.values = map[string]map[string]float64{}
	}
	if m.values[name] == nil {
		m.values[name] = map[string]float64{}
	}
	key := labels(pairs)
	m.values[name][key] = f(m.values[name][key])
}

// Set stores a value; pairs are label names and values
func (m *Metrics) Set(name string, v float64, pairs ...string) {
	m.change(name, pairs, func(float64) float64 { return v })
}

// Add increases a counter
func (m *Metrics) Add(name string, v float64, pairs ...string) {
	m.change(name, pairs, func(old float64) float64 { return old + v })
}

func (m *Metrics) write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range help {
		if len(m.values[h.name]) == 0 {
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", h.name, h.text, h.name, h.kind)
		for _, l := range slices.Sorted(maps.Keys(m.values[h.name])) {
			fmt.Fprintf(w, "%s%s %v\n", h.name, l, m.values[h.name][l])
		}
	}
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	m.write(w)
}
