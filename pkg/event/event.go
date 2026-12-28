// Package event holds the event model and its text form
package event

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/devlab-rwa/rwa-inspect/pkg/report"
)

// Schema identifies the event format
const Schema = "rwa-watch/event/v0"

// Severity orders events by how soon someone should look
type Severity string

const (
	Info   Severity = "info"
	Medium Severity = "medium"
	High   Severity = "high"
)

// CheckFailed is the rule of messages about the checks themselves
const CheckFailed = "check-failed"

type Subject struct {
	ChainID uint64 `json:"chainId"`
	Address string `json:"address"`
}

// Event is one change or condition. The same change always has the same ID.
type Event struct {
	Schema   string   `json:"schema"`
	ID       string   `json:"id"`
	Target   string   `json:"target"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Subject  Subject  `json:"subject"`
	Block    uint64   `json:"block"`
	// ObservedAt is the time of the block that was read
	ObservedAt string            `json:"observedAt"`
	Summary    string            `json:"summary"`
	Before     map[string]any    `json:"before"`
	After      map[string]any    `json:"after"`
	Evidence   []report.Evidence `json:"evidence"`
	// Withdraws is the ID of an event that a chain reorganization made void
	Withdraws string `json:"withdraws,omitempty"`
}

// None is an empty list of evidence, which JSON writes as []
var None = []report.Evidence{}

// ID hashes the parts that make a change unique
func ID(parts ...any) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Withdraw makes the event that takes back e
func Withdraw(e Event) Event {
	w := e
	w.ID, w.Withdraws, w.Severity = ID("withdraw", e.ID), e.ID, Info
	w.Summary = Clean("Withdrawn after a chain reorganization: "+e.Summary, 2000)
	return w
}

// Text is a short message for people
func (e Event) Text() string {
	return fmt.Sprintf("[%s] %s: %s\n%s\naddress %s, chain %d, block %d, %s", strings.ToUpper(string(e.Severity)), Clean(e.Target, 100),
		e.Rule, Clean(e.Summary, 1500), e.Subject.Address, e.Subject.ChainID, e.Block, e.ObservedAt)
}

// Clean makes text from the chain safe to show: no control or invisible characters, limited length
func Clean(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > limit {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
