// Package adapter connects rules to token designs. docs/adapters.md explains how to add one.
package adapter

import (
	"math/big"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
)

// Adapter recognizes one token design
type Adapter interface {
	// Name is shown when a rule does not apply
	Name() string
	// Open returns the parts of a token, or false when the token has another design
	Open(r *collect.Reader, rep *report.Report) (*Token, bool)
}

// Token holds the parts rules need. A nil part turns its rules off.
type Token struct {
	Supply      *Supply
	Auditor     *Auditor
	Redemptions *Redemptions
	Allowlist   *Allowlist
}

// Supply is a contract that emits an event for each approved mint and burn
type Supply struct {
	Contract           common.Address
	Minted, Burned     string // event signatures
	MintedAt, BurnedAt int    // position of the amount among the arguments, indexed ones first
}

// Auditor is a contract that announces a change of the auditor
type Auditor struct {
	Contract                      common.Address
	Scheduled, Changed, Cancelled string // event signatures: (current, next, time), (previous, next, caller), (next)
}

// Request is a redemption request
type Request struct {
	Beneficiary common.Address
	Amount      *big.Int
	CreatedAt   uint64
	Waiting     bool // the issuer has not paid or refused yet
}

// Redemptions lists requests with IDs from 0 to Next-1
type Redemptions struct {
	Contract common.Address
	Next     func() (uint64, bool)
	Get      func(id uint64) (Request, bool)
	// Timeout is used when there is no disclosure, 0 if the contract has none
	Timeout uint64
}

// Entry is one approval to hold the token
type Entry struct {
	Allowed bool   `json:"allowed"`
	Until   uint64 `json:"until"` // 0 has no end
}

// Allowlist is a registry that emits an event for each change
type Allowlist struct {
	Registry common.Address
	Changed  string // event signature
	Decode   func(collect.Log) (common.Address, Entry, bool)
}

// All lists the adapters in the order they are tried
var All = []Adapter{Platform{}}

// Open finds the adapter of a token. The result is empty when there is none.
func Open(r *collect.Reader, rep *report.Report) *Token {
	for _, a := range All {
		if t, ok := a.Open(r, rep); ok {
			return t
		}
	}
	return &Token{}
}
