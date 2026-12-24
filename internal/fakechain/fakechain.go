// Package fakechain is an in-memory chain for tests
package fakechain

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"slices"
	"strconv"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Contract answers calls by selector
type Contract struct {
	Code    []byte
	Storage map[common.Hash]common.Hash
	Calls   map[collect.Selector]func(from common.Address, data []byte) collect.CallResult
	Logs    []collect.Log
}

// Chain has one state for all blocks; tests change it between cycles
type Chain struct {
	Contracts map[common.Address]*Contract
	Latest    uint64
	Finalized uint64
	Start     uint64 // time of block 0; a block takes 12 seconds
	Times     map[uint64]uint64
	// Fork changes the hashes from this block on
	Fork     uint64
	Salt     byte
	LogRange uint64
	NoLogs   bool
	Requests int
}

func (c *Chain) ChainID(context.Context) (uint64, error) { return 1, nil }

func (c *Chain) Header(_ context.Context, block string) (collect.Header, error) {
	n := c.Latest
	switch block {
	case "latest":
	case "finalized":
		n = c.Finalized
	default:
		v, err := strconv.ParseUint(block, 0, 64)
		if err != nil {
			return collect.Header{}, err
		}
		n = v
	}
	if n > c.Latest {
		return collect.Header{}, errors.New("no block")
	}
	h := collect.Header{Number: n, Time: c.Start + 12*n}
	if t := c.Times[n]; t != 0 {
		h.Time = t
	}
	salt := byte(0)
	if c.Salt != 0 && n >= c.Fork {
		salt = c.Salt
	}
	h.Hash = crypto.Keccak256Hash([]byte{salt}, []byte(strconv.FormatUint(n, 10)))
	return h, nil
}

func (c *Chain) Code(_ context.Context, a common.Address, _ uint64) ([]byte, error) {
	if k := c.Contracts[a]; k != nil {
		return k.Code, nil
	}
	return nil, nil
}

func (c *Chain) Storage(_ context.Context, a common.Address, slot common.Hash, _ uint64) (common.Hash, error) {
	if k := c.Contracts[a]; k != nil {
		return k.Storage[slot], nil
	}
	return common.Hash{}, nil
}

func (c *Chain) Call(_ context.Context, from, to common.Address, data []byte, _ uint64) (collect.CallResult, error) {
	k := c.Contracts[to]
	if k == nil {
		return collect.CallResult{}, nil
	}
	f := k.Calls[collect.Selector(data[:4])]
	if f == nil {
		return collect.CallResult{Reverted: true}, nil
	}
	return f(from, data[4:]), nil
}

func (c *Chain) Logs(_ context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	c.Requests++
	if c.NoLogs || c.LogRange != 0 && to-from+1 > c.LogRange {
		return nil, collect.ErrTooManyLogs
	}
	var list []collect.Log
	if k := c.Contracts[a]; k != nil {
		for _, l := range k.Logs {
			if l.Block >= from && l.Block <= to && slices.Contains(topics, l.Topics[0]) {
				list = append(list, l)
			}
		}
	}
	return list, nil
}

// New starts an empty contract
func New() *Contract {
	return &Contract{Storage: map[common.Hash]common.Hash{}, Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}}
}

// Token starts a contract with ERC-20 functions
func Token() *Contract {
	c := New()
	c.Set("totalSupply()", Uint(1000))
	c.Set("decimals()", Uint(0))
	c.Set("symbol()", Text("TKN"))
	c.Set("balanceOf(address)", Uint(0))
	c.Set("allowance(address,address)", Uint(0))
	c.Set("transfer(address,uint256)", Uint(1))
	return c
}

// Set gives a function a fixed answer
func (c *Contract) Set(signature string, out []byte) {
	c.Func(signature, func(common.Address, []byte) collect.CallResult { return collect.CallResult{Output: out} })
}

// Func adds a function to the code
func (c *Contract) Func(signature string, f func(from common.Address, data []byte) collect.CallResult) {
	s := collect.SelectorOf(signature)
	if c.Calls[s] == nil {
		// DUP1 PUSH4 selector EQ PUSH2 target JUMPI
		c.Code = append(c.Code, bytes.Join([][]byte{{0x80, 0x63}, s[:], {0x14, 0x61, 0, 0, 0x57}}, nil)...)
	}
	c.Calls[s] = f
}

// Owned gives a function to the owner only
func (c *Contract) Owned(owner common.Address, signatures ...string) {
	c.Set("owner()", Address(owner))
	for _, s := range signatures {
		c.Func(s, func(from common.Address, _ []byte) collect.CallResult {
			return collect.CallResult{Output: Revert("Ownable: caller is not the owner"), Reverted: from != owner}
		})
	}
}

// Emit adds an event whose first arguments are indexed
func (c *Contract) Emit(block uint64, signature string, indexed []any, data ...any) {
	l := collect.Log{Topics: []common.Hash{crypto.Keccak256Hash([]byte(signature))}, Block: block, Index: uint64(len(c.Logs))}
	for _, v := range indexed {
		l.Topics = append(l.Topics, common.BytesToHash(collect.Pack("", v)[4:]))
	}
	l.Data = collect.Pack("", data...)[4:]
	c.Logs = append(c.Logs, l)
}

func Uint(n uint64) []byte            { return collect.Pack("", n)[4:] }
func Address(a common.Address) []byte { return collect.Pack("", a)[4:] }
func Text(s string) []byte            { return collect.Pack("", []byte(s))[4:] }

// Words encodes numbers and addresses one after another
func Words(list ...any) []byte { return collect.Pack("", list...)[4:] }

// Feed answers like a Chainlink feed
func Feed(answer int64, decimals, updatedAt uint64) *Contract {
	c := New()
	c.Set("decimals()", Uint(decimals))
	round := Words(uint64(1), common.BigToHash(new(big.Int).And(big.NewInt(answer), new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)))), updatedAt, updatedAt, uint64(1))
	c.Set("latestRoundData()", round)
	return c
}

// Revert is Error(string) data
func Revert(reason string) []byte { return collect.Pack("Error(string)", []byte(reason)) }
