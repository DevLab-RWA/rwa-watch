# Adapters

Rules such as `role-change` and `upgrade` work with any token, because
[rwa-inspect](https://github.com/DevLab-RWA/rwa-inspect) reads the rights. Other rules need to know the design of the
token: where approvals of mints are, how redemption requests are stored, which registry holds the approved addresses.
An adapter answers these questions for one design. The only one included is for tokens of
[rwa-platform-evm](https://github.com/DevLab-RWA/rwa-platform-evm).

## Interface

```go
type Adapter interface {
	Name() string
	Open(r *collect.Reader, rep *report.Report) (*Token, bool)
}
```

`Open` gets the report of the token and a reader fixed at the same block. It returns false when the token has another
design. Otherwise it fills the parts it knows:

| Part | Used by | What it says |
| --- | --- | --- |
| `Supply` | `supply-attestation` | the contract and the events that approve mints and burns |
| `Auditor` | `auditor-change` | the contract and the events of a change of the auditor |
| `Redemptions` | `redemption-sla` | how to count and read requests, and the timeout of the contract |
| `Allowlist` | `allowlist-freshness` | the registry, its event and how to decode it |

A part that is nil turns its rule off, and the program says so.

## Adding one

1. Write a type in `pkg/adapter` and add it to `All`.
2. Recognize the design by several facts that agree, not by one function name: another contract can have the same name.
3. Use only events with arguments of fixed size.
4. Add tests for a token of this design and for one that only looks like it.
