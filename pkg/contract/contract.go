// Package contract reads who controls a contract that is not a token
package contract

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-inspect/pkg/resolve"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Control is the action of an address the contract names, for example in owner()
const Control report.Action = "control the contract"

// UseRole starts the action of a role
const UseRole = "use the role "

// Roles of lending markets built on Aave, which rwa-inspect does not name
var marketRoles = func() map[common.Hash]string {
	names := map[common.Hash]string{}
	for _, n := range []string{"POOL_ADMIN", "EMERGENCY_ADMIN", "RISK_ADMIN", "ASSET_LISTING_ADMIN", "FLASH_BORROWER", "BRIDGE"} {
		names[crypto.Keccak256Hash([]byte(n))] = n
	}
	return names
}()

// RoleName is the name of a role or its hash
func RoleName(hash common.Hash) string {
	if name := marketRoles[hash]; name != "" {
		return name
	}
	return detect.RoleLabel(hash, "")
}

// The list of functions is trusted when it has at least one of these
var administrative = []string{
	"owner()", "getOwner()", "transferOwnership(address)", "hasRole(bytes32,address)", "admin()", "governance()", "controller()",
	"implementation()", "proxiableUUID()", "upgradeTo(address)", "upgradeToAndCall(address,bytes)", "paused()",
}

type inspection struct {
	r        *collect.Reader
	resolver *resolve.Resolver
	report   *report.Report
}

// Inspect reads the code, the named addresses and the roles of a contract at one block
func Inspect(ctx context.Context, backend collect.Backend, address common.Address, chainID uint64, head collect.Header) (*report.Report, error) {
	chain, err := backend.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the chain ID: %w", err)
	}
	if chain != chainID {
		return nil, fmt.Errorf("%w: %d instead of %d", engine.ErrWrongChain, chain, chainID)
	}
	r := collect.NewReader(ctx, backend, head.Number)
	code, _ := r.Code(address)
	if r.Err() != nil {
		return nil, r.Err()
	}
	if len(code) == 0 {
		return nil, engine.ErrNoContract
	}
	in := &inspection{r: r, resolver: resolve.New(r), report: &report.Report{
		Schema:  report.Schema,
		Subject: report.Subject{ChainID: chain, Address: address.Hex(), Block: head.Number, BlockHash: head.Hash.Hex(), BlockTime: head.Time},
	}}

	c := detect.Load(r, address, "owner()")
	c.Listed = true // Has looks at the list only then
	c.Listed = slices.ContainsFunc(administrative, c.Has)
	access := detect.NewAccess(r, c)
	in.itself(address)
	in.named(access)
	in.roles(access)
	if len(in.report.Controls) == 0 && c.Proxy.Status == report.NotFound {
		in.limit("no owner, roles or replaceable code were found, so there is nothing to compare")
	}
	in.upgrade(access)
	in.limit(access.Notes...)
	in.limit(in.resolver.Notes...)
	return in.report, r.Err()
}

func (in *inspection) limit(notes ...string) {
	for _, n := range notes {
		if !slices.Contains(in.report.Limitations, n) {
			in.report.Limitations = append(in.report.Limitations, n)
		}
	}
}

func (in *inspection) add(c report.Control, holders ...common.Address) {
	for _, address := range holders {
		h, evidence := in.resolver.Holder(address)
		c.Holders = append(c.Holders, h)
		c.Evidence = append(slices.Clone(c.Evidence), evidence...)
	}
	in.report.Controls = append(in.report.Controls, c)
}

// itself adds a target that is a Safe, an older wallet with several owners or a timelock, so that
// its owners, threshold and delay are compared
func (in *inspection) itself(address common.Address) {
	via := map[report.Kind]string{report.Safe: "getOwners()", report.Multisig: "getOwners()", report.Timelock: "getMinDelay()"}
	h, evidence := in.resolver.Holder(address)
	if via[h.Kind] == "" {
		return
	}
	in.report.Controls = append(in.report.Controls, report.Control{Action: Control, Status: report.Confirmed, Contract: address.Hex(),
		Functions: []string{via[h.Kind]}, Mechanism: report.ByOwner, Via: via[h.Kind], Holders: []report.Holder{h}, Evidence: evidence})
}

// IsSafe tells that the target of a report is a Safe. Its code is compared together with its owners.
func IsSafe(r *report.Report) bool {
	return slices.ContainsFunc(r.Controls, func(c report.Control) bool {
		return c.Action == Control && len(c.Holders) == 1 && c.Holders[0].Address == r.Subject.Address && c.Holders[0].Kind == report.Safe
	})
}

// named takes the addresses that functions such as owner() return
func (in *inspection) named(access *detect.Access) {
	for _, c := range access.Candidates {
		if !strings.HasSuffix(c.Via, "()") {
			continue
		}
		control := report.Control{Action: Control, Status: report.Confirmed, Contract: access.Contract.Address.Hex(),
			Functions: []string{c.Via}, Evidence: c.Evidence}
		if c.Address == (common.Address{}) {
			in.add(control)
			continue
		}
		control.Mechanism, control.Via = c.Mechanism, c.Via
		in.add(control, c.Address)
	}
}

func (in *inspection) roles(access *detect.Access) {
	for _, role := range access.Roles {
		if role.Name == "" {
			role.Name = marketRoles[common.HexToHash(role.Hash)]
		}
		in.report.Roles = append(in.report.Roles, role)
		label := role.Name
		if label == "" {
			label = role.Hash
		}
		c := report.Control{Action: report.Action(UseRole + label), Status: role.Status, Contract: role.Contract,
			Functions: []string{role.Hash}, Reason: role.Reason, Evidence: role.Evidence}
		var members []common.Address
		for _, m := range role.Members {
			members = append(members, common.HexToAddress(m))
		}
		if len(members) > 0 {
			c.Mechanism, c.Via = report.ByRole, label
		}
		in.add(c, members...)
	}
}

func (in *inspection) upgrade(access *detect.Access) {
	p, contract := access.Contract.Proxy, access.Contract.Address
	u := report.Upgradeability{Status: p.Status, Pattern: p.Pattern, Reason: p.Reason, Evidence: p.Evidence}
	if p.Implementation != (common.Address{}) {
		u.Implementation = p.Implementation.Hex()
	}
	if p.Beacon != (common.Address{}) {
		u.Beacon = p.Beacon.Hex()
	}
	in.report.Upgradeability = u
	control := report.Control{Action: report.Upgrade, Status: p.Status, Contract: contract.Hex(), Reason: p.Reason, Evidence: p.Evidence}
	if p.Status != report.Confirmed {
		in.add(control)
		return
	}
	hold := func(address common.Address, via string) {
		c := control
		c.Mechanism, c.Via = report.ByAdmin, via
		in.add(c, address)
	}
	for _, account := range p.Keys {
		hold(account, detect.ByKey)
	}
	known := len(p.Keys) > 0 || p.Admin != (common.Address{})
	switch {
	case p.Admin != (common.Address{}):
		via := "proxy admin slot"
		if p.Pattern == detect.ERC3643Proxy {
			via = "implementation authority"
		}
		hold(p.Admin, via)
	case p.Beacon != (common.Address{}):
		access = detect.NewAccess(in.r, detect.Load(in.r, p.Beacon, "implementation()"))
		in.limit(access.Notes...)
	}
	for _, found := range access.ProbeUpgrade(p) {
		known = known || found.Status == report.Confirmed
		in.add(report.Control{Action: report.Upgrade, Status: found.Status, Contract: access.Contract.Address.Hex(), Functions: []string{found.Function.Signature},
			Mechanism: found.Mechanism, Via: found.Via, Reason: found.Reason, Evidence: found.Evidence}, found.Holders...)
	}
	if !known {
		in.limit("the code can be replaced, but it is not clear by whom")
	}
	if !slices.ContainsFunc(in.report.Controls, func(c report.Control) bool { return c.Action == report.Upgrade }) {
		control.Status, control.Reason = report.Undetermined, "the contract is a proxy, but who can upgrade it was not found"
		in.add(control)
	}
}
