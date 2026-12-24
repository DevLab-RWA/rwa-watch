package rules

import (
	"errors"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
)

func isRange(err error) bool { return errors.Is(err, collect.ErrTooManyLogs) }

// shorter is the next round number below n: nodes limit ranges to 10000, 5000, 2000 and so on
func shorter(n uint64) uint64 {
	unit := uint64(1)
	for unit*10 < n {
		unit *= 10
	}
	switch {
	case n > 5*unit:
		return 5 * unit
	case n > 2*unit:
		return 2 * unit
	}
	return unit
}
