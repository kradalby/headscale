// Pbtledger merges the ledgers a soak saved (HEADSCALE_PBT_LEDGER) and
// prints which states its properties met and never did: where a generator
// is to be built next. It fails where a ledger says something untrue: a
// value of a dimension that no case of the whole soak met, or a pair
// declared unreachable that one did. Pairs never met are printed, not
// failed: they are the work list.
package main

import (
	"fmt"
	"os"

	"github.com/juanfont/headscale/tools/pbtledger/ledger"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pbtledger DIR")
		os.Exit(2)
	}

	ls, err := ledger.Load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	bad := len(ls) == 0
	if bad {
		fmt.Println("no ledger was saved")
	}

	for _, l := range ls {
		r := l.Reach()
		bad = bad || len(r.Values) > 0 || len(r.Stale) > 0

		fmt.Printf(
			"%s: %d states over %d visits, pairs of values met %d of %d\n",
			l.Name,
			r.Cells,
			r.Visits,
			r.AllPairs-len(r.Pairs),
			r.AllPairs,
		)

		for _, v := range r.Values {
			fmt.Println("  never met:", v)
		}

		for _, p := range r.Stale {
			fmt.Println("  declared unreachable and met:", p)
		}

		for _, p := range r.Pairs {
			fmt.Println("  never met together:", p)
		}
	}

	if bad {
		os.Exit(1)
	}
}
