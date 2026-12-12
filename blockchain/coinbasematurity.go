// Copyright (c) 2026 The btcd developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"math"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
)

// coinbaseMaturityEndHeight returns the first coinbase height the rolling coinbase
// maturity rule no longer covers on the branch ending at node, or math.MaxInt32 when that
// branch has not reached the RDTS expiry (Knots' CoinbaseMaturityLongEndHeight). A nil node
// has no branch and gets math.MaxInt32.
//
// It reads median times from the block index along node's own branch, never the best
// chain's, so it gives the right answer for a block on a side chain. Before the expiry it
// costs one median time calculation; after it, a binary search of about log2(height) more,
// each through the skip list.
func coinbaseMaturityEndHeight(params *chaincfg.Params, node *blockNode) int32 {
	if node == nil || !params.CoinbaseMaturityEndsAtRdtsExpiry() {
		return math.MaxInt32
	}

	// Every height asked for is in [0, node.height], so Ancestor cannot
	// return nil and the lookup cannot fail.
	end, _ := params.CoinbaseMaturityEndHeight(node.height,
		func(height int32) (time.Time, error) {
			return CalcPastMedianTime(node.Ancestor(height)), nil
		},
	)
	return end
}
