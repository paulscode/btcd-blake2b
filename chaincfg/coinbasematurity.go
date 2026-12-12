// Copyright (c) 2026 The btcd developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package chaincfg

import (
	"math"
	"time"
)

// The temporary coinbase maturity rules, as deployed by Bitcoin Knots for the BLAKE2b
// chain. Knots 29.4.2 raised the hundred block wait on newly mined coins to roughly forty
// five days (the long rule); Knots 29.4.3 kept that for the coinbases it covered and holds
// every coinbase from block 979919 on for 180 days (the rolling rule), until RDTS expires.
//
// The rules have two faces and they do not agree, which is the whole reason this file
// exists rather than a single larger constant:
//
//   - Consensus rejects a spend only while a rule is active. The long rule bites only for a
//     transaction included between its enforce height and its release height, and only for
//     a coinbase mined at or after its start height. The rolling rule bites on every spend
//     from its start height on, for a coinbase mined at or after that height. Where both
//     apply the deeper one wins, as Knots checks both. Everything else keeps the hundred
//     block rule. RequiredCoinbaseMaturityWithEnd answers this, given the end height below;
//     RequiredCoinbaseMaturity answers it for a branch that has not reached the RDTS expiry.
//
//   - Relay is blunter. An upgraded node requires CoinbaseMaturityLong depth of every
//     coinbase mined before the rolling rule's start height, whatever height it was mined
//     at and whatever the heights say, and it keeps doing so after the release height; a
//     coinbase from the rolling start height on needs CoinbaseMaturityRolling.
//     RelayCoinbaseMaturityAt answers this for a coinbase whose height is known, and
//     RelayCoinbaseMaturity gives the deepest of them for one whose height is not.
//
// So a coinbase mined well before the fork, with two hundred confirmations, is a valid
// spend that no upgraded node will relay. Anything choosing coins to spend wants the relay
// answer; only block validation wants the consensus one.
//
// The rolling rule ends with RDTS (Knots 29.5.1's CoinbaseMaturityLongUntilRdts), but it
// ends for newly mined coinbases only. A coinbase mined in a block whose parent's median
// time past is at or after RdtsExpiryTime (2027-09-01 00:00 UTC on mainnet) is back on the
// hundred block rule; every coinbase mined before that keeps its full rolling depth, before
// and after the expiry. Because median time past never falls along a branch, the
// covered coinbases are exactly those below one height, the end height, which depends on
// the branch: CoinbaseMaturityEndHeight finds it, and the ...WithEnd functions take it. The
// functions without an end height assume the expiry has not been reached, which is never
// shallower than the truth: right for a wallet that cannot look, wrong for block validation
// after the expiry, which must pass the end height.
//
// One difference from Knots remains: after a reorg, Knots evicts mempool spends that are
// premature again, and btcd's mempool has never re-checked coinbase maturity after a reorg.
// A reorg that takes the tip back below the expiry would leave spends of coinbases at or
// above the old end height in the pool. Block templates check them again against the new
// tip, so no invalid block is built; the pool just keeps what Knots would have dropped.
//
// Knots 29.5.1 names the rules differently: its CoinbaseMaturityHistorical* heights are the
// long rule here, and its CoinbaseMaturityLong* with CoinbaseMaturityLongUntilRdts is the
// rolling rule here.

// CoinbaseMaturityLongDeployed reports whether the long coinbase maturity rule is
// configured for this network. A Params built without the fields, which is every Params
// written before the rule existed, reports false and behaves exactly as it did.
func (p *Params) CoinbaseMaturityLongDeployed() bool {
	return p.CoinbaseMaturityLong > 0 &&
		p.CoinbaseMaturityLongReleaseHeight > 0
}

// CoinbaseMaturityLongActiveAt reports whether consensus enforces the long rule against a
// transaction included at the given height.
func (p *Params) CoinbaseMaturityLongActiveAt(height int32) bool {
	if !p.CoinbaseMaturityLongDeployed() {
		return false
	}

	return height >= p.CoinbaseMaturityLongEnforceHeight &&
		height < p.CoinbaseMaturityLongReleaseHeight
}

// CoinbaseMaturityRollingDeployed reports whether the rolling coinbase maturity rule is
// configured for this network.
func (p *Params) CoinbaseMaturityRollingDeployed() bool {
	return p.CoinbaseMaturityRolling > 0 &&
		p.CoinbaseMaturityRollingStartHeight > 0
}

// CoinbaseMaturityEndsAtRdtsExpiry reports whether the rolling rule stops covering newly
// mined coinbases at the RDTS expiry, which is Knots' CoinbaseMaturityLongUntilRdts. The
// rolling rule is Knots' until-RDTS rule, so this is true wherever that rule is deployed
// and an expiry is scheduled. Where it is false, no end height applies.
func (p *Params) CoinbaseMaturityEndsAtRdtsExpiry() bool {
	return p.CoinbaseMaturityRollingDeployed() && !p.RdtsExpiryTime.IsZero()
}

// CoinbaseMaturityEndHeight returns the first coinbase height the rolling rule no longer
// covers on the branch ending at tipHeight, or math.MaxInt32 when that branch has not
// reached the RDTS expiry or the rule does not end on this network. It is Knots'
// CoinbaseMaturityLongEndHeight.
//
// mtpAt(h) must return the median time past of the block at height h on the caller's
// branch: the median of the timestamps of that block and the ten before it, as
// CalcPastMedianTime gives (Knots' GetAncestor(h)->GetMedianTimePast()). Pass the branch
// the spend will be mined on: for a block, its parent; for the mempool or a wallet, the
// current tip, with the spend going into the next block.
//
// The end height is one above the first height whose median time past is at or after
// RdtsExpiryTime, since the block after it is the first whose parent has reached the
// expiry. The tip is looked up first and, while it is before the expiry, is the only
// lookup. After it, the first such height is found by binary search over heights zero to
// tipHeight, which relies on median time past never falling along a branch and costs at
// most about log2(tipHeight)+1 more lookups. Any error from mtpAt is returned as is.
func (p *Params) CoinbaseMaturityEndHeight(tipHeight int32,
	mtpAt func(height int32) (time.Time, error)) (int32, error) {

	if !p.CoinbaseMaturityEndsAtRdtsExpiry() || tipHeight < 0 {
		return math.MaxInt32, nil
	}

	tipMTP, err := mtpAt(tipHeight)
	if err != nil {
		return 0, err
	}
	if tipMTP.Before(p.RdtsExpiryTime) {
		return math.MaxInt32, nil
	}

	// The tip is at or after the expiry, so the answer lies in [0, tipHeight].
	low, high := int32(0), tipHeight
	for low < high {
		mid := low + (high-low)/2
		mtp, err := mtpAt(mid)
		if err != nil {
			return 0, err
		}
		if mtp.Before(p.RdtsExpiryTime) {
			low = mid + 1
		} else {
			high = mid
		}
	}

	return low + 1, nil
}

// RequiredCoinbaseMaturity returns the depth a coinbase mined at coinbaseHeight must have
// reached before a transaction included at spendHeight may spend it without breaking
// consensus, on a branch that has not reached the RDTS expiry. Block validation must use
// RequiredCoinbaseMaturityWithEnd.
func (p *Params) RequiredCoinbaseMaturity(coinbaseHeight, spendHeight int32) int32 {
	return p.RequiredCoinbaseMaturityWithEnd(
		coinbaseHeight, spendHeight, math.MaxInt32,
	)
}

// RequiredCoinbaseMaturityWithEnd is RequiredCoinbaseMaturity on a branch whose end height
// (CoinbaseMaturityEndHeight, from the spending block's parent) is endHeight: a coinbase
// mined at or above it is not covered by the rolling rule. math.MaxInt32 means the
// expiry has not been reached. endHeight is ignored where the rule does not end.
func (p *Params) RequiredCoinbaseMaturityWithEnd(coinbaseHeight, spendHeight,
	endHeight int32) int32 {

	if !p.CoinbaseMaturityEndsAtRdtsExpiry() {
		endHeight = math.MaxInt32
	}

	required := int32(p.CoinbaseMaturity)

	if p.CoinbaseMaturityLongActiveAt(spendHeight) &&
		coinbaseHeight >= p.CoinbaseMaturityLongStartHeight &&
		p.CoinbaseMaturityLong > required {

		required = p.CoinbaseMaturityLong
	}

	if p.CoinbaseMaturityRollingDeployed() &&
		spendHeight >= p.CoinbaseMaturityRollingStartHeight &&
		coinbaseHeight >= p.CoinbaseMaturityRollingStartHeight &&
		coinbaseHeight < endHeight &&
		p.CoinbaseMaturityRolling > required {

		required = p.CoinbaseMaturityRolling
	}

	return required
}

// RelayCoinbaseMaturityAt returns the depth a coinbase output mined at coinbaseHeight
// must have reached before an upgraded node will accept a spend of it into its mempool
// (Knots' CoinbaseMaturityPolicy).
//
// This is the number a wallet wants. It is at least as strict as consensus at every
// height, so a coin it clears cannot be refused by either. It assumes the RDTS expiry has
// not been reached, so it never answers shallower than relay does; a caller that can look
// up median times should use RelayCoinbaseMaturityWithEnd.
func (p *Params) RelayCoinbaseMaturityAt(coinbaseHeight int32) int32 {
	return p.RelayCoinbaseMaturityWithEnd(coinbaseHeight, math.MaxInt32)
}

// RelayCoinbaseMaturityWithEnd is RelayCoinbaseMaturityAt on a branch whose end height
// (CoinbaseMaturityEndHeight, from the current tip) is endHeight: a coinbase mined at or
// above it needs only CoinbaseMaturity, as in Knots' mempool. math.MaxInt32 means the
// expiry has not been reached. endHeight is ignored where the rule does not end.
func (p *Params) RelayCoinbaseMaturityWithEnd(coinbaseHeight, endHeight int32) int32 {
	if p.CoinbaseMaturityEndsAtRdtsExpiry() && coinbaseHeight >= endHeight {
		return int32(p.CoinbaseMaturity)
	}

	required := int32(p.CoinbaseMaturity)

	if p.CoinbaseMaturityRollingDeployed() &&
		coinbaseHeight >= p.CoinbaseMaturityRollingStartHeight {

		if p.CoinbaseMaturityRolling > required {
			required = p.CoinbaseMaturityRolling
		}
		return required
	}

	if p.CoinbaseMaturityLongDeployed() && p.CoinbaseMaturityLong > required {
		required = p.CoinbaseMaturityLong
	}

	return required
}

// RelayCoinbaseMaturity returns the deepest RelayCoinbaseMaturityAt answers for any
// coinbase, for a caller that does not know where the coinbase was mined (Knots'
// maxCoinbaseMaturity). It holds some coins longer than relay requires; a caller that knows
// the coinbase's height should ask RelayCoinbaseMaturityAt.
func (p *Params) RelayCoinbaseMaturity() int32 {
	required := int32(p.CoinbaseMaturity)
	if p.CoinbaseMaturityLongDeployed() && p.CoinbaseMaturityLong > required {
		required = p.CoinbaseMaturityLong
	}
	if p.CoinbaseMaturityRollingDeployed() &&
		p.CoinbaseMaturityRolling > required {

		required = p.CoinbaseMaturityRolling
	}

	return required
}
