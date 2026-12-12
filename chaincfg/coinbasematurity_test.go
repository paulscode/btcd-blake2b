// Copyright (c) 2026 The btcd developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package chaincfg

import (
	"errors"
	"math"
	"sort"
	"testing"
	"time"
)

// TestCoinbaseMaturityLongNotDeployed checks that a Params without the fields behaves
// exactly as it did before the rule existed. Every Params built outside this package, and
// three of the five in it, are in that state.
func TestCoinbaseMaturityLongNotDeployed(t *testing.T) {
	for _, params := range []*Params{
		&RegressionNetParams, &TestNet3Params, &SimNetParams,
	} {
		t.Run(params.Name, func(t *testing.T) {
			if params.CoinbaseMaturityLongDeployed() {
				t.Fatalf("rule reported as deployed")
			}
			if got := params.RelayCoinbaseMaturity(); got != 100 {
				t.Errorf("relay maturity = %d, want 100", got)
			}
			// Including at the heights mainnet uses, to catch a
			// zero value being read as "starts at height zero".
			for _, height := range []int32{0, 1, 973440, 979920} {
				if params.CoinbaseMaturityLongActiveAt(height) {
					t.Errorf("active at height %d", height)
				}
				got := params.RequiredCoinbaseMaturity(height, height)
				if got != 100 {
					t.Errorf("required maturity at %d = %d, want 100",
						height, got)
				}
			}
		})
	}
}

// TestRequiredCoinbaseMaturityMainNet walks the consensus rule across every edge of the
// deployment on the network it actually matters on.
func TestRequiredCoinbaseMaturityMainNet(t *testing.T) {
	const (
		start   = 973440
		release = 979920
		long    = 6480
	)

	tests := []struct {
		name           string
		coinbaseHeight int32
		spendHeight    int32
		want           int32
	}{{
		name:           "coinbase before the start height keeps the old rule",
		coinbaseHeight: start - 1,
		spendHeight:    start + 1,
		want:           100,
	}, {
		name:           "coinbase at the start height is covered",
		coinbaseHeight: start,
		spendHeight:    start + 1,
		want:           long,
	}, {
		name:           "spend one block before the release height still bites",
		coinbaseHeight: start,
		spendHeight:    release - 1,
		want:           long,
	}, {
		name:           "the rule stops applying at the release height",
		coinbaseHeight: start,
		spendHeight:    release,
		want:           100,
	}, {
		name:           "and stays stopped after it",
		coinbaseHeight: start + 1000,
		spendHeight:    release + 1,
		want:           100,
	}}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := MainNetParams.RequiredCoinbaseMaturity(
				test.coinbaseHeight, test.spendHeight,
			)
			if got != test.want {
				t.Errorf("got %d, want %d", got, test.want)
			}
		})
	}
}

// TestMainNetReleaseHeightIsASingleCliff checks the property the release height is there
// to produce: every coinbase caught by the rule becomes spendable at the same height,
// however deep or shallow it was when the rule started applying.
func TestMainNetReleaseHeightIsASingleCliff(t *testing.T) {
	const release = 979920

	for _, coinbaseHeight := range []int32{973440, 975000, 979000, 979819} {
		spendable := func(spendHeight int32) bool {
			required := MainNetParams.RequiredCoinbaseMaturity(
				coinbaseHeight, spendHeight,
			)
			return spendHeight-coinbaseHeight >= required
		}

		if spendable(release - 1) {
			t.Errorf("coinbase %d spendable at %d, before the release height",
				coinbaseHeight, release-1)
		}
		if !spendable(release) {
			t.Errorf("coinbase %d not spendable at the release height %d",
				coinbaseHeight, release)
		}
	}

	// A coinbase mined so late that a hundred blocks carries it past the
	// release height is held by the ordinary rule, not by this one.
	const late = 979850
	if MainNetParams.RequiredCoinbaseMaturity(late, late+99) != 100 {
		t.Errorf("late coinbase not on the ordinary rule")
	}
}

// TestTestNet4LongRuleMatchesKnots pins testnet4's long rule to Knots 29.5.1, where the
// depth is derived from the schedule (release - start), as Knots'
// long_maturity_derived_from_schedule checks.
func TestTestNet4LongRuleMatchesKnots(t *testing.T) {
	p := &TestNet4Params
	if p.CoinbaseMaturityLongStartHeight != 151406 ||
		p.CoinbaseMaturityLongEnforceHeight != 151550 ||
		p.CoinbaseMaturityLongReleaseHeight != 154801 {

		t.Errorf("heights %d/%d/%d, want 151406/151550/154801",
			p.CoinbaseMaturityLongStartHeight,
			p.CoinbaseMaturityLongEnforceHeight,
			p.CoinbaseMaturityLongReleaseHeight)
	}
	if p.CoinbaseMaturityLong != p.CoinbaseMaturityLongReleaseHeight-p.CoinbaseMaturityLongStartHeight {
		t.Errorf("depth %d is not release - start", p.CoinbaseMaturityLong)
	}
	if p.CoinbaseMaturityLong != 3395 {
		t.Errorf("depth %d, want 3395", p.CoinbaseMaturityLong)
	}
	if !p.CoinbaseMaturityLongActiveAt(154800) || p.CoinbaseMaturityLongActiveAt(154801) {
		t.Errorf("long rule should end at 154801")
	}
}

// TestTestNet4GraceWindow covers the one case where the start and enforce heights differ,
// which is the case a model built only from the start and release heights gets wrong: a
// coinbase mined inside the rule's reach but spent before enforcement begins is spendable
// on the ordinary hundred blocks.
func TestTestNet4GraceWindow(t *testing.T) {
	const (
		start   = 151406
		enforce = 151550
		release = 154801
	)

	if got := TestNet4Params.RequiredCoinbaseMaturity(start, enforce-1); got != 100 {
		t.Errorf("inside the grace window: got %d, want 100", got)
	}
	if got := TestNet4Params.RequiredCoinbaseMaturity(start, enforce); got != 3395 {
		t.Errorf("at the enforce height: got %d, want 3395", got)
	}
	if got := TestNet4Params.RequiredCoinbaseMaturity(start, release); got != 100 {
		t.Errorf("at the release height: got %d, want 100", got)
	}
}

// TestRelayCoinbaseMaturityIsNeverWeakerThanConsensus is the property that lets a wallet
// ask one question instead of three: a coin the relay depth clears cannot be refused by
// consensus either, whether the wallet knows the coinbase's height or not.
func TestRelayCoinbaseMaturityIsNeverWeakerThanConsensus(t *testing.T) {
	for _, params := range []*Params{&MainNetParams, &TestNet4Params} {
		t.Run(params.Name, func(t *testing.T) {
			deepest := params.RelayCoinbaseMaturity()

			heights := []int32{1}
			for _, edge := range []int32{
				params.CoinbaseMaturityLongStartHeight,
				params.CoinbaseMaturityLongEnforceHeight,
				params.CoinbaseMaturityLongReleaseHeight,
				params.CoinbaseMaturityRollingStartHeight,
			} {
				if edge > 1 {
					heights = append(heights, edge-1, edge, edge+500)
				}
			}
			for _, coinbaseHeight := range heights {
				relay := params.RelayCoinbaseMaturityAt(coinbaseHeight)
				if relay > deepest {
					t.Fatalf("coinbase %d: relay depth %d above the "+
						"deepest %d", coinbaseHeight, relay, deepest)
				}
				for _, offset := range []int32{
					0, 1, 100, relay - 1, relay, relay + 1,
					deepest - 1, deepest,
				} {
					spendHeight := coinbaseHeight + offset
					consensus := params.RequiredCoinbaseMaturity(
						coinbaseHeight, spendHeight,
					)
					if relay < consensus {
						t.Fatalf("coinbase %d spent at %d: relay depth %d "+
							"below consensus depth %d", coinbaseHeight,
							spendHeight, relay, consensus)
					}
				}
			}
		})
	}
}

// TestRelayCoinbaseMaturityDoesNotExpire records that the relay rule keeps applying after
// the release height, and to coinbases mined long before the start height. This is not a
// side effect of the deployment window; it is what the upgraded nodes do, and it is why a
// wallet cannot compute spendability from the heights alone.
func TestRelayCoinbaseMaturityDoesNotExpire(t *testing.T) {
	// Mined well before the fork, buried far deeper than the old rule asked,
	// consensus-valid, and still not relayable.
	const coinbaseHeight = 900000
	relay := MainNetParams.RelayCoinbaseMaturityAt(coinbaseHeight)
	if relay != 6480 {
		t.Fatalf("relay maturity = %d, want 6480", relay)
	}
	spendHeight := int32(coinbaseHeight + 200)
	if MainNetParams.RequiredCoinbaseMaturity(coinbaseHeight, spendHeight) != 100 {
		t.Errorf("consensus should not cover a pre-fork coinbase")
	}
	if spendHeight-coinbaseHeight >= relay {
		t.Errorf("relay should still hold a pre-fork coinbase at 200 deep")
	}
}

// TestRollingCoinbaseMaturityMainNet walks the rolling rule of Knots 29.4.3 across its
// edges: 25920 blocks for a coinbase from block 979919, enforced from that height with no
// release, while coinbases before it keep the long rule's answers.
func TestRollingCoinbaseMaturityMainNet(t *testing.T) {
	const (
		rollingStart = 979919
		rolling      = 25920
		longStart    = 973440
		release      = 979920
		long         = 6480
	)

	consensus := []struct {
		name                        string
		coinbaseHeight, spendHeight int32
		want                        int32
	}{
		{"the block before the start keeps the long rule", rollingStart - 1, rollingStart, long},
		{"which still ends at its release height", rollingStart - 1, release, 100},
		{"a coinbase at the start is covered", rollingStart, rollingStart + 1, rolling},
		{"and still is one block short", rollingStart, rollingStart + rolling - 1, rolling},
		{"and long after any release height", rollingStart + 5000, rollingStart + 100000, rolling},
		{"a long-rule coinbase spent at the rolling start", longStart, rollingStart, long},
		{"a pre-fork coinbase is untouched", 900000, rollingStart + 10, 100},
	}
	for _, test := range consensus {
		got := MainNetParams.RequiredCoinbaseMaturity(test.coinbaseHeight, test.spendHeight)
		if got != test.want {
			t.Errorf("consensus, %s: got %d, want %d", test.name, got, test.want)
		}
	}

	relay := []struct {
		coinbaseHeight int32
		want           int32
	}{
		{1, long}, {961640, long}, {longStart, long}, {rollingStart - 1, long},
		{rollingStart, rolling}, {rollingStart + 1, rolling}, {1100000, rolling},
	}
	for _, test := range relay {
		got := MainNetParams.RelayCoinbaseMaturityAt(test.coinbaseHeight)
		if got != test.want {
			t.Errorf("relay at %d: got %d, want %d", test.coinbaseHeight, got, test.want)
		}
	}
	if got := MainNetParams.RelayCoinbaseMaturity(); got != rolling {
		t.Errorf("deepest relay depth = %d, want %d", got, rolling)
	}

	// The cliff that matters to a miner: a coinbase from the rolling start
	// height becomes spendable, for relay and consensus, exactly 25920 deep.
	spendable := func(spendHeight int32) bool {
		return spendHeight-rollingStart >= MainNetParams.RelayCoinbaseMaturityAt(rollingStart) &&
			spendHeight-rollingStart >= MainNetParams.RequiredCoinbaseMaturity(rollingStart, spendHeight)
	}
	if spendable(rollingStart + rolling - 1) {
		t.Errorf("spendable one block early")
	}
	if !spendable(rollingStart + rolling) {
		t.Errorf("not spendable at %d deep", rolling)
	}
}

// TestRollingCoinbaseMaturityOnlyOnMainNet checks that the networks Knots 29.4.3 left
// alone are left alone here too.
func TestRollingCoinbaseMaturityOnlyOnMainNet(t *testing.T) {
	for _, params := range []*Params{
		&TestNet4Params, &RegressionNetParams, &TestNet3Params, &SimNetParams,
	} {
		if params.CoinbaseMaturityRollingDeployed() {
			t.Errorf("%s: rolling rule deployed", params.Name)
		}
	}
	if got := TestNet4Params.RelayCoinbaseMaturityAt(200000); got != 3395 {
		t.Errorf("testnet4 relay = %d, want 3395", got)
	}
	if got := RegressionNetParams.RelayCoinbaseMaturity(); got != 100 {
		t.Errorf("regtest relay = %d, want 100", got)
	}
}

// TestRdtsExpiryTimes checks each network's RDTS expiry against Knots 29.5.1, and that the
// end of the rolling rule applies only where Knots sets CoinbaseMaturityLongUntilRdts.
func TestRdtsExpiryTimes(t *testing.T) {
	tests := []struct {
		params *Params
		expiry int64 // zero for none
		ends   bool
	}{
		{&MainNetParams, 1819756800, true},   // 2027-09-01 00:00:00 UTC
		{&TestNet4Params, 1806537600, false}, // 2027-04-01 00:00:00 UTC
		{&TestNet3Params, 0, false},
		{&SigNetParams, 0, false},
		{&RegressionNetParams, 0, false},
		{&SimNetParams, 0, false},
	}
	for _, test := range tests {
		got := test.params.RdtsExpiryTime
		switch {
		case test.expiry == 0 && !got.IsZero():
			t.Errorf("%s: expiry %v, want none", test.params.Name, got)
		case test.expiry != 0 && got.Unix() != test.expiry:
			t.Errorf("%s: expiry %d, want %d", test.params.Name,
				got.Unix(), test.expiry)
		}
		if ends := test.params.CoinbaseMaturityEndsAtRdtsExpiry(); ends != test.ends {
			t.Errorf("%s: ends at RDTS expiry = %v, want %v",
				test.params.Name, ends, test.ends)
		}
	}
}

// rdtsTestParams is Knots' rolling_maturity_mining_parent_mtp setup: a rolling rule of
// 25920 blocks ending at an RDTS expiry of time 1000. Knots passes the start height to
// CheckTxInputs directly; here it is a parameter, so coinbases from height 20 are covered.
func rdtsTestParams() *Params {
	return &Params{
		CoinbaseMaturity:                   100,
		CoinbaseMaturityRolling:            25920,
		CoinbaseMaturityRollingStartHeight: 20,
		RdtsExpiryTime:                     time.Unix(1000, 0),
	}
}

// testBranch is a chain of block timestamps that answers median time past by height the
// way CalcPastMedianTime does, and counts the lookups.
type testBranch struct {
	times   []int64
	lookups int
}

// knotsTestBranch returns Knots' 30 blocks with times 980+i, whose median time past
// reaches 1000 at block 25.
func knotsTestBranch() *testBranch {
	b := &testBranch{}
	for i := int64(0); i < 30; i++ {
		b.times = append(b.times, 980+i)
	}
	return b
}

func (b *testBranch) mtpAt(height int32) (time.Time, error) {
	b.lookups++
	if height < 0 || int(height) >= len(b.times) {
		return time.Time{}, errors.New("no block at that height")
	}
	first := int(height) - 10
	if first < 0 {
		first = 0
	}
	window := append([]int64(nil), b.times[first:height+1]...)
	sort.Slice(window, func(i, j int) bool { return window[i] < window[j] })
	return time.Unix(window[len(window)/2], 0), nil
}

// TestCoinbaseMaturityEndHeight mirrors the end height half of Knots'
// rolling_maturity_mining_parent_mtp: before the expiry, exactly at it, after it, and a
// branch whose tip has not reached it although the same height on another branch has.
func TestCoinbaseMaturityEndHeight(t *testing.T) {
	params := rdtsTestParams()
	branch := knotsTestBranch()

	for height, want := range map[int32]int64{24: 999, 25: 1000} {
		mtp, _ := branch.mtpAt(height)
		if mtp.Unix() != want {
			t.Fatalf("median time past at %d = %d, want %d", height,
				mtp.Unix(), want)
		}
	}

	tests := []struct {
		name string
		tip  int32
		want int32
	}{
		{"tip before the expiry", 24, math.MaxInt32},
		// Block 25 reaches the expiry, but its own coinbase was mined
		// with a parent before it, so it is still covered.
		{"tip exactly at the expiry", 25, 26},
		{"tip after the expiry", 29, 26},
	}
	for _, test := range tests {
		branch.lookups = 0
		got, err := params.CoinbaseMaturityEndHeight(test.tip, branch.mtpAt)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if got != test.want {
			t.Errorf("%s: end height %d, want %d", test.name, got, test.want)
		}
		if test.want == math.MaxInt32 && branch.lookups != 1 {
			t.Errorf("%s: %d lookups, want only the tip's", test.name,
				branch.lookups)
		}
	}

	// A reorg to a branch that has not expired: the same height stays covered.
	other := knotsTestBranch()
	other.times[20] = 999
	got, err := params.CoinbaseMaturityEndHeight(25, other.mtpAt)
	if err != nil {
		t.Fatal(err)
	}
	if got != math.MaxInt32 {
		t.Errorf("unexpired branch: end height %d, want none", got)
	}
}

// TestCoinbaseMaturityEndHeightSearch checks the search on a mainnet-sized chain, where
// the lookups must stay logarithmic, and at every possible position on a short one.
func TestCoinbaseMaturityEndHeightSearch(t *testing.T) {
	expiry := MainNetParams.RdtsExpiryTime
	for _, first := range []int32{0, 1, 979919, 1050000, 1099999, 1100000} {
		const tip = 1100000
		lookups := 0
		mtpAt := func(height int32) (time.Time, error) {
			lookups++
			if height < 0 || height > tip {
				t.Fatalf("lookup at %d, outside the branch", height)
			}
			if height < first {
				return expiry.Add(-time.Second), nil
			}
			return expiry, nil
		}
		got, err := MainNetParams.CoinbaseMaturityEndHeight(tip, mtpAt)
		if err != nil {
			t.Fatal(err)
		}
		if got != first+1 {
			t.Errorf("first expired height %d: end height %d, want %d",
				first, got, first+1)
		}
		// One for the tip, then ceil(log2(tip+1)).
		if lookups > 22 {
			t.Errorf("first expired height %d: %d lookups", first, lookups)
		}
	}

	params := rdtsTestParams()
	for tip := int32(0); tip < 40; tip++ {
		for first := int32(0); first <= tip+1; first++ {
			mtpAt := func(height int32) (time.Time, error) {
				if height < first {
					return time.Unix(999, 0), nil
				}
				return time.Unix(1000, 0), nil
			}
			want := first + 1
			if first > tip {
				want = math.MaxInt32
			}
			got, err := params.CoinbaseMaturityEndHeight(tip, mtpAt)
			if err != nil || got != want {
				t.Fatalf("tip %d, first expired %d: got %d (%v), "+
					"want %d", tip, first, got, err, want)
			}
		}
	}
}

// TestCoinbaseMaturityEndHeightNoLookup checks that a network where the rule does not end,
// or a chain with no tip, costs no lookup at all, and that a lookup error is returned.
func TestCoinbaseMaturityEndHeightNoLookup(t *testing.T) {
	fail := func(int32) (time.Time, error) {
		t.Fatalf("unexpected lookup")
		return time.Time{}, nil
	}
	for _, params := range []*Params{
		&TestNet4Params, &TestNet3Params, &RegressionNetParams, &SimNetParams,
	} {
		got, err := params.CoinbaseMaturityEndHeight(2000000, fail)
		if err != nil || got != math.MaxInt32 {
			t.Errorf("%s: got %d, %v", params.Name, got, err)
		}
	}
	got, err := MainNetParams.CoinbaseMaturityEndHeight(-1, fail)
	if err != nil || got != math.MaxInt32 {
		t.Errorf("no tip: got %d, %v", got, err)
	}

	errLookup := errors.New("lookup failed")
	failing := func(int32) (time.Time, error) { return time.Time{}, errLookup }
	if _, err := MainNetParams.CoinbaseMaturityEndHeight(5, failing); err != errLookup {
		t.Errorf("tip lookup error: got %v", err)
	}
	failSearch := func(height int32) (time.Time, error) {
		if height == 5 {
			return MainNetParams.RdtsExpiryTime, nil
		}
		return time.Time{}, errLookup
	}
	if _, err := MainNetParams.CoinbaseMaturityEndHeight(5, failSearch); err != errLookup {
		t.Errorf("search lookup error: got %v", err)
	}
}

// TestCoinbaseMaturityWithEndKnotsCase mirrors the depth half of Knots'
// rolling_maturity_mining_parent_mtp, with the end height of 26 found above: a coinbase
// from block 25 needs the rolling depth, one from block 26 the hundred blocks, and one from
// before the start height the hundred blocks.
func TestCoinbaseMaturityWithEndKnotsCase(t *testing.T) {
	params := rdtsTestParams()
	const end = 26

	spendable := func(coinbaseHeight, spendHeight int32) bool {
		return spendHeight-coinbaseHeight >= params.RequiredCoinbaseMaturityWithEnd(
			coinbaseHeight, spendHeight, end,
		)
	}
	tests := []struct {
		coinbaseHeight, spendHeight int32
		want                        bool
	}{
		{25, 25 + 25919, false},
		{25, 25 + 25920, true},
		{26, 26 + 99, false},
		{26, 26 + 100, true},
		{25, 25 + 100, false},
		{19, 19 + 100, true}, // before the start height
		{19, 19 + 99, false},
	}
	for _, test := range tests {
		if got := spendable(test.coinbaseHeight, test.spendHeight); got != test.want {
			t.Errorf("coinbase %d spent at %d: spendable %v, want %v",
				test.coinbaseHeight, test.spendHeight, got, test.want)
		}
	}

	for coinbaseHeight, want := range map[int32]int32{
		19: 100, 20: 25920, 25: 25920, 26: 100, 1000: 100,
	} {
		if got := params.RelayCoinbaseMaturityWithEnd(coinbaseHeight, end); got != want {
			t.Errorf("relay at %d: got %d, want %d", coinbaseHeight, got, want)
		}
	}
	if got := params.RelayCoinbaseMaturityWithEnd(26, math.MaxInt32); got != 25920 {
		t.Errorf("relay with no end: got %d, want 25920", got)
	}
}

// TestCoinbaseMaturityMainNetAcrossTheEnd is Knots' mainnet_later_activation_preserves_history
// table, which must still hold with an end height, plus the depths on each side of one.
func TestCoinbaseMaturityMainNetAcrossTheEnd(t *testing.T) {
	p := &MainNetParams

	history := []struct {
		coinbaseHeight, spendHeight int32
		want                        bool
	}{
		{973439, 973539, true},
		{973440, 973540, false},
		{973440, 979918, false},
		{973440, 979919, false},
		{973440, 979920, true},
		{979820, 979920, true},
		{979918, 979918 + 99, false},
		{979918, 979918 + 100, true},
		{979919, 979919 + 100, false},
		{979919, 979919 + 25919, false},
		{979919, 979919 + 25920, true},
		{979920, 979920 + 25919, false},
		{979920, 979920 + 25920, true},
	}
	// Any end height past the coinbases in the table leaves it unchanged.
	for _, end := range []int32{math.MaxInt32, 1100000, 979921} {
		for _, test := range history {
			required := p.RequiredCoinbaseMaturityWithEnd(
				test.coinbaseHeight, test.spendHeight, end,
			)
			got := test.spendHeight-test.coinbaseHeight >= required
			if got != test.want {
				t.Errorf("end %d, coinbase %d spent at %d: spendable %v, "+
					"want %v", end, test.coinbaseHeight,
					test.spendHeight, got, test.want)
			}
		}
	}

	const end = 1100001
	depths := []struct {
		name           string
		coinbaseHeight int32
		consensus      int32 // spent long after the end
		relay          int32
	}{
		{"pre-fork coinbase", 900000, 100, 6480},
		{"long rule coinbase", 979918, 100, 6480},
		{"first rolling coinbase", 979919, 25920, 25920},
		{"last covered coinbase", end - 1, 25920, 25920},
		{"first coinbase past the expiry", end, 100, 100},
		{"later coinbase", end + 5000, 100, 100},
	}
	for _, test := range depths {
		consensus := p.RequiredCoinbaseMaturityWithEnd(
			test.coinbaseHeight, end+100000, end,
		)
		if consensus != test.consensus {
			t.Errorf("%s: consensus %d, want %d", test.name, consensus,
				test.consensus)
		}
		relay := p.RelayCoinbaseMaturityWithEnd(test.coinbaseHeight, end)
		if relay != test.relay {
			t.Errorf("%s: relay %d, want %d", test.name, relay, test.relay)
		}
		if relay < consensus {
			t.Errorf("%s: relay below consensus", test.name)
		}
		// Without the end height, nothing is ever shallower.
		if p.RelayCoinbaseMaturityAt(test.coinbaseHeight) < relay {
			t.Errorf("%s: no-end relay depth shallower", test.name)
		}
		if p.RequiredCoinbaseMaturity(test.coinbaseHeight, end+100000) < consensus {
			t.Errorf("%s: no-end consensus depth shallower", test.name)
		}
	}

	// The ...At and plain functions are the end-height functions with no end.
	for _, h := range []int32{1, 973440, 979918, 979919, 2000000} {
		if p.RelayCoinbaseMaturityAt(h) != p.RelayCoinbaseMaturityWithEnd(h, math.MaxInt32) {
			t.Errorf("relay at %d differs with no end", h)
		}
		if p.RequiredCoinbaseMaturity(h, h+1) != p.RequiredCoinbaseMaturityWithEnd(h, h+1, math.MaxInt32) {
			t.Errorf("consensus at %d differs with no end", h)
		}
	}
}

// TestCoinbaseMaturityEndIgnoredWithoutTheRule checks that an end height changes nothing
// on a network where the rule does not end, including testnet4, whose RDTS expiry is
// scheduled but whose long rule Knots does not tie to it.
func TestCoinbaseMaturityEndIgnoredWithoutTheRule(t *testing.T) {
	for _, params := range []*Params{&TestNet4Params, &RegressionNetParams} {
		for _, h := range []int32{1, 151406, 151550, 200000} {
			if params.RelayCoinbaseMaturityWithEnd(h, 0) != params.RelayCoinbaseMaturityAt(h) {
				t.Errorf("%s: relay at %d changed by an end height",
					params.Name, h)
			}
			if params.RequiredCoinbaseMaturityWithEnd(h, 151551, 0) !=
				params.RequiredCoinbaseMaturity(h, 151551) {

				t.Errorf("%s: consensus at %d changed by an end height",
					params.Name, h)
			}
		}
	}
}
