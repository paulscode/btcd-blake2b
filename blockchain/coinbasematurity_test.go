// Copyright (c) 2026 The btcd developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/blockchain/internal/testhelper"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"
)

// rdtsKnotsParams is the setup of Knots' rolling_maturity_mining_parent_mtp: a rolling
// rule of 25920 blocks ending at an RDTS expiry of time 1000, here covering coinbases
// from height 20.
func rdtsKnotsParams() *chaincfg.Params {
	return &chaincfg.Params{
		CoinbaseMaturity:                   100,
		CoinbaseMaturityRolling:            25920,
		CoinbaseMaturityRollingStartHeight: 20,
		RdtsExpiryTime:                     time.Unix(1000, 0),
	}
}

// TestCoinbaseMaturityEndHeightBlockIndex checks the end height read from the block
// index on Knots' 30 blocks with times 980+i, and on a side branch that has not reached
// the expiry at the same height.
func TestCoinbaseMaturityEndHeightBlockIndex(t *testing.T) {
	params := rdtsKnotsParams()

	nodes := []*blockNode{newBlockNode(&wire.BlockHeader{
		Timestamp: time.Unix(980, 0),
	}, nil)}
	for i := int64(1); i < 30; i++ {
		nodes = append(nodes, newFakeNode(nodes[i-1], 1, 0,
			time.Unix(980+i, 0)))
	}

	// The side branch forks after block 19 and differs only in block 20's time.
	side := append([]*blockNode(nil), nodes[:20]...)
	for i := int64(20); i < 30; i++ {
		ts := time.Unix(980+i, 0)
		if i == 20 {
			ts = time.Unix(999, 0)
		}
		side = append(side, newFakeNode(side[i-1], 1, 0, ts))
	}

	tests := []struct {
		name string
		node *blockNode
		want int32
	}{
		{"no tip", nil, math.MaxInt32},
		{"before the expiry", nodes[24], math.MaxInt32},
		{"exactly at the expiry", nodes[25], 26},
		{"after the expiry", nodes[29], 26},
		{"side branch not expired", side[25], math.MaxInt32},
		{"side branch later", side[26], 27},
	}
	for _, test := range tests {
		got := coinbaseMaturityEndHeight(params, test.node)
		if got != test.want {
			t.Errorf("%s: got %d, want %d", test.name, got, test.want)
		}
	}

	if got := coinbaseMaturityEndHeight(&chaincfg.RegressionNetParams,
		nodes[29]); got != math.MaxInt32 {

		t.Errorf("regtest: got %d, want none", got)
	}
}

// TestCheckTransactionInputsCoinbaseEnd mirrors the input checks of Knots'
// rolling_maturity_mining_parent_mtp: with an end height of 26, a coinbase from block 25
// needs the rolling depth, one from block 26 a hundred blocks, and a transaction spending
// both needs both.
func TestCheckTransactionInputsCoinbaseEnd(t *testing.T) {
	params := rdtsKnotsParams()
	const end = 26

	view := NewUtxoViewpoint()
	outs := make(map[int32]wire.OutPoint)
	for _, height := range []int32{19, 25, 26} {
		cb := testhelper.CreateCoinbaseTx(height, 50*1e8)
		view.AddTxOuts(btcutil.NewTx(cb), height)
		outs[height] = wire.OutPoint{Hash: cb.TxHash()}
	}
	spend := func(heights ...int32) *btcutil.Tx {
		tx := wire.NewMsgTx(1)
		for _, h := range heights {
			tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outs[h]})
		}
		tx.AddTxOut(wire.NewTxOut(1, testhelper.OpTrueScript))
		return btcutil.NewTx(tx)
	}

	tests := []struct {
		name        string
		tx          *btcutil.Tx
		spendHeight int32
		endHeight   int32
		ok          bool
	}{
		{"both, one short of the rolling depth", spend(25, 26), 25 + 25919, end, false},
		{"both, at the rolling depth", spend(25, 26), 25 + 25920, end, true},
		{"past the end, one short of 100", spend(26), 26 + 99, end, false},
		{"past the end, at 100", spend(26), 26 + 100, end, true},
		{"covered, at 100", spend(25), 25 + 100, end, false},
		{"before the start height, at 100", spend(19), 19 + 100, end, true},
		{"past the end, but no end known", spend(26), 26 + 100, math.MaxInt32, false},
	}
	for _, test := range tests {
		_, err := CheckTransactionInputsWithEnd(test.tx, test.spendHeight,
			test.endHeight, view, params)
		if test.ok && err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
		if !test.ok && !isRuleError(err, ErrImmatureSpend) {
			t.Errorf("%s: got %v, want an immature spend", test.name, err)
		}
	}

	// CheckTransactionInputs is the same check with no end height.
	_, err := CheckTransactionInputs(spend(26), 26+100, view, params)
	if !isRuleError(err, ErrImmatureSpend) {
		t.Errorf("no end height: got %v, want an immature spend", err)
	}
}

// isRuleError reports whether err is a RuleError with the given code.
func isRuleError(err error, code ErrorCode) bool {
	var rerr RuleError
	return errors.As(err, &rerr) && rerr.ErrorCode == code
}

// TestCoinbaseMaturityRdtsExpiryBlocks runs the rule through ProcessBlock: the best
// state carries the end height, a block spending a coinbase is checked against the end
// height of its own branch, and a branch that has not reached the expiry keeps holding a
// coinbase that the expired branch has released.
func TestCoinbaseMaturityRdtsExpiryBlocks(t *testing.T) {
	params := chaincfg.RegressionNetParams
	params.CoinbaseMaturityRolling = 150
	params.CoinbaseMaturityRollingStartHeight = 5
	chain, teardown, err := chainSetup("rdtsexpiryblocks", &params)
	if err != nil {
		t.Fatal(err)
	}
	defer teardown()

	genesis := btcutil.NewBlock(params.GenesisBlock)
	genesis.SetHeight(0)

	blocks := []*btcutil.Block{genesis}
	coinbases := []*testhelper.SpendableOut{nil}
	extend := func(spends ...*testhelper.SpendableOut) {
		t.Helper()
		block, outs, err := addBlock(chain, blocks[len(blocks)-1], spends)
		if err != nil {
			t.Fatalf("block %d: %v", len(blocks), err)
		}
		blocks = append(blocks, block)
		coinbases = append(coinbases, outs[0])
	}
	reject := func(spends ...*testhelper.SpendableOut) {
		t.Helper()
		block, _, err := newBlock(chain, blocks[len(blocks)-1], spends)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = chain.ProcessBlock(block, BFNone)
		if !isRuleError(err, ErrImmatureSpend) {
			t.Fatalf("block %d: got %v, want an immature spend",
				len(blocks), err)
		}
	}
	end := func() int32 { return chain.BestSnapshot().CoinbaseMaturityEndHeight }

	// Block 1 is stamped with the current time and each block after it
	// one second later, so from height 11 the median time past of block h
	// is block 1's time plus h-6 seconds. Schedule the expiry so that
	// block 200 is the first to reach it: block 201 is then the first
	// whose parent has, and the end height is 201.
	extend()
	t1 := blocks[1].MsgBlock().Header.Timestamp
	chain.chainParams.RdtsExpiryTime = t1.Add(194 * time.Second)

	for len(blocks) < 200 {
		extend()
	}
	if got := end(); got != math.MaxInt32 {
		t.Fatalf("tip 199: end height %d, want none", got)
	}
	extend()
	if got := end(); got != 201 {
		t.Fatalf("tip 200: end height %d, want 201", got)
	}
	for len(blocks) < 300 {
		extend()
	}
	if got := end(); got != 201 {
		t.Fatalf("tip 299: end height %d, want 201", got)
	}

	// Block 300: the first coinbase past the expiry is one block short of
	// a hundred.
	reject(coinbases[201])
	extend()

	// Block 301: it is a hundred deep and spendable, while the last covered
	// coinbase, 101 deep, is not.
	reject(coinbases[200])
	extend(coinbases[201])
	mainTip := blocks[301]

	// A branch from block 150 that keeps its median time past below the
	// expiry. On it the coinbase from block 201 is covered, so a spend of it
	// a hundred deep makes the branch invalid when it overtakes the best
	// chain, even though the same spend is in the best chain.
	branch := append([]*btcutil.Block(nil), blocks[:151]...)
	branchCoinbases := append([]*testhelper.SpendableOut(nil), coinbases[:151]...)
	for len(branch) < 303 {
		var spends []*testhelper.SpendableOut
		if len(branch) == 301 {
			spends = append(spends, branchCoinbases[201])
		}
		prev := branch[len(branch)-1]
		prevNode := chain.index.LookupNode(prev.Hash())
		if prevNode == nil {
			t.Fatalf("branch block %d not indexed", len(branch)-1)
		}
		ts := CalcPastMedianTime(prevNode).Add(time.Second)
		block, outs, err := newBlockWithTime(chain, prev, spends, ts)
		if err != nil {
			t.Fatal(err)
		}
		if len(branch) == 300 {
			got := coinbaseMaturityEndHeight(chain.chainParams, prevNode)
			if got != math.MaxInt32 {
				t.Fatalf("branch has reached the expiry: end height %d",
					got)
			}
		}
		_, _, err = chain.ProcessBlock(block, BFNone)
		if len(branch) < 302 && err != nil {
			t.Fatalf("branch block %d: %v", len(branch), err)
		}
		if len(branch) == 302 && !isRuleError(err, ErrImmatureSpend) {
			t.Fatalf("branch block 302: got %v, want an immature spend",
				err)
		}
		branch = append(branch, block)
		branchCoinbases = append(branchCoinbases, outs[0])
	}
	if got := chain.BestSnapshot().Hash; got != *mainTip.Hash() {
		t.Fatalf("best chain moved to %v", got)
	}

	// Back on the best chain, the last covered coinbase needs the full
	// rolling depth.
	for len(blocks) < 349 {
		extend()
	}
	reject(coinbases[200]) // block 349, 149 deep
	extend()
	extend(coinbases[200]) // block 350, 150 deep
}
