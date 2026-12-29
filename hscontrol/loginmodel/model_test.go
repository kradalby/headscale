package loginmodel

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCellsAreReachable: a history leads to every machine that is not listed
// as unreachable, and none to one that is; and the machine it leads to reads
// back as the cell.
func TestCellsAreReachable(t *testing.T) {
	reachable, unreachable := 0, map[string]int{}

	var last Cell

	for c := range Cells([]int{2, 2, 1, 0}) {
		if last.Nodes != nil && last.SameMachine(c) {
			continue
		}

		last = c

		ops, ids, err := c.Prepare(NewWorld(), 1)
		if why := c.Unreachable(); why != "" {
			unreachable[why]++

			require.Error(t, err, "%s: %v", c, ops)

			continue
		}

		require.NoError(t, err, "%s", c)
		require.Len(t, ids, len(c.Nodes))

		reachable++
	}

	t.Logf("%d machines reachable; unreachable: %v", reachable, unreachable)
}

// TestCellOf: the operations of a cell lead to the login situation it names.
func TestCellOf(t *testing.T) {
	n := 0

	for _, c := range slices.AppendSeq(slices.Collect(Cells(Depth)), AskOnExpiring()) {
		if c.Unreachable() != "" {
			continue
		}

		w := NewWorld()
		ops, ids, err := c.Prepare(w, 1)
		require.NoError(t, err)

		for _, op := range ops {
			w = op.Apply(w)[0]
		}

		ops = c.Login(w, 1, ids)
		for _, op := range ops[:len(ops)-1] {
			w = op.Apply(w)[0]
		}

		login, ok := ops[len(ops)-1].(Login)
		require.True(t, ok)

		want := c
		for i := range want.Nodes {
			if want.Nodes[i].Kind == Former {
				want.Nodes[i].Kind = OtherNotHeld
			}
		}

		require.Equal(t, want.String(), CellOf(w, login).String())

		n++
	}

	t.Logf("%d cells", n)
}

// TestBrowserLoginExpiredBeforeItsAnswer: an admin expires the node between the
// login and the client's follow-up. The client is told that it is in or, later,
// sent to another login.
func TestBrowserLoginExpiredBeforeItsAnswer(t *testing.T) {
	w := NewWorld()
	w = Login{Machine: 1, User: Alice, NodeKey: 1}.Apply(w)[0]

	again := Login{Machine: 1, User: Alice, NodeKey: 2, OldNodeKey: 1}
	in := Answer{Verdict: LoggedIn, Authorized: true, User: Alice}

	for _, o := range []Together{
		{A: again, B: Expire{Node: 1}},
		{A: Expire{Node: 1}, B: again},
	} {
		told := map[bool][]Answer{}

		for _, after := range o.Apply(w) {
			expired := after.byNodeKey(2).Expired()
			told[expired] = append(told[expired], after.Answers...)
		}

		require.Equal(t, []Answer{in, {Verdict: LogInAgain}}, told[true])
		require.Equal(t, []Answer{in, in}, told[false])
	}
}

// TestWhatItAskedForTellsWorldsApart: the next request is held to it, so a world that
// only lacks it is another one.
func TestWhatItAskedForTellsWorldsApart(t *testing.T) {
	r := &Run{seen: map[int]Seen{}}
	n := &Node{ID: 1, Asked: []string{"tag:b", "tag:a"}}

	got := Seen{Asked: []string{"tag:a", "tag:b"}}
	require.Empty(t, r.compareNode(NewWorld(), n, got, nil, moment{}))

	got.Asked = nil
	require.Len(t, r.compareNode(NewWorld(), n, got, nil, moment{}), 1)

	n.Asked = nil
	require.Empty(t, r.compareNode(NewWorld(), n, got, nil, moment{}))
}
