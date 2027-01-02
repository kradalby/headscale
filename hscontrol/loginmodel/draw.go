package loginmodel

import (
	"maps"
	"slices"

	"pgregory.net/rapid"
)

// The machines of a random history. Few, so that nodes gather on one.
var drawMachines = []int{1, 1, 1, 2}

// DrawOp draws what happens next in w.
func DrawOp(t *rapid.T, w *World) Op {
	draws := []func(*rapid.T, *World) Op{
		drawLogin, drawLogin, drawLogin, drawLogin, drawLogin, drawLogin,
		drawTogether, drawTogether,
		drawMint, drawMint,
		drawSetOwners,
		drawSetApproval,
		drawSetGroup,
		drawRename,
		drawReload,
	}

	if len(w.Keys) > 0 {
		draws = append(draws, drawEndKey)
	}

	if len(w.Nodes) > 0 {
		draws = append(
			draws,
			drawAskTags,
			drawAskTags,
			drawRetag,
			drawRetag,
			drawExpire,
			drawNoExpiry,
			drawApprove,
			drawSetRoutes,
			drawDelete,
			drawLogout,
		)
	}

	return rapid.SampledFrom(append(draws, drawsOfLinks(w)...)).Draw(t, "op")(t, w)
}

// drawsOfLinks are the steps to an open login that expiry off finishes: each alone seldom
// is of the node that the one before was of.
func drawsOfLinks(w *World) []func(*rapid.T, *World) Op {
	var draws []func(*rapid.T, *World) Op

	for _, id := range slices.Sorted(maps.Keys(w.Nodes)) {
		n := w.Nodes[id]

		switch named := slices.ContainsFunc(w.Links, func(l Link) bool {
			return l.Machine == n.Machine && l.OldNodeKey == n.NodeKey
		}); {
		case n.Tagged():
		case !named:
			draws = append(draws, func(t *rapid.T, w *World) Op {
				l := Login{
					Machine: n.Machine, User: rapid.SampledFrom(Users).Draw(t, "user"),
					NodeKey: w.FreshNodeKey(), OldNodeKey: n.NodeKey, Tags: drawTags(t),
				}

				// Refused for who opens it, and granted to the user of the node.
				own := slices.DeleteFunc(slices.Clone(Tags), func(tag string) bool {
					tags := []string{tag}

					return w.givesFor(l.User, nil, tags) || !w.givesFor(n.User, nil, tags)
				})
				if len(own) > 0 && rapid.Bool().Draw(t, "tags of the node's user") {
					l.Tags = []string{rapid.SampledFrom(own).Draw(t, "tag")}
				}

				return l
			})
		case !n.Expired():
			draws = append(draws, func(*rapid.T, *World) Op {
				return Expire{Node: id, Enforce: true}
			})
		default:
			draws = append(draws, func(*rapid.T, *World) Op {
				return SetNoExpiry{Node: id, Off: true}
			})
		}
	}

	return draws
}

func drawNode(t *rapid.T, w *World) int {
	return rapid.SampledFrom(slices.Sorted(maps.Keys(w.Nodes))).Draw(t, "node")
}

func drawTags(t *rapid.T) []string {
	return sorted(rapid.SliceOfN(rapid.SampledFrom(Tags), 1, 3).Draw(t, "tags"))
}

// drawAsk are tags that a client asks for whose key or device holds held: all of these,
// some that they own, both, or any.
func drawAsk(t *rapid.T, w *World, held []string) []string {
	var owned []string

	for _, tag := range Tags {
		if w.namesTag(held, tag) {
			owned = append(owned, tag)
		}
	}

	some := func(tags []string, label string) []string {
		return slices.DeleteFunc(
			slices.Clone(tags),
			func(string) bool { return rapid.Bool().Draw(t, label) },
		)
	}

	kind := rapid.IntRange(0, 4).Draw(t, "asks for")

	asked := held

	switch kind {
	case 0, 1:
	case 2:
		asked = some(owned, "without this owned one")
	case 3:
		asked = slices.Concat(
			some(held, "without this held one"),
			some(owned, "without this owned one"),
		)
	default:
		asked = nil
	}

	if len(asked) == 0 {
		return drawTags(t)
	}

	return sorted(asked)
}

// drawNodeKey is a node key some client had, one a node of any machine still
// has among them; 0 when there was none.
func drawNodeKey(t *rapid.T, w *World) int {
	if len(w.Nodes) > 0 && rapid.Bool().Draw(t, "current") {
		return w.Nodes[drawNode(t, w)].NodeKey
	}

	return rapid.IntRange(0, w.lastNodeKey).Draw(t, "node key")
}

func drawLogin(t *rapid.T, w *World) Op { return drawOneLogin(t, w) }

func drawOneLogin(t *rapid.T, w *World) Login {
	l := Login{Machine: rapid.SampledFrom(drawMachines).Draw(t, "machine")}

	if len(w.Keys) == 0 || rapid.IntRange(0, 3).Draw(t, "browser") == 0 {
		l.User = rapid.SampledFrom(Users).Draw(t, "user")
	} else {
		l.Key = rapid.SampledFrom(slices.Sorted(maps.Keys(w.Keys))).Draw(t, "key")
	}

	if rapid.IntRange(0, 2).Draw(t, "rotated") > 0 {
		l.NodeKey = w.FreshNodeKey()
	} else if l.NodeKey = drawNodeKey(t, w); l.NodeKey == 0 {
		l.NodeKey = w.FreshNodeKey()
	}

	if rapid.Bool().Draw(t, "replaces") {
		l.OldNodeKey = drawNodeKey(t, w)
	}

	var held []string
	if k := w.Keys[l.Key]; k != nil {
		held = k.Tags
	}

	often := 3
	if len(held) > 1 {
		often = 1 // these may ask for what is not theirs to give
	}

	if rapid.IntRange(0, often).Draw(t, "advertises") == 0 {
		l.Tags = drawAsk(t, w, held)
	}

	return l
}

// drawTogether is a login beside anything else that can happen to its machine
// at the same time.
func drawTogether(t *rapid.T, w *World) Op {
	a := drawOneLogin(t, w)

	draws := []func(*rapid.T, *World) Op{drawSetOwners, drawSetGroup, drawApproveAny}
	if len(w.Keys) > 0 {
		draws = append(draws, drawEndKey)
	}

	nodes := w.Machine(a.Machine)
	if len(nodes) == 0 || rapid.Bool().Draw(t, "two logins") {
		b := drawOneLogin(t, w)
		b.Machine = a.Machine

		// A browser login that waits while another login takes its node key
		// makes a second node with that key when it is approved. Nothing
		// recorded says what Tailscale does.
		if b.NodeKey == a.NodeKey && (a.Key == 0 || b.Key == 0) {
			b.NodeKey = w.FreshNodeKey()
		}

		return Together{A: a, B: b}
	}

	// One of the nodes the login may be about to take.
	id := rapid.SampledFrom(nodes).Draw(t, "node").ID

	draws = append(
		draws,
		func(t *rapid.T, _ *World) Op { return Retag{Node: id, Tags: drawTags(t)} },
		func(t *rapid.T, w *World) Op { return drawAskTagsOf(t, w, w.Nodes[id]) },
		func(*rapid.T, *World) Op { return Delete{Node: id} },
		func(*rapid.T, *World) Op { return Expire{Node: id, Enforce: true} },
		func(_ *rapid.T, w *World) Op {
			return Logout{Machine: a.Machine, NodeKey: w.Nodes[id].NodeKey}
		},
		func(t *rapid.T, _ *World) Op {
			return Approve{Node: id, Approved: rapid.Bool().Draw(t, "approved")}
		},
	)

	return Together{A: a, B: rapid.SampledFrom(draws).Draw(t, "beside")(t, w)}
}

func drawApproveAny(t *rapid.T, w *World) Op {
	if len(w.Nodes) == 0 {
		return drawSetApproval(t, w)
	}

	return drawApprove(t, w)
}

func drawSetGroup(t *rapid.T, _ *World) Op {
	return SetGroup{Members: rapid.SampledFrom([][]Who{
		{Alice}, {Bob}, {Alice, Bob}, {},
	}).Draw(t, "members")}
}

func drawRename(t *rapid.T, w *World) Op {
	user := rapid.SampledFrom(Users).Draw(t, "user")

	return Rename{User: user, Back: w.Renamed[user]}
}

func drawReload(*rapid.T, *World) Op { return Reload{} }

func drawSetRoutes(t *rapid.T, w *World) Op {
	return SetRoutes{
		Node:   drawNode(t, w),
		Routes: rapid.SampledFrom([][]int{nil, {1}, {1, 2}}).Draw(t, "routes"),
	}
}

func drawMint(t *rapid.T, w *World) Op {
	k := Key{
		ID: w.lastKey + 1,
		Maker: rapid.SampledFrom([]Who{Alice, Alice, Bob, Bob, OAuth, Operator}).
			Draw(t, "maker"),
		Reusable:    rapid.Bool().Draw(t, "reusable"),
		Ephemeral:   rapid.Bool().Draw(t, "ephemeral"),
		Preapproved: rapid.IntRange(0, 3).Draw(t, "preapproved") == 0,
	}

	// Only a user's key can go without tags.
	user := k.Maker == Alice || k.Maker == Bob
	if !user || rapid.Bool().Draw(t, "tagged") {
		k.Tags = drawTags(t)
	}

	k.Legacy = user && rapid.Bool().Draw(t, "legacy")

	return Mint{Key: k}
}

func drawEndKey(t *rapid.T, w *World) Op {
	return EndKey{
		Key:    rapid.SampledFrom(slices.Sorted(maps.Keys(w.Keys))).Draw(t, "key"),
		Revoke: rapid.Bool().Draw(t, "revoke"),
	}
}

func drawRetag(t *rapid.T, w *World) Op {
	return Retag{Node: drawNode(t, w), Tags: drawTags(t)}
}

func drawAskTags(
	t *rapid.T,
	w *World,
) Op {
	return drawAskTagsOf(t, w, w.Nodes[drawNode(t, w)])
}

func drawAskTagsOf(t *rapid.T, w *World, n *Node) Op {
	o := AskTags{NodeKey: n.NodeKey, Tags: drawAsk(t, w, n.Tags)}
	if slices.Equal(o.Tags, n.Asked) {
		o.Tags = nil
	}

	return o
}

func drawExpire(t *rapid.T, w *World) Op {
	return Expire{Node: drawNode(t, w), Enforce: rapid.Bool().Draw(t, "enforce")}
}

func drawSetApproval(t *rapid.T, _ *World) Op {
	return SetApproval{On: rapid.Bool().Draw(t, "on")}
}

func drawApprove(t *rapid.T, w *World) Op {
	return Approve{
		Node:     drawNode(t, w),
		Approved: rapid.IntRange(0, 3).Draw(t, "approved") > 0,
	}
}

func drawNoExpiry(t *rapid.T, w *World) Op {
	return SetNoExpiry{Node: drawNode(t, w), Off: rapid.Bool().Draw(t, "off")}
}

func drawDelete(t *rapid.T, w *World) Op { return Delete{Node: drawNode(t, w)} }

func drawLogout(t *rapid.T, w *World) Op {
	return Logout{
		Machine: rapid.SampledFrom(drawMachines).Draw(t, "machine"),
		NodeKey: drawNodeKey(t, w),
	}
}

func drawSetOwners(t *rapid.T, _ *World) Op {
	// Tags that own another stay, and in an order, so that no tag owns itself.
	tag := rapid.SampledFrom(Tags).Draw(t, "tag")
	owners := []string{string(Alice), string(Bob), GroupAlice, memberOwners, taggedOwners}

	if tag != TagAlice {
		owners = append(owners, TagAlice)
	}

	if tag != TagAlice && tag != TagBoth {
		owners = append(owners, TagBoth)

		if rapid.IntRange(0, 4).Draw(t, "undefine") == 0 {
			return SetOwners{Tag: tag, Undefine: true}
		}
	}

	return SetOwners{
		Tag: tag,
		Owners: rapid.SliceOfNDistinct(rapid.SampledFrom(owners), 0, 2, rapid.ID[string]).
			Draw(t, "owners"),
	}
}
