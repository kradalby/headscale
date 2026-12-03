package mapper

import (
	"reflect"
	"sync"
	"time"

	"tailscale.com/tailcfg"
)

// frameCache lets sessions that send the same update share one response
// and one encoding of it. Under endpoint churn every viewer of a node is
// sent the same single patch at the same commit time; encoding it once
// instead of once per viewer is most of what sending it costs. A shared
// response and its encoding must not be modified.
type frameCache struct {
	mu sync.Mutex

	// at is the commit time the cache is for. Only sessions sending the
	// same commit share, so a later one starts the cache over: what an
	// earlier commit's entries hold, superseded renders among them, is
	// garbage by then.
	at time.Time

	// patches holds the patch between two shared renders, so sessions
	// sending it hold the same one.
	patches map[[2]*tailcfg.Node]patchResult

	// frames holds the shared response by what it carries: its one patch
	// or its DERP map.
	frames map[any]*sharedFrame
	byResp map[*tailcfg.MapResponse]*sharedFrame
}

// advance moves the cache to commit time at, starting it over when at is
// later, and reports whether at is the cache's: a session late with an
// older commit shares nothing. The caller holds mu.
func (fc *frameCache) advance(at time.Time) bool {
	if at.Before(fc.at) {
		return false
	}

	if fc.frames == nil || at.After(fc.at) {
		fc.at = at
		fc.patches = map[[2]*tailcfg.Node]patchResult{}
		fc.frames = map[any]*sharedFrame{}
		fc.byResp = map[*tailcfg.MapResponse]*sharedFrame{}
	}

	return true
}

// release drops the entries of commits before at. Only a session sharing
// a frame starts the cache over, so without this a commit that shares
// nothing (a removal, say) would leave the earlier commit's patches, and
// the renders they hold, rooted until the next shared frame.
func (fc *frameCache) release(at time.Time) {
	fc.mu.Lock()
	defer fc.mu.Unlock()

	if at.After(fc.at) {
		fc.at = at
		fc.patches, fc.frames, fc.byResp = nil, nil, nil
	}
}

type patchResult struct {
	patch     *tailcfg.PeerChange
	patchable bool
}

// maxSharedPatches bounds the patch cache within one commit; it starts
// over when full.
const maxSharedPatches = 1 << 14

type sharedFrame struct {
	resp *tailcfg.MapResponse
}

// patch is [peerPatch], shared between sessions sending the same renders
// at commit time at.
func (fc *frameCache) patch(
	at time.Time,
	before, after *tailcfg.Node,
) (*tailcfg.PeerChange, bool) {
	if fc == nil {
		return peerPatch(before, after)
	}

	key := [2]*tailcfg.Node{before, after}

	fc.mu.Lock()
	defer fc.mu.Unlock()

	if !fc.advance(at) {
		return peerPatch(before, after)
	}

	if r, ok := fc.patches[key]; ok {
		return r.patch, r.patchable
	}

	if len(fc.patches) >= maxSharedPatches {
		fc.patches = map[[2]*tailcfg.Node]patchResult{}
	}

	p, ok := peerPatch(before, after)
	fc.patches[key] = patchResult{patch: p, patchable: ok}

	return p, ok
}

// share returns the response all sessions with resp's content send: one
// holding just a single shared patch and a ControlTime is shared, any
// other is returned as is.
func (fc *frameCache) share(resp *tailcfg.MapResponse) *tailcfg.MapResponse {
	var p any

	switch {
	case patchOnly(resp):
		p = resp.PeersChangedPatch[0]
	case derpOnly(resp):
		p = resp.DERPMap
	default:
		return resp
	}

	at := *resp.ControlTime

	fc.mu.Lock()
	defer fc.mu.Unlock()

	if !fc.advance(at) {
		return resp
	}

	if f, ok := fc.frames[p]; ok {
		return f.resp
	}

	f := &sharedFrame{resp: resp}
	fc.frames[p] = f
	fc.byResp[resp] = f

	return resp
}

// derpOnly reports whether resp holds a DERP map and its time and nothing
// else; every session is sent the snapshot's.
func derpOnly(resp *tailcfg.MapResponse) bool {
	if resp.ControlTime == nil || resp.DERPMap == nil {
		return false
	}

	rest := *resp
	rest.DERPMap, rest.ControlTime = nil, nil

	// Check every remaining field, including future MapResponse additions.
	return reflect.ValueOf(rest).IsZero()
}

// patchOnly reports whether resp holds a single patch and its time and
// nothing else.
func patchOnly(resp *tailcfg.MapResponse) bool {
	if resp.ControlTime == nil || len(resp.PeersChangedPatch) != 1 {
		return false
	}

	rest := *resp
	rest.PeersChangedPatch, rest.ControlTime = nil, nil

	return reflect.ValueOf(rest).IsZero()
}
