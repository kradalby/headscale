// This file replays re-authentication captures from Tailscale SaaS.
//
// Test data source: testdata/steps/{owner-routes and reauthCompatTests}.hujson,
// loaded by name.
// owner-routes is checked by runRouteLifecycleCompat in
// lifecycle_compat_test.go. tag-owner-chain's joins are replayed here; its
// OAuth mints and the tag owner functions are checked in ../policy/v2. The
// refused logins of ephemeral-lifecycle.hujson are rows here too.
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package servertest_test

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

// reauthSkipReasons lists checks where headscale differs from SaaS, keyed
// <test_id>/<step>[/<node>]/<check>. A listed check that matches fails, so a
// fix must delete its entry.
var reauthSkipReasons = map[string]string{
	"node-expiry-off-link/xl-own-expiry-on/xl-own/expiry-switch":            switchWorks,
	"node-expiry-off-link/xl-thor-expiry-on/xl-thor/expiry-switch":          switchWorks,
	"node-expiry-off-link-more/xm-out-logout/xm-out/expires-in":             logoutDate,
	"node-expiry-off-link-more/xm-out-again-logout/xm-out-again/expires-in": logoutDate,

	"draw-147/draw-147-14-relogin/dr-3/refusal-words":              slowAnswer,
	"draw-147/draw-147-14-relogin/dr-3/refused-by":                 slowAnswer,
	"draw-164/draw-164-07-relogin/dr-1/refused-by":                 slowAnswer,
	"draw-164/draw-164-07-relogin/dr-1/refusal-words":              slowAnswer,
	"draw-166/draw-166-18-bounce/obs/filter-deleted":               deletedKept,
	"draw-207/draw-207-10-relogin/obs/filter-deleted":              deletedKept,
	"draw-166/draw-166-17-delete-device/obs/filter-deleted":        deletedKept,
	"draw-166/draw-166-15-delete-device/obs/filter-deleted":        deletedKept,
	"draw-207/draw-207-09-expire/obs/filter-deleted":               deletedKept,
	"draw-106/draw-106-10-delete-device/obs/filter-deleted":        deletedKept,
	"draw-128/draw-128-10-delete-device/obs/filter-deleted":        deletedKept,
	"draw-139/draw-139-08-delete-device/obs/filter-deleted":        deletedKept,
	"draw-142/draw-142-02-logout/obs/filter-deleted":               deletedKept,
	"draw-147/draw-147-10-delete-device/obs/filter-deleted":        deletedKept,
	"draw-161/draw-161-09-delete-device/obs/filter-deleted":        deletedKept,
	"draw-166/draw-166-09-delete-device/obs/filter-deleted":        deletedKept,
	"draw-185/draw-185-18-delete-device/obs/filter-deleted":        deletedKept,
	"draw-186/draw-186-11-delete-device/obs/filter-deleted":        deletedKept,
	"draw-200/draw-200-06-delete-device/obs/filter-deleted":        deletedKept,
	"draw-203/draw-203-08-delete-device/obs/filter-deleted":        deletedKept,
	"draw-204/draw-204-17-delete-device/obs/filter-deleted":        deletedKept,
	"draw-207/draw-207-08-delete-device/obs/filter-deleted":        deletedKept,
	"draw-208/draw-208-07-delete-device/obs/filter-deleted":        deletedKept,
	"draw-209/draw-209-06-delete-device/obs/filter-deleted":        deletedKept,
	"draw-228/draw-228-03-delete-device/obs/filter-deleted":        deletedKept,
	"draw-4/draw-4-04-delete-device/obs/filter-deleted":            deletedKept,
	"node-approval/ap-first-delete-first/obs/filter-deleted":       deletedKept,
	"node-approval/ap-first-restart/obs/filter-deleted":            deletedKept,
	"node-approval/ap-last-delete/obs/filter-deleted":              deletedKept,
	"node-expired-gone/eg-tagged-bounce/obs/filter-deleted":        deletedKept,
	"node-expired-gone/eg-tagged-login-none/obs/filter-deleted":    deletedKept,
	"node-expired-gone/eg-tagged-login/obs/filter-deleted":         deletedKept,
	"node-expired-gone/eg-tagged-tsnet-restart/obs/filter-deleted": deletedKept,
	"node-expired-gone/eg-user-tsnet-restart/obs/filter-deleted":   deletedKept,
	"node-key-gone/kg-del-user-bounce/obs/filter-deleted":          deletedKept,
	"node-key-gone/kg-del-user-delete-device/obs/filter-deleted":   deletedKept,
	"node-name-kept/nk-ignored-delete/obs/filter-deleted":          deletedKept,
	"node-name-kept/nk-logout-delete/obs/filter-deleted":           deletedKept,
	"node-name-kept/nk-nothing-delete/obs/filter-deleted":          deletedKept,
	"node-name-kept/nk-routes-delete/obs/filter-deleted":           deletedKept,
	"node-name-kept/nk-tagged-delete/obs/filter-deleted":           deletedKept,
	"node-name-kept/nk-user-delete/obs/filter-deleted":             deletedKept,
	"node-name-owner/no-moved-delete/obs/filter-deleted":           deletedKept,
	"node-name-taken/nt-a-delete/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-a2-force/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-a2-login/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-a2-restart/obs/filter-deleted":             deletedKept,
	"node-name-taken/nt-b-delete/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-b1-force/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-b1-login/obs/filter-deleted":               deletedKept,
	"node-name-taken/nt-b1-restart/obs/filter-deleted":             deletedKept,

	"reauth/late-pak-spent-key/late-pak/text":        refusalText,
	"reauth/late-pak-spent-key/late-pak/legacy-text": refusalText,

	"ephemeral-lifecycle/late-revoked/late/text":                  refusalText,
	"ephemeral-lifecycle/late-revoked/late/legacy-text":           refusalText,
	"ephemeral-lifecycle/late-expired/late-exp/text":              refusalText,
	"ephemeral-lifecycle/late-expired/late-exp/legacy-text":       refusalText,
	"draw-1/draw-1-15-delete-device/obs/filter-deleted":           deletedKept,
	"draw-107/draw-107-15-logout/obs/filter-deleted":              deletedKept,
	"draw-115/draw-115-12-delete-device/obs/filter-deleted":       deletedKept,
	"draw-115/draw-115-13-admin-expiry-off/obs/filter-deleted":    deletedKept,
	"draw-115/draw-115-14-admin-expiry-off/obs/filter-deleted":    deletedKept,
	"draw-115/draw-115-15-delete-device/obs/filter-deleted":       deletedKept,
	"draw-118/draw-118-11-delete-device/obs/filter-deleted":       deletedKept,
	"draw-123/draw-123-18-logout/obs/filter-deleted":              deletedKept,
	"draw-138/draw-138-12-delete-device/obs/filter-deleted":       deletedKept,
	"draw-140/draw-140-16-logout/obs/filter-deleted":              deletedKept,
	"draw-140/draw-140-17-bounce/obs/filter-deleted":              deletedKept,
	"draw-152/draw-152-11-delete-device/obs/filter-deleted":       deletedKept,
	"draw-156/draw-156-14-delete-device/obs/filter-deleted":       deletedKept,
	"draw-171/draw-171-17-delete-device/obs/filter-deleted":       deletedKept,
	"draw-172/draw-172-12-delete-device/obs/filter-deleted":       deletedKept,
	"draw-182/draw-182-13-logout/obs/filter-deleted":              deletedKept,
	"draw-201/draw-201-06-delete-device/obs/filter-deleted":       deletedKept,
	"draw-220/draw-220-15-delete-device/obs/filter-deleted":       deletedKept,
	"draw-222/draw-222-14-delete-device/obs/filter-deleted":       deletedKept,
	"draw-6/draw-6-11-delete-device/obs/filter-deleted":           deletedKept,
	"draw-6/draw-6-12-relogin/obs/filter-deleted":                 deletedKept,
	"draw-1/draw-1-07-logout/dr-1/expires-in":                     logoutDate,
	"draw-101/draw-101-11-logout/dr-1/expires-in":                 logoutDate,
	"draw-103/draw-103-15-logout/dr-2/expires-in":                 logoutDate,
	"draw-104/draw-104-12-logout/dr-2/expires-in":                 logoutDate,
	"draw-105/draw-105-11-logout/dr-1/expires-in":                 logoutDate,
	"draw-105/draw-105-16-logout/dr-3/expires-in":                 logoutDate,
	"draw-107/draw-107-13-logout/dr-3/expires-in":                 logoutDate,
	"draw-112/draw-112-09-logout/dr-2/expires-in":                 logoutDate,
	"draw-113/draw-113-08-logout/dr-2/expires-in":                 logoutDate,
	"draw-113/draw-113-17-logout/dr-3/expires-in":                 logoutDate,
	"draw-114/draw-114-17-logout/dr-3/expires-in":                 logoutDate,
	"draw-116/draw-116-08-logout/dr-2/expires-in":                 logoutDate,
	"draw-122/draw-122-06-logout/dr-2/expires-in":                 logoutDate,
	"draw-124/draw-124-09-logout/dr-1/expires-in":                 logoutDate,
	"draw-125/draw-125-09-logout/dr-1/expires-in":                 logoutDate,
	"draw-127/draw-127-03-logout/dr-1/expires-in":                 logoutDate,
	"draw-129/draw-129-16-logout/dr-1/expires-in":                 logoutDate,
	"draw-130/draw-130-07-logout/dr-1/expires-in":                 logoutDate,
	"draw-131/draw-131-03-logout/dr-1/expires-in":                 logoutDate,
	"draw-133/draw-133-17-logout/dr-3/expires-in":                 logoutDate,
	"draw-134/draw-134-14-logout/dr-2/expires-in":                 logoutDate,
	"draw-137/draw-137-10-logout/dr-1/expires-in":                 logoutDate,
	"draw-139/draw-139-11-logout/dr-2/expires-in":                 logoutDate,
	"draw-139/draw-139-13-logout/dr-1/expires-in":                 logoutDate,
	"draw-141/draw-141-02-logout/dr-1/expires-in":                 logoutDate,
	"draw-147/draw-147-03-logout/dr-2/expires-in":                 logoutDate,
	"draw-148/draw-148-07-logout/dr-3/expires-in":                 logoutDate,
	"draw-149/draw-149-07-logout/dr-1/expires-in":                 logoutDate,
	"draw-150/draw-150-05-logout/dr-1/expires-in":                 logoutDate,
	"draw-150/draw-150-14-logout/dr-3/expires-in":                 logoutDate,
	"draw-151/draw-151-11-logout/dr-2/expires-in":                 logoutDate,
	"draw-154/draw-154-02-logout/dr-1/expires-in":                 logoutDate,
	"draw-157/draw-157-08-logout/dr-2/expires-in":                 logoutDate,
	"draw-159/draw-159-13-logout/dr-3/expires-in":                 logoutDate,
	"draw-159/draw-159-15-logout/dr-2/expires-in":                 logoutDate,
	"draw-160/draw-160-04-logout/dr-2/expires-in":                 logoutDate,
	"draw-160/draw-160-18-logout/dr-3/expires-in":                 logoutDate,
	"draw-161/draw-161-06-logout/dr-1/expires-in":                 logoutDate,
	"draw-165/draw-165-18-logout/dr-1/expires-in":                 logoutDate,
	"draw-167/draw-167-10-logout/dr-1/expires-in":                 logoutDate,
	"draw-167/draw-167-13-logout/dr-3/expires-in":                 logoutDate,
	"draw-167/draw-167-17-logout/dr-1/expires-in":                 logoutDate,
	"draw-170/draw-170-12-logout/dr-1/expires-in":                 logoutDate,
	"draw-171/draw-171-06-logout/dr-1/expires-in":                 logoutDate,
	"draw-172/draw-172-15-logout/dr-3/expires-in":                 logoutDate,
	"draw-173/draw-173-15-logout/dr-3/expires-in":                 logoutDate,
	"draw-173/draw-173-16-logout/dr-2/expires-in":                 logoutDate,
	"draw-178/draw-178-06-logout/dr-2/expires-in":                 logoutDate,
	"draw-182/draw-182-15-logout/dr-2/expires-in":                 logoutDate,
	"draw-185/draw-185-13-logout/dr-1/expires-in":                 logoutDate,
	"draw-188/draw-188-06-logout/dr-1/expires-in":                 logoutDate,
	"draw-189/draw-189-07-logout/dr-2/expires-in":                 logoutDate,
	"draw-191/draw-191-09-logout/dr-2/expires-in":                 logoutDate,
	"draw-196/draw-196-16-logout/dr-2/expires-in":                 logoutDate,
	"draw-197/draw-197-14-logout/dr-2/expires-in":                 logoutDate,
	"draw-198/draw-198-16-logout/dr-1/expires-in":                 logoutDate,
	"draw-199/draw-199-14-logout/dr-1/expires-in":                 logoutDate,
	"draw-2/draw-2-09-logout/dr-2/expires-in":                     logoutDate,
	"draw-200/draw-200-03-logout/dr-2/expires-in":                 logoutDate,
	"draw-204/draw-204-13-logout/dr-2/expires-in":                 logoutDate,
	"draw-204/draw-204-14-logout/dr-3/expires-in":                 logoutDate,
	"draw-205/draw-205-12-logout/dr-3/expires-in":                 logoutDate,
	"draw-213/draw-213-12-logout/dr-3/expires-in":                 logoutDate,
	"draw-214/draw-214-16-logout/dr-1/expires-in":                 logoutDate,
	"draw-215/draw-215-08-logout/dr-2/expires-in":                 logoutDate,
	"draw-215/draw-215-10-logout/dr-1/expires-in":                 logoutDate,
	"draw-216/draw-216-15-logout/dr-2/expires-in":                 logoutDate,
	"draw-221/draw-221-08-logout/dr-3/expires-in":                 logoutDate,
	"draw-227/draw-227-14-logout/dr-1/expires-in":                 logoutDate,
	"draw-228/draw-228-18-logout/dr-3/expires-in":                 logoutDate,
	"draw-3/draw-3-10-logout/dr-2/expires-in":                     logoutDate,
	"draw-3/draw-3-12-logout/dr-2/expires-in":                     logoutDate,
	"draw-4/draw-4-11-logout/dr-3/expires-in":                     logoutDate,
	"draw-4/draw-4-17-logout/dr-2/expires-in":                     logoutDate,
	"draw-9/draw-9-03-logout/dr-1/expires-in":                     logoutDate,
	"draw-9/draw-9-11-logout/dr-2/expires-in":                     logoutDate,
	"draw-9/draw-9-18-logout/dr-1/expires-in":                     logoutDate,
	"identity/w-logout-logout/w-logout/expires-in":                logoutDate,
	"node-name-kept/nk-deleted-logout/nk-deleted-user/expires-in": logoutDate,
	"node-name-kept/nk-ignored-logout/nk-ignored-user/expires-in": logoutDate,
	"node-name-kept/nk-nothing-logout/nk-nothing-user/expires-in": logoutDate,
	"node-name-kept/nk-routes-logout/nk-routes-user/expires-in":   logoutDate,
	"node-name-kept/nk-tagged-logout/nk-tagged-user/expires-in":   logoutDate,
	"reauth-foreign/t-logout-logout/t-logout/expires-in":          logoutDate,

	"node-other-machine-asks/oa-deleted-again-ends/obs/filter-deleted":   deletedKept,
	"node-other-machine-asks/oa-deleted-again-moved/obs/filter-deleted":  deletedKept,
	"node-other-machine-asks/oa-deleted-ends/obs/filter-deleted":         deletedKept,
	"node-other-machine-asks/oa-deleted-moved/obs/filter-deleted":        deletedKept,
	"node-other-machine-asks/oa-expired-again-bounce/obs/filter-deleted": deletedKept,
	"node-other-machine-asks/oa-expired-bounce/obs/filter-deleted":       deletedKept,
	"node-other-machine-asks/oa-live-again-bounce/obs/filter-deleted":    deletedKept,
	"node-other-machine-asks/oa-live-bounce/obs/filter-deleted":          deletedKept,
	"node-expiry-off-stream-later/xt-policy-wait/obs/filter-deleted":     deletedKept,
	"node-other-machine/om-deleted-own-ends/obs/filter-deleted":          deletedKept,
	"node-other-machine/om-deleted-own-moved/obs/filter-deleted":         deletedKept,
	"node-other-machine/om-deleted-own-moved-wait/obs/filter-deleted":    deletedKept,
	"node-other-machine/om-deleted-thor-ends/obs/filter-deleted":         deletedKept,
	"node-other-machine/om-deleted-thor-moved/obs/filter-deleted":        deletedKept,
	"node-other-machine/om-deleted-thor-moved-wait/obs/filter-deleted":   deletedKept,
}

const (
	ownerOverride = "OWNER_OVERRIDE: SaaS lets the tailnet Owner take back any tagged device; headscale has no " +
		"Owner role, so only the user of the key the device joined with takes it back"
	logoutDate = "LOGOUT_DATE: SaaS dates the expiry of a device that logs out a day before the logout, " +
		"headscale at the logout; expired either way"
	expiryUncapped = "EXPIRY_UNCAPPED: SaaS gives a login that asks for a later expiry no more than the tailnet's " +
		"key duration; headscale gives what the client asks for"
	taggedTimeKept = "TAGGED_TIME_KEPT: a forced login gives a tagged device a new expiry time on SaaS; headscale " +
		"keeps the stored one"
	deletedKept = "DELETED_KEPT: SaaS leaves a deleted device's addresses in the filters until something " +
		"else changes; headscale takes them out at once"
	refusalText = "REFUSAL_TEXT: SaaS refuses a key by naming its ID; headscale says why the key is refused"
	loginTagged = "LOGIN_TAGGED: a node tagged at an interactive join records no user, so any login takes it " +
		"back; SaaS keeps the joining user as the device's user and gives anyone else a second device"
	expiryTimeKept = "EXPIRY_TIME_KEPT: SaaS drops the expiry time of a tagged device with key expiry off when " +
		"another login rekeys it; headscale keeps the stored time, which may be one an admin set"
	tagsAwake = "TAGS_AWAKE: SaaS takes the tags a node asks for under its own node key, with any key or none " +
		"(reauth-wake-tags), and expires its node key when they are not its to take; headscale applies " +
		"requested tags only at login"
	keyGone = "KEY_GONE: SaaS lets a device that proves its own live node key log in with an auth key that does " +
		"not exist; headscale refuses the key first"
	routesKept = "ROUTES_KEPT: SaaS drops the routes that only autoApprovers approved when the device's new owner " +
		"is not approved for them; headscale keeps every approval on an owner change"
	secondNode = "SECOND_NODE: SaaS keeps the device a live node key belongs to, whoever's auth key comes with it; " +
		"headscale makes the key's user a second node on the same node key, and peers see only one of the two"
	expiredSecond = "EXPIRED_SECOND: SaaS answers an expired node key before it looks at the auth key, so another " +
		"user's second device gets a node key of its own; headscale makes the second node on the old node key"
	expiryFirst = "EXPIRY_FIRST: SaaS tells a user's expired device so before it refuses an unknown auth key; " +
		"headscale refuses the key at once"
	addressesBack = "ADDRESSES_BACK: a deleted device that logs in again on its node key gets its old addresses " +
		"back on SaaS; headscale gives it new ones"
	waitingSource = "WAITING_SOURCE: SaaS leaves a device that waits for approval out of its peers' packet " +
		"filters; headscale has it there as a source"
	profileTagged = "PROFILE_TAGGED: a tagged key's login on a new profile makes a device of its own on SaaS; " +
		"headscale turns the machine's only user node into the tagged one"
	waitingTagged = "WAITING_TAGGED: SaaS finishes the login an expired tagged device waits on when an admin " +
		"turns its key expiry off, and gives it the tag it asks for, or makes it the device of a user; " +
		"headscale only turns the expiry off"
	filterLate = "FILTER_LATE: a login after a refused ask for tags gives the device its rules back, but SaaS sends " +
		"other clients the filter with it at a later change or in a new stream; headscale sends it at once"
	routeLate = "ROUTE_LATE: after a login that costs a router its approval, SaaS may tell open sessions which " +
		"other router has the route only at a later change; a new session knows it, and headscale tells all at once"
	nameReported = "NAME_REPORTED: a login that nobody waits on any more, finished by the expiry switch, brings a new " +
		"host name; SaaS names the device after it only when a client on the device reports it, headscale at once. " +
		"After such a report the names must match"
	waitingRole = "WAITING_ROLE: an admin may have any tag on SaaS and take any tagged device, so the login their " +
		"device waits on gets a tag that is another user's when the key expiry goes off, or lands on the machine's " +
		"other device that has one; headscale has no admin role"
	foreignKey = "FOREIGN_KEY: SaaS refuses a node key that another machine holds with an HTTP status, so the " +
		"client asks for ever; headscale refuses it in an answer, which ends the login and says why"
	tagOnce = "TAG_ONCE: SaaS stores a tag as often as the request names it; headscale stores it once on purpose"
)

// reauthDiffers lists, by reason, checks where headscale differs from SaaS,
// keyed as [reauthSkipReasons], and what headscale has there: nothing else can
// change behind an entry.
var reauthDiffers = map[string]map[string]string{
	addressesBack: {
		"node-approval/ap-last-login/ap-last/addresses":         "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-key-gone/kg-del-login/kg-del/addresses":           "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-key-gone/kg-del-user-login/kg-del-user/addresses": "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-ignored-thor/nk-ignored/addresses":   "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-logout-thor/nk-logout/addresses":     "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-nothing-thor/nk-nothing/addresses":   "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-routes-thor/nk-routes/addresses":     "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-tagged-thor/nk-tagged/addresses":     "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-kept/nk-user-thor/nk-user/addresses":         "new: IPv4 fresh, IPv6 fresh, node key reused",
		"node-name-owner/no-renamed-login/no-renamed/addresses": "new: IPv4 fresh, IPv6 fresh, node key reused",
	},
	expiryFirst: {
		"node-expired-gone/eg-tagged-login-none/eg-tagged/outcome": "node-key-expired, refused",
	},
	waitingRole: {
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/obs/filter":                               "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/created-by":            "user thor; user odin",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/expires":               "none; set",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/expires-in":            "none; unchanged",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/name":                  "ot-client-both-off-late; ot-client-both-off-1",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/node-key":              "rotated; kept",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/owner":                 "tags [tag:both]; tags [tag:client]",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/profile":               "a second one",
		"node-off-slot-turned/ot-client-both-off-6-expiryoff/ot-client-both-off/self":                  "ot-client-both-off, approved true, sees peers true",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/obs/filter":                           "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/created-by":    "user thor; user odin",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/expires":       "none; set",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/expires-in":    "none; unchanged",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/expiry":        "disabled; past",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/expiry-switch": "off; on",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/name":          "ot-client-exp-both-off-late; ot-client-exp-both-off-1",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/node-key":      "rotated; kept",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/owner":         "tags [tag:both]; tags [tag:client]",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/peer-obs":      "valid; expired",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/profile":       "a second one",
		"node-off-slot-turned/ot-client-exp-both-off-7-expiryoff/ot-client-exp-both-off/self":          "ot-client-exp-both-off, approved true, sees peers true",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/obs/filter":                           "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\not-client-exp-none-off => 0-65535 on IPv4\not-client-exp-none-off => 0-65535 on IPv6",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/created-by":    "user thor; user odin",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/expires":       "none; set",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/expires-in":    "none; unchanged",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/expiry":        "disabled; past",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/name":          "ot-client-exp-none-off-late; ot-client-exp-none-off-1",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/node-key":      "rotated; kept",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/owner":         "user thor; tags [tag:client]",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/peer-obs":      "valid; expired",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/self":          "ot-client-exp-none-off, approved true, sees peers true",
		"node-off-slot-turned/ot-client-exp-none-off-7-expiryoff/ot-client-exp-none-off/self-expires":  "false",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/obs/filter":                               "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\not-client-none-off => 0-65535 on IPv4\not-client-none-off => 0-65535 on IPv6",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/created-by":            "user thor; user odin",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/expires":               "none; set",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/expires-in":            "none; unchanged",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/name":                  "ot-client-none-off-late; ot-client-none-off-1",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/node-key":              "rotated; kept",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/owner":                 "user thor; tags [tag:client]",
		"node-off-slot-turned/ot-client-none-off-6-expiryoff/ot-client-none-off/self":                  "ot-client-none-off, approved true, sees peers true",
		"node-expiry-off-link/xl-moved-bounce/xl-moved/owner":                                          "user thor; tags [tag:client]",
		"node-expiry-off-link/xl-moved-bounce/xl-moved/expires-in":                                     "none; unchanged",
		"node-expiry-off-link/xl-moved-bounce/xl-moved/expires":                                        "none; set",
		"node-expiry-off-link/xl-moved-bounce/xl-moved/created-by":                                     "user thor; user odin",
		"node-expiry-off-link/xl-moved-bounce/obs/filter":                                              "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxl-moved => 0-65535 on IPv4\nxl-moved => 0-65535 on IPv6",
		"node-expiry-off-link/xl-moved-write/xl-moved/profile":                                         "a second one",
		"node-expiry-off-link/xl-moved-write/xl-moved/owner":                                           "user thor; tags [tag:client]",
		"node-expiry-off-link/xl-moved-write/xl-moved/node-key":                                        "rotated; kept",
		"node-expiry-off-link/xl-moved-write/xl-moved/expires-in":                                      "none; unchanged",
		"node-expiry-off-link/xl-moved-write/xl-moved/expires":                                         "none; set",
		"node-expiry-off-link/xl-moved-write/xl-moved/created-by":                                      "user thor; user odin",
		"node-expiry-off-link/xl-moved-write/obs/filter":                                               "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxl-moved => 0-65535 on IPv4\nxl-moved => 0-65535 on IPv6",
		"node-expiry-off-link/xl-moved-later/xl-moved/owner":                                           "user thor; tags [tag:client]",
		"node-expiry-off-link/xl-moved-later/xl-moved/expires-in":                                      "none; unchanged",
		"node-expiry-off-link/xl-moved-later/xl-moved/expires":                                         "none; set",
		"node-expiry-off-link/xl-moved-later/xl-moved/created-by":                                      "user thor; user odin",
		"node-expiry-off-link/xl-moved-later/obs/filter":                                               "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxl-moved => 0-65535 on IPv4\nxl-moved => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/profile":                                  "a second one",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/owner":                                    "user thor; tags [tag:client]",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/node-key":                                 "rotated; kept",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/expires-in":                               "none; unchanged",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/expires":                                  "none; set",
		"node-expiry-off-link-more/xm-moved6-write/xm-moved6/created-by":                               "user thor; user odin",
		"node-expiry-off-link-more/xm-moved6-write/obs/filter":                                         "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxm-moved6 => 0-65535 on IPv4\nxm-moved6 => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/profile":                                  "a second one",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/owner":                                    "user thor; tags [tag:client]",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/node-key":                                 "rotated; kept",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/expires-in":                               "none; unchanged",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/expires":                                  "none; set",
		"node-expiry-off-link-more/xm-moved5-write/xm-moved5/created-by":                               "user thor; user odin",
		"node-expiry-off-link-more/xm-moved5-write/obs/filter":                                         "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxm-moved5 => 0-65535 on IPv4\nxm-moved5 => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/profile":                                  "a second one",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/owner":                                    "user thor; tags [tag:client]",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/node-key":                                 "rotated; kept",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/expires-in":                               "none; unchanged",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/expires":                                  "none; set",
		"node-expiry-off-link-more/xm-moved4-write/xm-moved4/created-by":                               "user thor; user odin",
		"node-expiry-off-link-more/xm-moved4-write/obs/filter":                                         "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6\nxm-moved4 => 0-65535 on IPv4\nxm-moved4 => 0-65535 on IPv6",
		"node-expiry-off-link/xl-moved-bounce/xl-moved/outcome":                                        "accepted",
		"node-expiry-off-ask-who/xj-user-again-later/obs/filter":                                       "obs => 9-9 on IPv4\nobs => 9-9 on IPv6\nxj-user-again => 1001-1001 on IPv4\nxj-user-again => 1001-1001 on IPv6\nxj-user-again => 1002-1002 on IPv4\nxj-user-again => 1002-1002 on IPv6",
		"node-expiry-off-ask-who/xj-user-again-later/xj-user-again/expires":                            "set",
		"node-expiry-off-ask-who/xj-user-again-later/xj-user-again/expires-in":                         "unchanged",
		"node-expiry-off-ask-who/xj-user-again-later/xj-user-again/owner":                              "user thor",
		"node-expiry-off-ask-who/xj-user-again-later/xj-user-again/self-expires":                       "true",
		"node-expiry-off-ask-who/xj-user-again-write/obs/filter":                                       "obs => 9-9 on IPv4\nobs => 9-9 on IPv6\nxj-user-again => 1001-1001 on IPv4\nxj-user-again => 1001-1001 on IPv6\nxj-user-again => 1002-1002 on IPv4\nxj-user-again => 1002-1002 on IPv6",
		"node-expiry-off-ask-who/xj-user-again-write/xj-user-again/expires":                            "set",
		"node-expiry-off-ask-who/xj-user-again-write/xj-user-again/expires-in":                         "unchanged",
		"node-expiry-off-ask-who/xj-user-again-write/xj-user-again/node-key":                           "kept",
		"node-expiry-off-ask-who/xj-user-again-write/xj-user-again/owner":                              "user thor",
		"node-expiry-off-ask-who/xj-user-again-write/xj-user-again/self-expires":                       "true",
		"node-expiry-off-ask-who/xj-user-later/obs/filter":                                             "obs => 9-9 on IPv4\nobs => 9-9 on IPv6\nxj-user => 1001-1001 on IPv4\nxj-user => 1001-1001 on IPv6\nxj-user => 1002-1002 on IPv4\nxj-user => 1002-1002 on IPv6",
		"node-expiry-off-ask-who/xj-user-later/xj-user/expires":                                        "set",
		"node-expiry-off-ask-who/xj-user-later/xj-user/expires-in":                                     "unchanged",
		"node-expiry-off-ask-who/xj-user-later/xj-user/owner":                                          "user thor",
		"node-expiry-off-ask-who/xj-user-later/xj-user/self-expires":                                   "true",
		"node-expiry-off-ask-who/xj-user-write/obs/filter":                                             "obs => 9-9 on IPv4\nobs => 9-9 on IPv6\nxj-user => 1001-1001 on IPv4\nxj-user => 1001-1001 on IPv6\nxj-user => 1002-1002 on IPv4\nxj-user => 1002-1002 on IPv6",
		"node-expiry-off-ask-who/xj-user-write/xj-user/expires":                                        "set",
		"node-expiry-off-ask-who/xj-user-write/xj-user/expires-in":                                     "unchanged",
		"node-expiry-off-ask-who/xj-user-write/xj-user/node-key":                                       "kept",
		"node-expiry-off-ask-who/xj-user-write/xj-user/owner":                                          "user thor",
		"node-expiry-off-ask-who/xj-user-write/xj-user/self-expires":                                   "true",
	},
	foreignKey: {
		"node-other-machine-asks/oa-deleted-again-bounce/oa-deleted-again/refused-by":               "answer",
		"node-other-machine-asks/oa-deleted-bounce/oa-deleted/refused-by":                           "answer",
		"node-other-machine-asks/oa-expired-again-moved-login/oa-expired-again-moved/refusal-words": "handling register with auth key: creating new node: node key already in use by another machine",
		"node-other-machine-asks/oa-expired-again-moved-login/oa-expired-again-moved/refused-by":    "answer",
		"node-other-machine-asks/oa-expired-again-moved/oa-expired-again-moved/refused-by":          "answer",
		"node-other-machine-asks/oa-expired-again-out-moved/oa-expired-again-out/refused-by":        "answer",
		"node-other-machine-asks/oa-expired-moved-login/oa-expired-moved/refusal-words":             "handling register with auth key: creating new node: node key already in use by another machine",
		"node-other-machine-asks/oa-expired-moved-login/oa-expired-moved/refused-by":                "answer",
		"node-other-machine-asks/oa-expired-moved/oa-expired-moved/refused-by":                      "answer",
		"node-other-machine-asks/oa-expired-out-moved/oa-expired-out/refused-by":                    "answer",
		"node-other-machine-asks/oa-live-again-moved-login/oa-live-again-moved/refusal-words":       "handling register with auth key: creating new node: node key already in use by another machine",
		"node-other-machine-asks/oa-live-again-moved-login/oa-live-again-moved/refused-by":          "answer",
		"node-other-machine-asks/oa-live-again-moved/oa-live-again-moved/refused-by":                "answer",
		"node-other-machine-asks/oa-live-again-out-moved/oa-live-again-out/refused-by":              "answer",
		"node-other-machine-asks/oa-live-moved-login/oa-live-moved/refusal-words":                   "handling register with auth key: creating new node: node key already in use by another machine",
		"node-other-machine-asks/oa-live-moved-login/oa-live-moved/refused-by":                      "answer",
		"node-other-machine-asks/oa-live-moved/oa-live-moved/refused-by":                            "answer",
		"node-other-machine-asks/oa-live-out-moved/oa-live-out/refused-by":                          "answer",
		"node-other-machine/om-live-own-moved/om-live-own-moved/refused-by":                         "answer",
		"node-other-machine/om-live-thor-moved/om-live-thor-moved/refused-by":                       "answer",
		"node-other-machine/om-expired-own-moved/om-expired-own-moved/refused-by":                   "answer",
		"node-other-machine/om-expired-thor-moved/om-expired-thor-moved/refused-by":                 "answer",
	},
	// Each ends for obs before a filter with the device reaches it: the first map after
	// its restart is held to SaaS. An admin's expiry switch on another device makes SaaS
	// send the filter in some cases and not in others.
	filterLate: {
		"draw-2287/draw-2287-12-relogin/obs/filter":                        "dr-1,dr-2#2 => 0-65535 on IPv4\ndr-1,dr-2#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-refused-ask-login/fl-reconnect-1-login/obs/filter":           "fl-other,fl-reconnect-1 => 1001-1001 on IPv4\nfl-other,fl-reconnect-1 => 1001-1001 on IPv6\nfl-other,fl-reconnect-1 => 1002-1002 on IPv4\nfl-other,fl-reconnect-1 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-reconnect-1-quiet/obs/filter":           "fl-other,fl-reconnect-1 => 1001-1001 on IPv4\nfl-other,fl-reconnect-1 => 1001-1001 on IPv6\nfl-other,fl-reconnect-1 => 1002-1002 on IPv4\nfl-other,fl-reconnect-1 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-reconnect-2-login/obs/filter":           "fl-other,fl-reconnect-2 => 1001-1001 on IPv4\nfl-other,fl-reconnect-2 => 1001-1001 on IPv6\nfl-other,fl-reconnect-2 => 1002-1002 on IPv4\nfl-other,fl-reconnect-2 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-reconnect-2-quiet/obs/filter":           "fl-other,fl-reconnect-2 => 1001-1001 on IPv4\nfl-other,fl-reconnect-2 => 1001-1001 on IPv6\nfl-other,fl-reconnect-2 => 1002-1002 on IPv4\nfl-other,fl-reconnect-2 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-writes-1-login/obs/filter":              "fl-other,fl-writes-1 => 1001-1001 on IPv4\nfl-other,fl-writes-1 => 1001-1001 on IPv6\nfl-other,fl-writes-1 => 1002-1002 on IPv4\nfl-other,fl-writes-1 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-writes-1-quiet/obs/filter":              "fl-other,fl-writes-1 => 1001-1001 on IPv4\nfl-other,fl-writes-1 => 1001-1001 on IPv6\nfl-other,fl-writes-1 => 1002-1002 on IPv4\nfl-other,fl-writes-1 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-writes-2-login/obs/filter":              "fl-other,fl-writes-2 => 1001-1001 on IPv4\nfl-other,fl-writes-2 => 1001-1001 on IPv6\nfl-other,fl-writes-2 => 1002-1002 on IPv4\nfl-other,fl-writes-2 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-login/fl-writes-2-quiet/obs/filter":              "fl-other,fl-writes-2 => 1001-1001 on IPv4\nfl-other,fl-writes-2 => 1001-1001 on IPv6\nfl-other,fl-writes-2 => 1002-1002 on IPv4\nfl-other,fl-writes-2 => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-1-login/obs/filter":             "ff-forced-1,ff-other => 1001-1001 on IPv4\nff-forced-1,ff-other => 1001-1001 on IPv6\nff-forced-1,ff-other => 1002-1002 on IPv4\nff-forced-1,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-1-quiet/obs/filter":             "ff-forced-1,ff-other => 1001-1001 on IPv4\nff-forced-1,ff-other => 1001-1001 on IPv6\nff-forced-1,ff-other => 1002-1002 on IPv4\nff-forced-1,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-1-other-expiry/obs/filter":      "ff-forced-1,ff-other => 1001-1001 on IPv4\nff-forced-1,ff-other => 1001-1001 on IPv6\nff-forced-1,ff-other => 1002-1002 on IPv4\nff-forced-1,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-1-other-expiry-wait/obs/filter": "ff-forced-1,ff-other => 1001-1001 on IPv4\nff-forced-1,ff-other => 1001-1001 on IPv6\nff-forced-1,ff-other => 1002-1002 on IPv4\nff-forced-1,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-2-login/obs/filter":             "ff-forced-2,ff-other => 1001-1001 on IPv4\nff-forced-2,ff-other => 1001-1001 on IPv6\nff-forced-2,ff-other => 1002-1002 on IPv4\nff-forced-2,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"node-refused-ask-forced/ff-forced-2-quiet/obs/filter":             "ff-forced-2,ff-other => 1001-1001 on IPv4\nff-forced-2,ff-other => 1001-1001 on IPv6\nff-forced-2,ff-other => 1002-1002 on IPv4\nff-forced-2,ff-other => 1002-1002 on IPv6\nobs => 9-9 on IPv4\nobs => 9-9 on IPv6",
		"draw-2287/draw-2287-13-admin-expiry-off/obs/filter":               "dr-1,dr-2#2 => 0-65535 on IPv4\ndr-1,dr-2#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"draw-2287/draw-2287-14-relogin/obs/filter":                        "dr-1,dr-2#2 => 0-65535 on IPv4\ndr-1,dr-2#2 => 0-65535 on IPv6\nobs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
	},
	routeLate: {
		"draw-3054/draw-3054-22-relogin/dr-1/served-obs":                              "allowed [10.21.1.0/24 10.23.1.0/24] primary [10.21.1.0/24 10.23.1.0/24]; allowed [] primary []",
		"node-route-dropped-tags/rx-drop-wait/rx-one-gone-again/served-obs":           "allowed [10.21.5.0/24 10.23.5.0/24] primary [10.21.5.0/24 10.23.5.0/24]; allowed [] primary []",
		"node-route-dropped-tags/rx-one-gone-again-drop/rx-one-gone-again/served-obs": "allowed [10.21.5.0/24 10.23.5.0/24] primary [10.21.5.0/24 10.23.5.0/24]; allowed [] primary []",
		"node-route-dropped-tags/rx-two-drop/rx-two/served-obs":                       "allowed [10.23.1.0/24] primary [10.23.1.0/24]",
		"node-route-dropped-tags/rx-two-gone-drop/rx-two-gone/served-obs":             "allowed [10.21.2.0/24 10.23.2.0/24] primary [10.21.2.0/24 10.23.2.0/24]",
		"node-route-dropped-tags/rx-two-gone-drop/rx-two/served-obs":                  "allowed [10.23.1.0/24] primary [10.23.1.0/24]",
	},
	nameReported: {
		"node-off-slot-runs/oz-exp1-10-bounce/oz-exp1/name":         "oz-exp1; oz-exp1-late",
		"node-off-slot-runs/oz-exp1-8-idleoff/oz-exp1/name":         "oz-exp1; oz-exp1-late",
		"node-off-slot-runs/oz-exp1-9-wait/oz-exp1/name":            "oz-exp1; oz-exp1-late",
		"node-off-slot-runs/oz-exp2-10-bounce/oz-exp2r2/name":       "oz-exp2r2; oz-exp2r2-late",
		"node-off-slot-runs/oz-exp2-8-idleoff/oz-exp2r2/name":       "oz-exp2r2; oz-exp2r2-late",
		"node-off-slot-runs/oz-exp2-9-wait/oz-exp2r2/name":          "oz-exp2r2; oz-exp2r2-late",
		"node-off-slot-runs/oz-gone1-10-start/oz-gone1r2/name":      "oz-gone1r2; oz-gone1r2-late",
		"node-off-slot-runs/oz-gone1-8-idleoff/oz-gone1r2/name":     "oz-gone1r2; oz-gone1r2-late",
		"node-off-slot-runs/oz-gone1-9-wait/oz-gone1r2/name":        "oz-gone1r2; oz-gone1r2-late",
		"node-off-slot-runs/oz-gone2-10-start/oz-gone2r2/name":      "oz-gone2r2; oz-gone2r2-late",
		"node-off-slot-runs/oz-gone2-8-idleoff/oz-gone2r2/name":     "oz-gone2r2; oz-gone2r2-late",
		"node-off-slot-runs/oz-gone2-9-wait/oz-gone2r2/name":        "oz-gone2r2; oz-gone2r2-late",
		"node-off-slot-runs/oz-switch1-7-idleoff/oz-switch1/name":   "oz-switch1; oz-switch1-late",
		"node-off-slot-runs/oz-switch1-8-wait/oz-switch1/name":      "oz-switch1; oz-switch1-late",
		"node-off-slot-runs/oz-switch1-9-bounce/oz-switch1/name":    "oz-switch1; oz-switch1-late",
		"node-off-slot-runs/oz-switch2-7-idleoff/oz-switch2r3/name": "oz-switch2r3; oz-switch2r3-late",
		"node-off-slot-runs/oz-switch2-8-wait/oz-switch2r3/name":    "oz-switch2r3; oz-switch2r3-late",
		"node-off-slot-runs/oz-switch2-9-bounce/oz-switch2r3/name":  "oz-switch2r3; oz-switch2r3-late",
	},
	keyToldAtOnce: {
		"node-off-slot-runs/oz-login1-7-idleoff/oz-login1r3/peer-key-obs":                "current",
		"node-off-slot-runs/oz-login1-7-idleoff/oz-login1r3/self":                        "oz-login1r3#2, approved true, sees peers true",
		"node-off-slot-runs/oz-login1-8-wait/oz-login1r3/peer-key-obs":                   "current",
		"node-off-slot-runs/oz-login1-8-wait/oz-login1r3/self":                           "oz-login1r3#2, approved true, sees peers true",
		"node-off-slot-runs/oz-login2-7-idleoff/oz-login2r2/peer-key-obs":                "current",
		"node-off-slot-runs/oz-login2-7-idleoff/oz-login2r2/self":                        "oz-login2r2#2, approved true, sees peers true",
		"node-off-slot-runs/oz-login2-8-wait/oz-login2r2/peer-key-obs":                   "current",
		"node-off-slot-runs/oz-login2-8-wait/oz-login2r2/self":                           "oz-login2r2#2, approved true, sees peers true",
		"node-expiry-off-stream-later/xt-join-write/xt-join/self":                        "xt-join, approved true, sees peers true",
		"node-expiry-off-stream-later/xt-join-write/xt-join/peer-key-obs":                "current",
		"node-expiry-off-stream-later/xt-policy-write/xt-policy/self":                    "xt-policy, approved true, sees peers false",
		"node-expiry-off-old-key/xo-runs-write/xo-runs/self":                             "xo-runs, approved true, sees peers true",
		"node-expiry-off-old-key/xo-runs-write/xo-runs/peer-key-obs":                     "current",
		"node-expiry-off-old-key/xo-restarts-write/xo-restarts/self":                     "xo-restarts, approved true, sees peers true",
		"node-expiry-off-old-key/xo-restarts-write/xo-restarts/peer-key-obs":             "current",
		"node-expiry-off-old-key/xo-runs-again-write/xo-runs-again/self":                 "xo-runs-again, approved true, sees peers true",
		"node-expiry-off-old-key/xo-runs-again-write/xo-runs-again/peer-key-obs":         "current",
		"node-expiry-off-old-key/xo-restarts-again-write/xo-restarts-again/self":         "xo-restarts-again, approved true, sees peers true",
		"node-expiry-off-old-key/xo-restarts-again-write/xo-restarts-again/peer-key-obs": "current",
		"node-expiry-off-stream/xs-stream-write/xs-stream/self":                          "xs-stream, approved true, sees peers true",
		"node-expiry-off-stream/xs-stream-write/xs-stream/peer-key-obs":                  "current",
		"node-expiry-off-stream/xs-stream-wait/xs-stream/self":                           "xs-stream, approved true, sees peers true",
		"node-expiry-off-stream/xs-stream-wait/xs-stream/peer-key-obs":                   "current",
		"node-expiry-off-stream/xs-stream-again-write/xs-stream-again/self":              "xs-stream-again, approved true, sees peers true",
		"node-expiry-off-stream/xs-stream-again-write/xs-stream-again/peer-key-obs":      "current",
		"node-expiry-off-stream/xs-stream-again-wait/xs-stream-again/self":               "xs-stream-again, approved true, sees peers true",
		"node-expiry-off-stream/xs-stream-again-wait/xs-stream-again/peer-key-obs":       "current",
	},
	waitingTagged: {
		"node-expiry-off-client/xn-owner-own-again-bounce/xn-owner-own-again/expires":       "set",
		"node-expiry-off-client/xn-owner-own-again-bounce/xn-owner-own-again/expires-in":    "unchanged",
		"node-expiry-off-client/xn-owner-own-again-later/xn-owner-own-again/expires":        "set",
		"node-expiry-off-client/xn-owner-own-again-later/xn-owner-own-again/expires-in":     "unchanged",
		"node-expiry-off-client/xn-owner-own-again-later/xn-owner-own-again/self-expires":   "true",
		"node-expiry-off-client/xn-owner-own-again-write/xn-owner-own-again/expires":        "set",
		"node-expiry-off-client/xn-owner-own-again-write/xn-owner-own-again/expires-in":     "unchanged",
		"node-expiry-off-client/xn-owner-own-again-write/xn-owner-own-again/node-key":       "kept",
		"node-expiry-off-client/xn-owner-own-again-write/xn-owner-own-again/self-expires":   "true",
		"node-expiry-off-client/xn-owner-own-bounce/xn-owner-own/expires":                   "set",
		"node-expiry-off-client/xn-owner-own-bounce/xn-owner-own/expires-in":                "unchanged",
		"node-expiry-off-client/xn-owner-own-later/xn-owner-own/expires":                    "set",
		"node-expiry-off-client/xn-owner-own-later/xn-owner-own/expires-in":                 "unchanged",
		"node-expiry-off-client/xn-owner-own-later/xn-owner-own/self-expires":               "true",
		"node-expiry-off-client/xn-owner-own-write/xn-owner-own/expires":                    "set",
		"node-expiry-off-client/xn-owner-own-write/xn-owner-own/expires-in":                 "unchanged",
		"node-expiry-off-client/xn-owner-own-write/xn-owner-own/node-key":                   "kept",
		"node-expiry-off-client/xn-owner-own-write/xn-owner-own/self-expires":               "true",
		"node-expiry-off-ask-who/xj-by-owner-again-later/xj-by-owner-again/expires":         "set",
		"node-expiry-off-ask-who/xj-by-owner-again-later/xj-by-owner-again/expires-in":      "unchanged",
		"node-expiry-off-ask-who/xj-by-owner-again-later/xj-by-owner-again/owner":           "tags [tag:second]",
		"node-expiry-off-ask-who/xj-by-owner-again-later/xj-by-owner-again/self-expires":    "true",
		"node-expiry-off-ask-who/xj-by-owner-again-write/xj-by-owner-again/expires":         "set",
		"node-expiry-off-ask-who/xj-by-owner-again-write/xj-by-owner-again/expires-in":      "unchanged",
		"node-expiry-off-ask-who/xj-by-owner-again-write/xj-by-owner-again/node-key":        "kept",
		"node-expiry-off-ask-who/xj-by-owner-again-write/xj-by-owner-again/owner":           "tags [tag:second]",
		"node-expiry-off-ask-who/xj-by-owner-again-write/xj-by-owner-again/self-expires":    "true",
		"node-expiry-off-ask-who/xj-by-owner-later/xj-by-owner/expires":                     "set",
		"node-expiry-off-ask-who/xj-by-owner-later/xj-by-owner/expires-in":                  "unchanged",
		"node-expiry-off-ask-who/xj-by-owner-later/xj-by-owner/owner":                       "tags [tag:second]",
		"node-expiry-off-ask-who/xj-by-owner-later/xj-by-owner/self-expires":                "true",
		"node-expiry-off-ask-who/xj-by-owner-write/xj-by-owner/expires":                     "set",
		"node-expiry-off-ask-who/xj-by-owner-write/xj-by-owner/expires-in":                  "unchanged",
		"node-expiry-off-ask-who/xj-by-owner-write/xj-by-owner/node-key":                    "kept",
		"node-expiry-off-ask-who/xj-by-owner-write/xj-by-owner/owner":                       "tags [tag:second]",
		"node-expiry-off-ask-who/xj-by-owner-write/xj-by-owner/self-expires":                "true",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/expires":                "set",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/expires-in":             "-23h59m58s",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/expiry":                 "past",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/expiry-switch":          "on",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/owner":                  "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/peer-obs":               "expired",
		"node-expiry-off-ask/xk-tagged-again-bounce/xk-tagged-again/self-expires":           "true",
		"node-expiry-off-ask/xk-tagged-again-later/xk-tagged-again/expires":                 "set",
		"node-expiry-off-ask/xk-tagged-again-later/xk-tagged-again/expires-in":              "unchanged",
		"node-expiry-off-ask/xk-tagged-again-later/xk-tagged-again/owner":                   "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-again-later/xk-tagged-again/self-expires":            "true",
		"node-expiry-off-ask/xk-tagged-again-obs-restart/xk-tagged-again/expires":           "set",
		"node-expiry-off-ask/xk-tagged-again-obs-restart/xk-tagged-again/expires-in":        "unchanged",
		"node-expiry-off-ask/xk-tagged-again-obs-restart/xk-tagged-again/owner":             "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-again-obs-restart/xk-tagged-again/self-expires":      "true",
		"node-expiry-off-ask/xk-tagged-again-write/xk-tagged-again/expires":                 "set",
		"node-expiry-off-ask/xk-tagged-again-write/xk-tagged-again/expires-in":              "unchanged",
		"node-expiry-off-ask/xk-tagged-again-write/xk-tagged-again/node-key":                "kept",
		"node-expiry-off-ask/xk-tagged-again-write/xk-tagged-again/owner":                   "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-again-write/xk-tagged-again/self-expires":            "true",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/expires":                            "set",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/expires-in":                         "-23h59m58s",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/expiry":                             "past",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/expiry-switch":                      "on",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/owner":                              "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/peer-obs":                           "expired",
		"node-expiry-off-ask/xk-tagged-bounce/xk-tagged/self-expires":                       "true",
		"node-expiry-off-ask/xk-tagged-later/xk-tagged/expires":                             "set",
		"node-expiry-off-ask/xk-tagged-later/xk-tagged/expires-in":                          "unchanged",
		"node-expiry-off-ask/xk-tagged-later/xk-tagged/owner":                               "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-later/xk-tagged/self-expires":                        "true",
		"node-expiry-off-ask/xk-tagged-obs-restart/xk-tagged/expires":                       "set",
		"node-expiry-off-ask/xk-tagged-obs-restart/xk-tagged/expires-in":                    "unchanged",
		"node-expiry-off-ask/xk-tagged-obs-restart/xk-tagged/owner":                         "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-obs-restart/xk-tagged/self-expires":                  "true",
		"node-expiry-off-ask/xk-tagged-write/xk-tagged/expires":                             "set",
		"node-expiry-off-ask/xk-tagged-write/xk-tagged/expires-in":                          "unchanged",
		"node-expiry-off-ask/xk-tagged-write/xk-tagged/node-key":                            "kept",
		"node-expiry-off-ask/xk-tagged-write/xk-tagged/owner":                               "tags [tag:second]",
		"node-expiry-off-ask/xk-tagged-write/xk-tagged/self-expires":                        "true",
		"node-expiry-off-link-more/xm-tagged-write/xm-tagged/self-expires":                  "true",
		"node-expiry-off-link-more/xm-tagged-again-write/xm-tagged-again/self-expires":      "true",
		"node-expiry-off-link-more/xm-tagged-write/xm-tagged/owner":                         "tags [tag:client]",
		"node-expiry-off-link-more/xm-tagged-write/xm-tagged/node-key":                      "kept",
		"node-expiry-off-link-more/xm-tagged-write/xm-tagged/expires-in":                    "unchanged",
		"node-expiry-off-link-more/xm-tagged-write/xm-tagged/expires":                       "set",
		"node-expiry-off-link-more/xm-tagged-write/obs/filter":                              "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-tagged-bounce-again/xm-tagged/owner":                  "tags [tag:client]",
		"node-expiry-off-link-more/xm-tagged-bounce-again/xm-tagged/expires-in":             "unchanged",
		"node-expiry-off-link-more/xm-tagged-bounce-again/xm-tagged/expires":                "set",
		"node-expiry-off-link-more/xm-tagged-bounce-again/obs/filter":                       "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-tagged-again-write/xm-tagged-again/owner":             "tags [tag:client]",
		"node-expiry-off-link-more/xm-tagged-again-write/xm-tagged-again/node-key":          "kept",
		"node-expiry-off-link-more/xm-tagged-again-write/xm-tagged-again/expires-in":        "unchanged",
		"node-expiry-off-link-more/xm-tagged-again-write/xm-tagged-again/expires":           "set",
		"node-expiry-off-link-more/xm-tagged-again-write/obs/filter":                        "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
		"node-expiry-off-link-more/xm-tagged-again-bounce-again/xm-tagged-again/owner":      "tags [tag:client]",
		"node-expiry-off-link-more/xm-tagged-again-bounce-again/xm-tagged-again/expires-in": "unchanged",
		"node-expiry-off-link-more/xm-tagged-again-bounce-again/xm-tagged-again/expires":    "set",
		"node-expiry-off-link-more/xm-tagged-again-bounce-again/obs/filter":                 "obs => 0-65535 on IPv4\nobs => 0-65535 on IPv6",
	},
	//nolint:gosec // step names, no credentials
	tagOnce: {
		"tag-twice/td-token-one-new/td-dev/owner":   "tags [tag:own-mid]",
		"tag-twice/td-token-one-owned/td-dev/owner": "tags [tag:own-mid]",
		"tag-twice/td-user-more/td-dev/owner":       "tags [tag:own-base tag:own-other]",
		"tag-twice/td-user-new/td-dev/owner":        "tags [tag:own-base]",
		"tag-twice/td-user-same/td-dev/owner":       "tags [tag:own-base]",
	},
}

// reauthNotCompared lists, by key prefix, checks left out: SaaS's answer
// there is in doubt, so it is no reference, or headscale's is not fixed.
var reauthNotCompared = []string{
	"reauth-user/a8-convert/key:A-Kp",
	"reauth-user/a8-convert/u-convert/expiry",
	"reauth-user/a9-used-tagged-key/key:A-Kp",
	"reauth-user/a9-used-tagged-key/u-loser-same/owner",
	"reauth-user/a9-used-tagged-key/u-loser-same/outcome",
	"reauth-user/a9-used-tagged-key/obs/filter",
	"reauth-user/a9-used-tagged-key/t-server/filter",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/owner",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/outcome",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/node-key",
	"reauth-user/a10-used-tagged-key-force/u-loser-force/expiry",
	"reauth-user/a10-used-tagged-key-force/obs/filter",
	"reauth-user/a10-used-tagged-key-force/t-server/filter",
}

// reauthCompatTests are the captures [runReauthCompat] replays.
var reauthCompatTests = []string{
	"reauth",
	"reauth-foreign",
	"reauth-owner",
	"identity",
	"reauth-user",
	"tag-owner-chain",
	"tag-member",
	"tag-tagged",
	"tag-part",
	"tag-part-again",
	"tag-current",
	"tag-twice",
	"tag-owner",
	"reauth-wake",
	"reauth-wake-tsnet",
	"reauth-wake-tags",
	"tag-gone",
	"tag-claim",
}

// nodeNotReplayed are the node-* captures no test replays, and why.
var nodeNotReplayed = map[string]string{
	"node-tags-ask-back": "headscale has no admin role to give and take, which the answers there depend on",
}

// nodeCaptures are all the node-* captures, those of [askCompatTests] too, less those
// another test replays and those of [nodeNotReplayed], so that a new recording cannot
// be left out unseen.
func nodeCaptures(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/steps/node-*.hujson")
	require.NoError(t, err)

	var ids []string

	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".hujson")
		if nodeNotReplayed[id] == "" && !slices.Contains(twoClientsCompatTests, id) {
			ids = append(ids, id)
		}
	}

	for _, id := range slices.Concat(
		askCompatTests,
		slices.Collect(maps.Keys(nodeNotReplayed)),
	) {
		require.FileExists(t, "testdata/steps/"+id+".hujson")
	}

	return ids
}

// reauthOverlapped are the steps whose API write was sent while a login was
// under way and that ended as if the write came first. Actions are recorded
// by when they started, so the replay puts the write before the login. It
// holds that end only: a write in the middle of a login is not replayed.
var reauthOverlapped = map[string]bool{
	"node-key-race/kr-0":           true,
	"node-key-race/kr-50":          true,
	"node-key-race/kr-100":         true,
	"node-key-race/kr-200":         true,
	"node-key-race/kr-400":         true,
	"node-routes-retag/rr-race0":   true,
	"node-routes-retag/rr-race100": true,
	"node-routes-retag/rr-race200": true,
	"node-routes-retag/rr-race400": true,
}

// reauthObservers stay up through a capture: their view of each cell and
// their own filters are checked.
var reauthObservers = []string{"obs", "t-server"}

// TestReauthCompat replays re-authentication against SaaS. owner-routes:
// owner changes on routers with approved routes. The others: expired and
// live devices logging in again with spent, revoked, valid and other users'
// keys, logout, ephemeral devices, admin tagging, conversion either way, a
// second profile, one single-use tagged key presented by several devices,
// and joins requesting tags owned through other tags. via=login replays a
// user's key logins as interactive logins that user approves.
func TestReauthCompat(t *testing.T) {
	t.Parallel()

	t.Run("owner-routes", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			runRouteLifecycleCompat(t, "owner-routes", "obs", reauthSkipReasons)
		})
	})

	for _, id := range slices.Concat(reauthCompatTests, nodeCaptures(t)) {
		for _, via := range []string{"key", "login"} {
			t.Run(id+"/via="+via, func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					runReauthCompat(t, id, via == "login")
				})
			})
		}
	}
}

// runReauthCompat replays capture id step by step and checks every device, the
// observers and those the step leaves alone too, against SaaS; with via=login
// only those that log in:
//   - outcome: the login's register answers, see [registerOutcome];
//   - devices, owner, node-key, expiry, ephemeral: every device on the
//     cell's machine, in join order;
//   - peer-<observer>, peer-key, disco: how the observers see them;
//
// for a capture of [wholeDevice] also
//   - outcome of a restart without a key;
//   - last-outcome: the answer a login ended with, which a restart before it
//     in the step cannot give;
//   - refused-by: an HTTP status or an answer, where SaaS refused the client;
//   - waiting-refusal: how the tags of a login that waits were refused;
//   - stream-refused: whether a client that asked for a new map stream got a 404;
//   - online-<observer>: of a device whose client still has an old node key;
//   - self-expires: whether the client was told that its node key expires;
//   - self: which device the client was told it is, and what of it;
//   - name, approved, announced, routes: more of every device;
//   - addresses: whether each device kept its own, and which of the machine's
//     earlier device's addresses and node key a new one has;
//   - served-<observer>: the routes the observers get;
//
// and, per step, each observer's filter, how many deleted devices it still
// lists (<observer>/gone) and each key SaaS read back. With
// viaLogin, a login SaaS accepted from a user's key is replayed as an
// interactive login that user approves, and only its devices, owner and
// creator, its expiry when SaaS ended tagged, and what the observers have are
// checked.
func runReauthCompat(t *testing.T, id string, viaLogin bool) {
	t.Helper()

	c := readStepCapture(t, id)
	run := newReauthRun(t, c, viaLogin)

	for _, step := range c.Steps {
		// The replay ends at a write headscale has no API for.
		if slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
			return answerDiffers[noAddressWrites][id+"/"+step.Name+" "+a.Method+" "+a.Path] != ""
		}) {
			run.r.apply(t, step)

			break
		}

		// A failed setup is followed too: SaaS refused its requests.
		results := []string{"observed", "expected-refusal", "setup-failed"}
		if stillAsks(step) {
			results = append(results, "timeout")
		}

		if slices.ContainsFunc(
			slices.Collect(maps.Keys(step.Captures)),
			func(node string) bool {
				return keyReplaced(step, node)
			},
		) {
			// The recorder waited for the client to get the device's node key.
			results = append(results, "not-converged")
		}

		require.Contains(
			t,
			results,
			step.Result,
			"%s: the replay follows every step",
			step.Name,
		)

		run.step(t, step)
	}

	run.r.requireAnswered(t)

	if !viaLogin {
		for _, p := range reauthNotCompared {
			if strings.HasPrefix(p, id+"/") && !run.leftOut[p] {
				t.Errorf("not-compared entry %q names no check", p)
			}
		}
	}

	run.requireSkipsNamed(t)
}

// stillAsks reports whether step has a client that SaaS answers in a way that has it ask
// the same again for ever, so that it reaches no state.
func stillAsks(step testcapture.Step) bool {
	for _, view := range step.Captures {
		if view.BackendState == "NoState" {
			return true
		}
	}

	return false
}

// keyReplaced reports whether SaaS had given the device of node another node key than its
// client still has: an observer has the other key, or the recorder saw it in the API.
func keyReplaced(step testcapture.Step, node string) bool {
	return peerKeyState(
		step.Captures["obs"].Netmap,
		step.Captures[node].Netmap,
	) == "stale" ||
		strings.Contains(step.Note, "{device:"+node+"} has node key {nodekey:")
}

// requireSkipsNamed fails on an entry of the capture that named no check.
func (run *reauthRun) requireSkipsNamed(t *testing.T) {
	t.Helper()

	for k := range run.skips {
		check := k[strings.LastIndex(k, "/")+1:]
		if !strings.HasPrefix(k, run.c.TestID+"/") || refusalCheck(check) ||
			strings.HasPrefix(check, "login-") != run.viaLogin {
			continue
		}

		if !run.evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

// reauthRun is one replay of a re-authentication capture and what earlier
// steps showed on each side.
type reauthRun struct {
	c        *testcapture.Capture
	r        *stepReplay
	viaLogin bool

	loggedOut map[string]bool

	// skips are [reauthSkipReasons] and the reasons of [reauthDiffers],
	// headscale what the latter says headscale has.
	skips, headscale map[string]string

	// saasFirst and hsFirst hold each cell's first device; saasPrev each
	// SaaS device as last listed.
	saasFirst, hsFirst map[string]deviceView
	saasPrev           map[string]deviceView

	// saasLast and hsLast hold each cell's oldest device as last seen,
	// deleted or not.
	saasLast, hsLast map[string]deviceView

	prevCaptures map[string]testcapture.Node

	// evaluated are the checks held, leftOut the [reauthNotCompared] entries
	// that matched one.
	evaluated, leftOut map[string]bool

	// chance holds the cells whose login kept a name by chance.
	chance map[string]chanceName

	// clients compares the clients that share one state.
	clients *twoClientsRun

	// cut are the clients stopped after a refused login.
	cut map[string]bool

	// addrs pairs, where set, the recorded addresses with headscale's.
	addrs *addrPairs

	// waiting are the ends of the logins that clients wait on.
	waiting map[string]<-chan error

	// ends is, at the step that ends a replay early, why.
	ends string
}

// wholeDevice reports whether capture id records whole devices: one device
// or one machine's devices at a time, through every state.
func wholeDevice(id string) bool {
	return strings.HasPrefix(id, "node-") || strings.HasPrefix(id, "draw-")
}

// chanceName is the other outcome of a login that kept the device's name:
// the names of the machine's devices had it not, the device's place among
// them, and the name it kept.
type chanceName struct {
	names, kept string
	at          int
}

// namesKept are the logins, by capture and step, that kept a device's name
// where Tailscale gives the next free number to others like them: a forced
// login that changes the device's host name, and most times its owner or tags.
// Eight equal ones kept two. A stopped client keeps it most times, a running
// one seldom. Headscale never keeps it.
var namesKept = []string{
	"draw-270/draw-270-11-relogin",
	"node-name-kept/nk-nothing-change",
	"node-name-kept/nk-ignored-change",
	"node-name-owner/no-0-change",
	"node-name-owner/no-6-change",
	"draw-4/draw-4-12-relogin",
	"draw-107/draw-107-14-relogin",
	"draw-128/draw-128-14-relogin",
	"draw-214/draw-214-09-relogin",
	"draw-2043/draw-2043-05-relogin",
	"draw-2057/draw-2057-14-relogin",
	"draw-2082/draw-2082-05-relogin",
	"draw-2194/draw-2194-03-relogin",
	"draw-2294/draw-2294-05-relogin",
	"draw-4497/draw-4497-06-relogin",
}

// keptByChance is the other outcome of a login in [namesKept].
func (run *reauthRun) keptByChance(
	step string,
	login testcapture.Action,
	cell string,
	devices []saasDevice,
	at time.Time,
) chanceName {
	views := saasDeviceViews(run.c, devices, cell, at)
	if !slices.Contains(namesKept, run.c.TestID+"/"+step) {
		return chanceName{}
	}

	taken := map[string]bool{}
	for _, d := range devices {
		taken[saasDeviceView(run.c, d, at).name] = true
	}

	for i, v := range views {
		prev, ok := run.saasPrev[v.id]
		if !ok || prev.nodeKey == v.nodeKey || prev.name != v.name ||
			v.name == login.Hostname ||
			strings.HasPrefix(v.name, login.Hostname+"-") {
			continue
		}

		name := login.Hostname
		for n := 1; taken[name]; n++ {
			name = login.Hostname + "-" + strconv.Itoa(n)
		}

		views[i].name = name

		return chanceName{names: renderNames(views), kept: v.name, at: i}
	}

	return chanceName{}
}

// before is headscale's state for a step's cells just before it runs.
type before struct {
	attempts map[string]int
	views    map[string]deviceView
	disco    map[string]string
}

func newReauthRun(
	t *testing.T,
	c *testcapture.Capture,
	viaLogin bool,
) *reauthRun {
	t.Helper()

	days := c.Input.Tailnet.Settings.DevicesKeyDurationDays
	require.NotNil(t, days, "%s: no key duration", c.TestID)

	for _, step := range c.Steps {
		tellRefusal(step)
	}

	retireCells(c)

	run := &reauthRun{
		c: c,
		r: newStepReplay(
			t,
			c,
			servertest.WithNodeExpiry(time.Duration(*days)*24*time.Hour),
			// SaaS keeps an ephemeral device that is offline for 60 minutes and
			// not for 65: node-ephemeral.
			servertest.WithEphemeralTimeout(62*time.Minute),
			servertest.ForSynctest(),
		),
		viaLogin:  viaLogin,
		loggedOut: map[string]bool{},
		skips:     maps.Clone(reauthSkipReasons),
		headscale: map[string]string{},
		saasFirst: map[string]deviceView{},
		hsFirst:   map[string]deviceView{},
		saasPrev:  map[string]deviceView{},
		saasLast:  map[string]deviceView{},
		hsLast:    map[string]deviceView{},
		evaluated: map[string]bool{},
		leftOut:   map[string]bool{},
		chance:    map[string]chanceName{},
		waiting:   map[string]<-chan error{},
	}

	for reason, checks := range reauthDiffers {
		for k, headscale := range checks {
			run.skips[k], run.headscale[k] = reason, headscale

			restart, ok := strings.CutSuffix(k, "/outcome")
			if ok && headscale == "accepted" {
				run.r.runsOn[strings.TrimPrefix(restart, c.TestID+"/")] = true
			}
		}
	}

	// Never minted on Tailscale either: the captures log in with a key nobody
	// made.
	for _, label := range []string{"KG-none", "EG-none", "DR-none"} {
		run.r.keys[label] = "hskey-auth-" + strings.Repeat("a", 12) +
			"-" + strings.Repeat("b", 64)
	}

	run.r.recordedIDs(t)
	run.r.clocked = clockedHistory(c.TestID)
	run.r.expireOnTime(t)
	run.r.waits = c.TestID == "node-ephemeral"
	run.clients, run.cut = &twoClientsRun{r: run.r}, map[string]bool{}

	for _, step := range c.Steps {
		for _, a := range step.Actions {
			if a.Kind == "twin" {
				run.r.twins[a.Node] = true
			}
		}
	}

	if viaLogin {
		run.r.interactive = func(step testcapture.Step, a testcapture.Action) bool {
			return loginReplayable(step, a, run.r.keyTags, run.loggedOut[a.Node])
		}
	}

	return run
}

//nolint:gocyclo // the order of one step, action by action
func (run *reauthRun) step(t *testing.T, step testcapture.Step) {
	t.Helper()

	r := run.r
	cells, logins := stepCells(step)

	// The devices the step leaves alone must stay as they are, the observers'
	// too.
	if !run.viaLogin {
		for _, node := range slices.Sorted(maps.Keys(r.clients)) {
			if !slices.Contains(cells, node) {
				cells = append(cells, node)
			}
		}
	}

	// A client on a copy of another's state has no device of its own.
	cells = slices.DeleteFunc(cells, func(node string) bool { return run.r.twins[node] })

	prev := before{
		attempts: map[string]int{},
		views:    map[string]deviceView{},
		disco:    map[string]string{},
	}

	for _, cell := range cells {
		if cl, ok := r.clients[cell]; ok {
			prev.attempts[cell] = len(cl.RegisterAttempts())
		}

		for _, v := range r.hsViews(cell) {
			prev.views[v.id] = v

			for _, obs := range reauthObservers {
				if cl, ok := r.clients[obs]; ok {
					prev.disco[obs+"/"+v.id] = peerDisco(cl.Netmap(), v.nodeID)
				}
			}
		}
	}

	if reauthOverlapped[run.c.TestID+"/"+step.Name] {
		require.Contains(t, []string{"relogin", "login"}, step.Actions[0].Kind, step.Name)
		require.Equal(t, "api", step.Actions[1].Kind, step.Name)

		step.Actions = slices.Clone(step.Actions)
		step.Actions[0], step.Actions[1] = step.Actions[1], step.Actions[0]
	}

	refused := r.apply(t, step)
	run.followLogins(t)

	// After apply: a step's own mints decide its keys' tags.
	replayed := map[string]bool{}
	for node, a := range logins {
		replayed[node] = loginReplayable(step, a, r.keyTags, run.loggedOut[node])

		cl, ok := r.clients[node]
		if !ok {
			continue
		}

		holdLogin(
			t,
			step.Name,
			refused[node],
			cl.RegisterAttempts()[prev.attempts[node]:],
			run.viaLogin && replayed[node],
		)
	}

	for _, a := range step.Actions {
		switch a.Kind {
		case "cli":
			run.loggedOut[a.Node] = strings.Join(a.Args, " ") == "logout"
		case "join", "relogin", "login", "switch_profile":
			run.loggedOut[a.Node] = false
		}
	}

	defer func() { run.prevCaptures = step.Captures }()

	var checks []stepCheck
	if !run.viaLogin {
		checks = r.keyChecks(step)
	}

	devices, readAt, ok := stepDeviceRead(step)
	if !ok {
		run.hold(t, step.Name, checks)

		return
	}

	clear(run.chance)

	// The observers join before the first list of devices: what it says of them
	// is what later ones are held to.
	for _, node := range reauthObservers {
		for _, v := range saasDeviceViews(run.c, devices, node, readAt) {
			_, seen := run.saasLast[node]
			if _, joined := logins[node]; !seen && !joined {
				run.saasPrev[v.id] = v
			}
		}
	}

	for _, cell := range cells {
		if run.viaLogin && !replayed[cell] {
			continue
		}

		login, isLogin := logins[cell]
		if isLogin {
			run.chance[cell] = run.keptByChance(step.Name, login, cell, devices, readAt)
		}

		checks = append(
			checks,
			run.cellChecks(
				step,
				cell,
				saasDeviceViews(run.c, devices, cell, readAt),
				prev,
				login,
				isLogin,
			)...)
	}

	deleted := run.deletedDevices(devices)
	checks = append(checks, r.filterChecks(t, step, devices, deleted)...)
	checks = append(checks, r.goneChecks(step, deleted)...)

	if !run.viaLogin && slices.Contains(askCompatTests, run.c.TestID) {
		checks = append(checks, r.askChecks(t, step, devices)...)
	}

	for i, ch := range checks {
		cell, name, _ := strings.Cut(ch.name, "/")
		if other := run.chance[cell].names; name == "name" && other != "" {
			checks[i].got = func() string {
				if got := ch.got(); got != other {
					return got
				}

				return ch.want
			}
		}
	}

	if r.clocked {
		checks = append(checks, run.drawnClientChecks(step, devices)...)
	}

	for alias, view := range step.Captures {
		if check, ok := r.profileCheck(alias, view); ok {
			checks = append(checks, check)
		}
	}

	if run.addrs != nil {
		checks = append(
			checks,
			stepCheck{"addresses-paired", "one to one", func() string {
				_, got := run.pairAddrs(step.Name, devices, readAt)

				return got
			}},
		)
	}

	run.hold(t, step.Name, checks)
	run.clients.see(step)

	if run.addrs != nil {
		run.addrs, _ = run.pairAddrs(step.Name, devices, readAt)
	}

	for _, cell := range cells {
		if want := saasDeviceViews(run.c, devices, cell, readAt); len(want) > 0 {
			if _, ok := run.saasFirst[cell]; !ok {
				run.saasFirst[cell] = want[0]
			}

			run.saasLast[cell] = want[0]
		}

		if got := r.hsViews(cell); len(got) > 0 {
			if _, ok := run.hsFirst[cell]; !ok {
				run.hsFirst[cell] = got[0]
			}

			run.hsLast[cell] = got[0]
		}
	}

	for _, d := range devices {
		run.saasPrev[d.ID] = saasDeviceView(run.c, d, readAt)
	}

	// The recorded name, so the later steps start from one state.
	for cell, c := range run.chance {
		views := r.hsViews(cell)
		if c.names == "" || renderNames(views) != c.names {
			continue
		}

		//nolint:gosec // an ID the server gave is never negative
		_, err := r.srv.State().RenameNode(types.NodeID(views[c.at].nodeID), c.kept)
		require.NoError(t, err)
		t.Logf("%s/%s: %s kept by chance", step.Name, cell, c.kept)
	}
}

// followLogins has every client whose login ended at an auth URL wait on it, as
// tailscaled does, and lets those whose login was accepted meanwhile go on. That is
// headscale's doing alone: nobody opens the URL.
func (run *reauthRun) followLogins(t *testing.T) {
	t.Helper()

	r := run.r

	for _, node := range slices.Sorted(maps.Keys(r.clients)) {
		if ended := r.clients[node].AwaitLogin(); ended != nil {
			run.waiting[node] = ended
		}
	}

	synctest.Wait()

	for _, node := range slices.Sorted(maps.Keys(run.waiting)) {
		select {
		case err := <-run.waiting[node]:
			delete(run.waiting, node)

			// Ended by the client itself, asked to start over, or refused.
			if err != nil {
				require.ErrorIs(t, r.clients[node].LoginRefused(err), err)

				continue
			}
		default:
			continue
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		require.NoError(t, r.clients[node].LoggedIn(ctx), node)
		cancel()

		r.awaitsLogin[node] = false
		r.remember(node)
	}
}

// hold runs a step's checks, less those [reauthNotCompared] leaves out, and
// holds headscale's own answer where [reauthDiffers] has one.
func (run *reauthRun) hold(t *testing.T, step string, checks []stepCheck) {
	t.Helper()

	prefix := run.c.TestID + "/" + step + "/"

	if run.ends != "" {
		checks = []stepCheck{ownersAsSaaS(checks)}
		run.skips[prefix+checks[0].name] = run.ends
	}

	checks = slices.DeleteFunc(checks, func(ch stepCheck) bool {
		i := slices.IndexFunc(reauthNotCompared, func(p string) bool {
			return strings.HasPrefix(prefix+ch.name, p)
		})
		if i >= 0 {
			run.leftOut[reauthNotCompared[i]] = true
		}

		return i >= 0
	})

	for _, ch := range checks {
		if want, ok := run.headscale[prefix+ch.name]; ok {
			checks = append(checks, stepCheck{ch.name + "/headscale", want, ch.got})
		}
	}

	if len(checks) > 0 {
		holdChecks(t, run.skips, prefix, checks, run.evaluated)
	}
}

// ownersAsSaaS is the one check of a step that ends a replay early. The step gives a
// device another owner than on SaaS; once it does not, the replay can go on.
func ownersAsSaaS(checks []stepCheck) stepCheck {
	return stepCheck{"owners", "as SaaS", func() string {
		for _, ch := range checks {
			if got := ch.got(); strings.HasSuffix(ch.name, "/owner") && got != ch.want {
				return ch.name + ": " + got
			}
		}

		return "as SaaS"
	}}
}

// holdLogin checks that a replayed login ran to its own end: an approved one
// was asked for approval and made no error, and no failed one leaves the
// answer to an earlier login as its last.
func holdLogin(
	t *testing.T,
	step string,
	err error,
	attempts []testcapture.RegisterAttempt,
	approved bool,
) {
	t.Helper()

	if approved {
		require.NoError(t, err, "%s: approved login", step)
		require.True(
			t,
			slices.ContainsFunc(attempts, func(a testcapture.RegisterAttempt) bool {
				return a.AuthURL != ""
			}),
			"%s: the login was let in without approval",
			step,
		)
	}

	if err != nil {
		require.NotEqual(t, "accepted", lastOutcome(attempts), "%s: %v", step, err)
	}
}

// deletedDevices are the devices SaaS listed in an earlier step and lists no
// more.
func (run *reauthRun) deletedDevices(devices []saasDevice) []deviceView {
	deleted := maps.Clone(run.saasPrev)
	for _, d := range devices {
		delete(deleted, d.ID)
	}

	return slices.Collect(maps.Values(deleted))
}

// goneChecks compares how many deleted devices each observer still lists.
func (r *stepReplay) goneChecks(
	step testcapture.Step,
	deleted []deviceView,
) []stepCheck {
	listed := func(nm *netmap.NetworkMap, ids []tailcfg.NodeID) string {
		if nm == nil {
			return "no netmap"
		}

		n := 0

		for _, p := range nm.Peers {
			if slices.Contains(ids, p.ID()) {
				n++
			}
		}

		return strconv.Itoa(n)
	}

	saasIDs := make([]tailcfg.NodeID, len(deleted))
	for i, v := range deleted {
		saasIDs[i] = v.nodeID
	}

	var checks []stepCheck

	for _, obs := range reauthObservers {
		view, captured := step.Captures[obs]
		if !captured || len(deleted) == 0 {
			continue
		}

		checks = append(
			checks,
			stepCheck{obs + "/gone", listed(view.Netmap, saasIDs), func() string {
				var ids []tailcfg.NodeID

				for alias, made := range r.made {
					for _, id := range made {
						if !slices.ContainsFunc(
							r.hsViews(alias),
							func(v deviceView) bool { return v.id == id },
						) {
							n, _ := strconv.ParseInt(id, 10, 64)
							ids = append(ids, tailcfg.NodeID(n))
						}
					}
				}

				return listed(r.clients[obs].Netmap(), ids)
			}},
		)
	}

	return checks
}

// firstNode is the first node on cell's machine, or with first unset the
// others.
func (run *reauthRun) firstNode(cell string, first bool) []deviceView {
	return slices.DeleteFunc(run.r.hsViews(cell), func(v deviceView) bool {
		return (v.id == run.hsFirst[cell].id) != first
	})
}

// renderSecondNode describes the nodes beside cell's first one.
func (run *reauthRun) renderSecondNode(cell string) string {
	views := run.firstNode(cell, false)
	if len(views) == 0 {
		return "none"
	}

	return renderEach(views, func(v deviceView) string {
		return fmt.Sprintf(
			"%s, first's node key %t, peer %s",
			v.owner,
			slices.ContainsFunc(
				run.firstNode(cell, true),
				func(f deviceView) bool { return f.nodeKey == v.nodeKey },
			),
			renderPeers([]deviceView{v}, run.r.clients["obs"].Netmap()),
		)
	})
}

// cellChecks builds one cell's checks for a step; want is SaaS's view of
// the cell's devices.
//
//nolint:gocyclo // one check after the other
func (run *reauthRun) cellChecks(
	step testcapture.Step,
	cell string,
	want []deviceView,
	prev before,
	login testcapture.Action,
	isLogin bool,
) []stepCheck {
	r := run.r
	got := func() []deviceView { return r.hsViews(cell) }

	var checks []stepCheck

	// The device SaaS has is held as ever, and the one headscale makes beside
	// it on its own.
	second := cell + "/second-node"

	at := run.c.TestID + "/" + step.Name + "/"
	_, made := run.headscale[at+second]
	shared := made || slices.Contains(reauthNotCompared, at+cell+"/peer-key-obs")

	if made && !run.viaLogin {
		got = func() []deviceView { return run.firstNode(cell, true) }

		checks = append(checks, stepCheck{second, "none", func() string {
			return run.renderSecondNode(cell)
		}})
	}

	check := func(name, want string, got func() string) {
		if run.viaLogin {
			name = "login-" + name
		}

		checks = append(checks, stepCheck{cell + "/" + name, want, got})
	}

	first, ok := run.saasFirst[cell]
	if !ok && len(want) > 0 {
		first = want[0]
	}

	check("devices", renderDevices(want, first), func() string {
		views := got()

		f, ok := run.hsFirst[cell]
		if !ok && len(views) > 0 {
			f = views[0]
		}

		return renderDevices(views, f)
	})
	check("owner", renderOwners(want), func() string { return renderOwners(got()) })
	check("created-by", renderUsers(want), func() string { return renderUsers(got()) })

	if run.viaLogin {
		if len(want) > 0 &&
			!slices.ContainsFunc(want, func(v deviceView) bool { return !v.tagged }) {
			check(
				"expiry",
				renderExpiry(want, run.saasPrev),
				func() string { return renderExpiry(got(), prev.views) },
			)
		}

		return append(checks, run.observerChecks(step, cell, want, prev, got, false)...)
	}

	restarted := slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
		return (a.Kind == "restart" || a.Kind == "moved") && a.Node == cell
	})
	whole := wholeDevice(run.c.TestID)

	// The outcome stops at the first answer, and a restart in the same step
	// comes before the login's.
	if isLogin && whole {
		check("last-outcome", lastOutcome(step.Register[cell]), func() string {
			return lastOutcome(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
		})
	}

	// A client whose last login was refused asks for nothing when it restarts.
	if isLogin || restarted && whole && len(step.Register[cell]) > 0 {
		check("outcome", registerOutcome(step.Register[cell]), func() string {
			return registerOutcome(
				r.clients[cell].RegisterAttempts()[prev.attempts[cell]:],
			)
		})
	}

	if slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
		return a.Kind == "break_tcp_conns" && a.Node == cell
	}) && whole {
		const refused = "initial fetch failed 404: node not found"

		check(
			"stream-refused",
			strconv.FormatBool(strings.Contains(step.Note, refused)),
			func() string {
				return strconv.FormatBool(
					strings.Contains(fmt.Sprint(r.clients[cell].PollErr()), refused),
				)
			},
		)
	}

	// Tailscale's client goes on asking how its login ended, the replay's asks once.
	waits := tagRefusal(step.Register[cell])
	if !isLogin && !restarted && whole && waits != "" {
		check("waiting-refusal", waits, func() string {
			return tagRefusal(r.clients[cell].RegisterAttempts())
		})
	}

	refusal := refusedBy(step.Register[cell])
	if (isLogin || restarted) && whole && refusal != "" {
		check("refused-by", refusal, func() string {
			return refusedBy(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
		})
	}

	if isLogin {
		words := refusalWords(step.Register[login.Node])
		check("refusal-words", words, func() string {
			ours := refusalWords(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
			if slices.Contains(refusalPairs[words], ours) {
				return words
			}

			return ours
		})
		check("tag-refusal", tagRefusal(step.Register[login.Node]), func() string {
			return tagRefusal(r.clients[cell].RegisterAttempts()[prev.attempts[cell]:])
		})
	}

	if slices.ContainsFunc(
		want,
		func(v deviceView) bool { _, ok := run.saasPrev[v.id]; return ok },
	) {
		check(
			"node-key",
			renderNodeKeys(want, run.saasPrev),
			func() string { return renderNodeKeys(got(), prev.views) },
		)
	}

	check(
		"expiry",
		renderExpiry(want, run.saasPrev),
		func() string { return renderExpiry(got(), prev.views) },
	)
	check(
		"expires",
		renderDeadlines(want),
		func() string { return renderDeadlines(got()) },
	)

	saasSet := step.At

	for _, a := range step.Actions {
		if node, ok := setsExpiry(a); ok && node == cell {
			saasSet = step.At.Add(time.Duration(a.OffsetMS) * time.Millisecond)
		}
	}

	recorded := expiryDistances(want, run.saasPrev, saasSet, 0)

	check("expires-in", strings.Join(recorded, "; "), func() string {
		return sameDistances(
			recorded,
			expiryDistances(got(), prev.views, r.expirySet[cell], r.askedCut[cell]),
		)
	})
	check(
		"expiry-switch",
		renderSwitches(want),
		func() string { return renderSwitches(got()) },
	)
	check(
		"ephemeral",
		renderEphemeral(want),
		func() string { return renderEphemeral(got()) },
	)

	self := step.Captures[cell]

	if whole {
		checks = append(
			checks,
			r.wholeChecks(cell, self, keyReplaced(step, cell), want, got, shared)...)

		check(
			"addresses",
			renderKeptAddresses(want, run.saasPrev, run.saasLast[cell]),
			func() string {
				return renderKeptAddresses(got(), prev.views, run.hsLast[cell])
			},
		)
	}

	return append(checks, run.observerChecks(step, cell, want, prev, got, restarted)...)
}

// observerChecks are the checks on what the observers have of cell's devices.
func (run *reauthRun) observerChecks(
	step testcapture.Step,
	cell string,
	want []deviceView,
	prev before,
	got func() []deviceView,
	restarted bool,
) []stepCheck {
	r := run.r
	self := step.Captures[cell]

	var checks []stepCheck

	add := func(name, want string, got func() string) {
		checks = append(checks, stepCheck{cell + "/" + name, want, got})
	}

	for _, obs := range reauthObservers {
		view, captured := step.Captures[obs]
		if !captured || obs == cell {
			continue
		}

		add("peer-"+obs, renderPeers(want, view.Netmap), func() string {
			return renderPeers(got(), r.clients[obs].Netmap())
		})

		if wholeDevice(run.c.TestID) {
			add("served-"+obs, renderServed(want, view.Netmap), func() string {
				return renderServed(got(), r.clients[obs].Netmap())
			})
		}

		if self.Netmap == nil {
			continue
		}

		if peerKeyState(view.Netmap, self.Netmap) == "stale" {
			// The device went on to another key, its client did not.
			add("online-"+obs, renderOnline(want, view.Netmap), func() string {
				return renderOnline(got(), r.clients[obs].Netmap())
			})
		}

		if self.BackendState == "Running" {
			add("peer-key-"+obs, peerKeyState(view.Netmap, self.Netmap), func() string {
				return peerKeyState(r.clients[obs].Netmap(), r.clients[cell].Netmap())
			})
		}

		if restarted && run.prevCaptures[obs].Netmap != nil {
			selfID := self.Netmap.SelfNode.ID()
			saas := discoChange(
				peerDisco(run.prevCaptures[obs].Netmap, selfID),
				peerDisco(view.Netmap, selfID),
			)

			add("disco-"+obs, saas, func() string {
				nm := r.clients[cell].Netmap()
				views := got()

				i := slices.IndexFunc(views, func(v deviceView) bool {
					return nm != nil && v.nodeID == nm.SelfNode.ID()
				})
				if i < 0 {
					return "no device"
				}

				v := views[i]

				return discoChange(
					prev.disco[obs+"/"+v.id],
					peerDisco(r.clients[obs].Netmap(), v.nodeID),
				)
			})
		}
	}

	return checks
}

// wholeChecks are the checks of a [wholeDevice] capture on the cell itself.
func (r *stepReplay) wholeChecks(
	cell string,
	self testcapture.Node,
	replaced bool,
	want []deviceView,
	got func() []deviceView,
	shared bool,
) []stepCheck {
	var checks []stepCheck

	for name, render := range map[string]func([]deviceView) string{
		"name":      renderNames,
		"approved":  renderApproved,
		"announced": renderAnnounced,
		"routes":    renderRoutes,
	} {
		checks = append(checks, stepCheck{cell + "/" + name, render(want), func() string {
			return render(got())
		}})
	}

	if state := self.BackendState; state == "Running" || state == "NeedsMachineAuth" {
		saas := func(n tailcfg.NodeView) string {
			if replaced {
				return "old node key"
			}

			alias, _ := r.saasAlias(n.ID())

			return alias
		}

		var saasSelf string
		if self.Netmap != nil && self.Netmap.SelfNode.Valid() {
			saasSelf = saas(self.Netmap.SelfNode)
		}

		want := renderSelf(self.Netmap, saas)
		checks = append(
			checks,
			stepCheck{cell + "/self", want, func() string {
				return renderSelf(
					r.clients[cell].Netmap(),
					r.selfLabel(cell, saasSelf, shared),
				)
			}},
			stepCheck{cell + "/self-expires", selfExpires(self.Netmap), func() string {
				return selfExpires(r.clients[cell].Netmap())
			}},
		)
	}

	return checks
}

// selfLabel names the node a client on cell is told it is, and says when its
// node key is not the one stored. Of nodes that share a node key headscale
// picks one at random, so where that is known (shared) any of them goes by saas,
// the name SaaS's client was told.
func (r *stepReplay) selfLabel(
	cell string,
	saas string,
	shared bool,
) func(tailcfg.NodeView) string {
	return func(self tailcfg.NodeView) string {
		views := r.hsViews(cell)

		i := slices.IndexFunc(
			views,
			func(v deviceView) bool { return v.nodeID == self.ID() },
		)

		switch {
		case i < 0 && slices.Contains(
			r.made[cell],
			strconv.FormatInt(int64(self.ID()), 10),
		):
			// Deleted while the client was away, so it still shows it.
			return r.hsLabel(cell, self.ID())
		case i < 0:
			return "another machine's node"
		case views[i].nodeKey != self.Key().String():
			return "old node key"
		case slices.ContainsFunc(views, func(v deviceView) bool {
			return v.nodeID != self.ID() && v.nodeKey == views[i].nodeKey
		}):
			if !shared {
				return "one of two on its node key"
			}

			return saas
		}

		r.remember(cell)

		return r.hsLabel(cell, self.ID())
	}
}

// stepCells returns the nodes a step acts on, in order, and the last login
// each made. A step that names none, such as a key deletion, acts on every
// captured node that is not an observer.
func stepCells(step testcapture.Step) ([]string, map[string]testcapture.Action) {
	var cells []string

	logins := map[string]testcapture.Action{}

	add := func(node string) {
		if !slices.Contains(cells, node) {
			cells = append(cells, node)
		}
	}

	for _, a := range step.Actions {
		switch a.Kind {
		case "join", "relogin", "login", "switch_profile":
			add(a.Node)
			logins[a.Node] = a
		case "restart":
			add(a.Node)

			// A tsnet program logs in with its key on every start.
			if a.Key != "" {
				logins[a.Node] = a
			}
		case "cli", "logout", "retire":
			add(a.Node)
		case "api":
			if strings.HasPrefix(a.Path, "/device/") {
				label := strings.TrimPrefix(a.Path, "/device/{device:")
				label, _, _ = strings.Cut(label, "}")
				alias, _, _ := strings.Cut(label, "#")
				add(alias)
			}
		}
	}

	if len(cells) == 0 {
		for _, node := range slices.Sorted(maps.Keys(step.Captures)) {
			if !slices.Contains(reauthObservers, node) {
				add(node)
			}
		}
	}

	return cells, logins
}

// loginReplayable reports whether via=login replays a as an interactive
// login: a join, a new profile, or a relogin that starts a new login (forced,
// or after a logout), made with a user's untagged key and accepted by SaaS.
// A key's refusal says nothing about who may approve a login.
func loginReplayable(
	step testcapture.Step,
	a testcapture.Action,
	keyTags map[string][]string,
	loggedOut bool,
) bool {
	switch a.Kind {
	case "join", "login":
	case "relogin":
		if !a.Force && !loggedOut {
			return false
		}
	default:
		return false
	}

	tags, minted := keyTags[a.Key]

	return minted && len(tags) == 0 && step.Result == "observed" &&
		strings.HasSuffix(registerOutcome(step.Register[a.Node]), "accepted")
}

// tagRefusal is the text of a login's answer refusing its tags or its key's:
// a client shows it as it is, so unlike other refusals its words are
// compared.
func tagRefusal(attempts []testcapture.RegisterAttempt) string {
	for _, a := range attempts {
		if strings.Contains(a.Err, "requested tags") ||
			strings.Contains(a.Err, "non-existent tag") {
			return a.Err
		}
	}

	return ""
}

// refusalPairs lists what headscale says where SaaS refuses a login in the words
// of the key, if it means the same.
var refusalPairs = map[string][]string{
	"invalid key: API key ID not valid": {
		"authkey already used",
		"authkey expired",
		"authkey revoked",
	},
	"invalid key: API key does not exist": {
		"invalid pre auth key",
	},
}

var keyID = regexp.MustCompile(`key \S+ not valid`)

// refusalWords is the first refusal of a login, without the ID of its key.
func refusalWords(attempts []testcapture.RegisterAttempt) string {
	for _, a := range attempts {
		if a.Err == "" || strings.Contains(a.Err, "context canceled") ||
			strings.Contains(a.Err, unexpectedAuthURL) {
			continue
		}

		return keyID.ReplaceAllString(a.Err, "key ID not valid")
	}

	return "none"
}

// registerOutcome reads a login's register exchanges up to the answer that
// ends it: "node-key-expired" for each answer asking for a new node key,
// then "accepted", "refused", "auth-url", or "waits" for a device nobody has
// approved. Errors of a login the client cancelled to start another are
// skipped.
func registerOutcome(attempts []testcapture.RegisterAttempt) string {
	var out []string

	// A refusal's answer says the device is not authorized too.
	last := "unanswered"

	for _, a := range attempts {
		switch {
		case strings.Contains(a.Err, "context canceled"):
		case a.Err != "":
			return strings.Join(append(out, "refused"), ", ")
		case a.AuthURL != "":
			return strings.Join(append(out, "auth-url"), ", ")
		case a.NodeKeyExpired != nil && *a.NodeKeyExpired:
			out = append(out, "node-key-expired")
		case a.MachineAuthorized != nil && *a.MachineAuthorized:
			return strings.Join(append(out, "accepted"), ", ")
		case a.MachineAuthorized != nil:
			last = "waits"
		}
	}

	return strings.Join(append(out, last), ", ")
}

// refusedBy is what refused a client: an HTTP status, after which it asks again, or the
// error in an answer, which ends the login.
func refusedBy(attempts []testcapture.RegisterAttempt) string {
	for _, a := range attempts {
		_, status, ok := strings.Cut(a.Err, "register request: http ")
		if ok {
			code, _, _ := strings.Cut(status, ":")

			return "HTTP " + code
		}

		if a.Err != "" && !strings.Contains(a.Err, "context canceled") {
			return "answer"
		}
	}

	return ""
}

// tellRefusal adds to a refused login's register answers the refusal that only
// the client's own message has: the client's log was read before it came.
func tellRefusal(step testcapture.Step) {
	if step.Result != "expected-refusal" {
		return
	}

	_, logins := stepCells(step)
	for node := range logins {
		answers, text := step.Register[node], step.Captures[node].ErrMessage
		if text == "" || len(answers) == 0 || lastOutcome(answers) != "waits" {
			continue
		}

		step.Register[node] = append(answers, testcapture.RegisterAttempt{Err: text})
	}
}

// retireCells has each machine of a capture of ordered cells leave before the next cell:
// the probe did so between two steps, and recorded only that the next device order lacks it.
func retireCells(c *testcapture.Capture) {
	machine := func(label string) string {
		alias, _, _ := strings.Cut(
			strings.Trim(strings.TrimPrefix(label, "{device:"), "}"),
			"#",
		)

		return alias
	}

	var last []string

	for i := range c.Steps {
		step := &c.Steps[i]

		at := slices.IndexFunc(
			step.Actions,
			func(a testcapture.Action) bool { return a.Kind == "device-order" },
		)
		if at < 0 {
			continue
		}

		var now []string
		for _, label := range step.Actions[at].Args {
			now = append(now, machine(label))
		}

		for _, m := range slices.Compact(slices.Sorted(slices.Values(last))) {
			if !slices.Contains(now, m) {
				step.Actions = slices.Insert(
					step.Actions,
					0,
					testcapture.Action{Kind: "retire", Node: m},
				)
			}
		}

		last = now
	}
}

// lastOutcome is the server's last answer to a login. tailscaled goes on
// trying after a refusal, so what follows may hold no answer.
func lastOutcome(attempts []testcapture.RegisterAttempt) string {
	last := "unanswered"

	for _, a := range attempts {
		switch {
		case strings.Contains(a.Err, "context canceled"),
			strings.Contains(a.Err, unexpectedAuthURL):
		case keyRefusal(a.Err):
			last = "key refused"
		case a.Err != "":
			last = "failed"
		case a.AuthURL != "":
			last = "auth-url"
		case a.NodeKeyExpired != nil && *a.NodeKeyExpired && last == "key refused":
			// The client asked with its old key again, and tries the refused one next.
		case a.MachineAuthorized != nil && *a.MachineAuthorized:
			last = "accepted"
		case a.MachineAuthorized != nil:
			last = "waits"
		}
	}

	return last
}

// keyRefusal reports whether a login's error is the server's refusal of its
// auth key, as SaaS or headscale words it, and not a fault on the way.
func keyRefusal(err string) bool {
	return slices.ContainsFunc(
		[]string{"invalid key: ", "invalid pre auth key", "authkey"},
		func(s string) bool { return strings.Contains(err, s) },
	)
}

// stepDeviceRead returns the step's last device list and when SaaS read it.
func stepDeviceRead(step testcapture.Step) ([]saasDevice, time.Time, bool) {
	for _, a := range slices.Backward(step.Actions) {
		if a.Kind != "api" || a.Method != http.MethodGet ||
			!strings.HasPrefix(a.Path, "/tailnet/-/devices") {
			continue
		}

		var out struct {
			Devices []saasDevice `json:"devices"`
		}

		if json.Unmarshal(a.Response, &out) != nil {
			return nil, time.Time{}, false
		}

		return out.Devices, step.At.Add(
			time.Duration(a.OffsetMS) * time.Millisecond,
		), true
	}

	return nil, time.Time{}, false
}

// deviceView is one device as the checks read it, from a SaaS device list
// or headscale's NodeStore.
type deviceView struct {
	id        string // SaaS label or headscale node ID
	nodeID    tailcfg.NodeID
	tagged    bool
	owner     string
	user      string    // SaaS's device user; headscale's CreatedByUserID
	expiry    string    // "disabled", "past" or "future"
	expires   string    // the raw expiry, to tell a renewal from no change
	deadline  string    // "none" or "set": whether a time is kept, key expiry on or off
	expiresAt time.Time // that time
	switchOff bool      // keyExpiryDisabled, apart from any time
	ephemeral bool
	nodeKey   string
	addrs     string
	ips       []netip.Addr
	name      string // the MagicDNS label
	announced string
	routes    string // the enabled routes, announced or not
	approved  bool   // device approval, always true with approval off
}

// saasDeviceViews returns the devices on cell's machine in join order: the
// first device, then "#2" onward.
func saasDeviceViews(
	c *testcapture.Capture,
	devices []saasDevice,
	cell string,
	at time.Time,
) []deviceView {
	var out []deviceView

	for _, d := range devices {
		if d.MachineKey == "{machine:"+cell+"}" {
			out = append(out, saasDeviceView(c, d, at))
		}
	}

	slices.SortFunc(out, func(a, b deviceView) int {
		return cmp.Or(cmp.Compare(len(a.id), len(b.id)), strings.Compare(a.id, b.id))
	})

	return out
}

func saasDeviceView(c *testcapture.Capture, d saasDevice, at time.Time) deviceView {
	expiry := "disabled"

	var ips []netip.Addr

	for _, s := range d.Addresses {
		addr, err := netip.ParseAddr(s)
		if err == nil {
			ips = append(ips, addr)
		}
	}

	exp, err := time.Parse(time.RFC3339, d.Expires)

	deadline := "none"
	if err == nil && !exp.IsZero() {
		deadline = "set"
	} else {
		exp = time.Time{}
	}

	if err == nil && !d.KeyExpiryDisabled {
		expiry = "future"
		if exp.Before(at) {
			expiry = "past"
		}
	}

	return deviceView{
		id:        d.ID,
		nodeID:    c.NodeIDs[deviceLabelAlias(d.ID)],
		tagged:    len(d.Tags) > 0,
		owner:     saasOwner(d),
		user:      saasDeviceUser(d.User),
		expiry:    expiry,
		expires:   d.Expires,
		deadline:  deadline,
		expiresAt: exp,
		switchOff: d.KeyExpiryDisabled,
		ephemeral: d.IsEphemeral,
		nodeKey:   d.NodeKey,
		addrs:     sortedStrings(d.Addresses),
		ips:       ips,
		name:      firstLabel(d.Name),
		announced: sortedStrings(d.AdvertisedRoutes),
		routes:    sortedStrings(d.EnabledRoutes),
		approved:  d.Authorized,
	}
}

// saasDeviceUser names a SaaS device's user as [stepReplay.hsViews] names a
// creator, so a user the capture does not map is not read as none.
func saasDeviceUser(email string) string {
	if email == "" {
		return "none"
	}

	if name, ok := captureUserNames[email]; ok {
		return "user " + name
	}

	return "unmapped " + email
}

// deviceLabelAlias turns "{device:x#2}" into "x#2".
func deviceLabelAlias(label string) string {
	return strings.TrimSuffix(strings.TrimPrefix(label, "{device:"), "}")
}

// hsViews returns the nodes on alias's machine in join order.
func (r *stepReplay) hsViews(alias string) []deviceView {
	nodes := r.machineNodes(alias)
	out := make([]deviceView, 0, len(nodes))

	for _, nv := range nodes {
		v := deviceView{
			id:        nv.StringID(),
			nodeID:    nv.ID().NodeID(),
			tagged:    nv.IsTagged(),
			expiry:    "disabled",
			deadline:  "none",
			switchOff: nv.KeyExpiryDisabled(),
			ephemeral: nv.IsEphemeral(),
			nodeKey:   nv.NodeKey().String(),
			addrs:     sortedStrings(nv.IPsAsString()),
			ips:       nv.IPs(),
			name:      nv.GivenName(),
			announced: sortedStrings(
				util.PrefixesToString(nv.AnnouncedRoutes().AsSlice()),
			),
			routes: sortedStrings(
				util.PrefixesToString(nv.ApprovedRoutes().AsSlice()),
			),
			approved: nv.Approved(),
		}

		v.user = "none"
		if id, ok := nv.CreatedByUserID().GetOk(); ok {
			v.user = fmt.Sprintf("unmapped %d", id)

			for name, u := range r.users {
				if u.ID == id {
					v.user = "user " + name
				}
			}
		}

		if v.tagged {
			v.owner = "tags " + sortedStrings(nv.Tags().AsSlice())
		} else {
			v.owner = "user " + nv.User().Name()
		}

		if exp, ok := nv.Expiry().GetOk(); ok && !exp.IsZero() {
			v.deadline, v.expiresAt = "set", exp
		}

		if exp, ok := nv.KeyExpiry(); ok && !exp.IsZero() {
			v.expires = exp.String()

			v.expiry = "future"
			if exp.Before(time.Now()) {
				v.expiry = "past"
			}
		}

		out = append(out, v)
	}

	return out
}

func renderDevices(views []deviceView, first deviceView) string {
	kept := slices.ContainsFunc(views, func(v deviceView) bool {
		return v.id == first.id && v.addrs == first.addrs
	})

	return fmt.Sprintf("devices %d, first kept %t", len(views), kept)
}

// renderKeptAddresses gives whether each device kept its addresses, and which of
// a new one's addresses and node key are those of last, the machine's oldest
// device before the step, deleted or not.
func renderKeptAddresses(
	views []deviceView,
	prev map[string]deviceView,
	last deviceView,
) string {
	from := func(reused bool) string {
		if reused {
			return "reused"
		}

		return "fresh"
	}

	address := func(v deviceView, is4 bool) string {
		i := slices.IndexFunc(
			v.ips,
			func(addr netip.Addr) bool { return addr.Is4() == is4 },
		)
		if i < 0 {
			return "absent"
		}

		return from(slices.Contains(last.ips, v.ips[i]))
	}

	return renderEach(views, func(v deviceView) string {
		p, had := prev[v.id]

		switch {
		case had && p.addrs == v.addrs:
			return "kept"
		case had:
			return "changed"
		default:
			return fmt.Sprintf(
				"new: IPv4 %s, IPv6 %s, node key %s",
				address(v, true),
				address(v, false),
				from(v.nodeKey == last.nodeKey),
			)
		}
	})
}

func renderOwners(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.owner })
}

// renderUsers gives each device's user: headscale's createdBy stands for
// SaaS's device user.
func renderUsers(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.user })
}

func renderNodeKeys(views []deviceView, prev map[string]deviceView) string {
	return renderEach(views, func(v deviceView) string {
		p, ok := prev[v.id]

		switch {
		case !ok:
			return "new"
		case p.nodeKey == v.nodeKey:
			return "kept"
		default:
			return "rotated"
		}
	})
}

// renderExpiry gives each device's expiry class; a future expiry also says
// whether the step moved it.
func renderExpiry(views []deviceView, prev map[string]deviceView) string {
	return renderEach(views, func(v deviceView) string {
		p, ok := prev[v.id]
		if v.expiry != "future" || !ok || p.expiry != "future" {
			return v.expiry
		}

		if p.expires == v.expires {
			return "future, unchanged"
		}

		return "future, renewed"
	})
}

// renderDeadlines gives whether each device keeps an expiry time, which
// Tailscale reports apart from the key expiry switch.
func renderDeadlines(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.deadline })
}

// expiryDistances gives how long after set, when the step's last action that can
// set one ran, each device's expiry is, or that the step did not move it. A
// request the replay shortened gets cut back.
func expiryDistances(
	views []deviceView,
	prev map[string]deviceView,
	set time.Time,
	cut time.Duration,
) []string {
	out := make([]string, len(views))

	for i, v := range views {
		p, had := prev[v.id]

		switch {
		case v.expiresAt.IsZero():
			out[i] = "none"
		case had && p.expiresAt.Equal(v.expiresAt):
			out[i] = "unchanged"
		default:
			out[i] = (v.expiresAt.Sub(set) + cut).Round(time.Second).String()
		}
	}

	return out
}

// expiryTolerance is how far two distances may be apart: a recorded one starts
// when the client was started, and Tailscale answers seconds later.
const expiryTolerance = 30 * time.Second

// sameDistances is got, with each distance close to the recorded one as recorded.
func sameDistances(recorded, got []string) string {
	for i := range min(len(recorded), len(got)) {
		w, errWant := time.ParseDuration(recorded[i])
		g, errGot := time.ParseDuration(got[i])

		if errWant == nil && errGot == nil && (w-g).Abs() <= expiryTolerance {
			got[i] = recorded[i]
		}
	}

	return strings.Join(got, "; ")
}

// renderSwitches gives each device's key expiry switch as sent, whether or
// not it keeps a time.
func renderSwitches(views []deviceView) string {
	return renderEach(views, func(v deviceView) string {
		if v.switchOff {
			return "off"
		}

		return "on"
	})
}

func renderNames(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.name })
}

func renderApproved(views []deviceView) string {
	return renderEach(
		views,
		func(v deviceView) string { return strconv.FormatBool(v.approved) },
	)
}

func renderRoutes(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.routes })
}

func renderAnnounced(views []deviceView) string {
	return renderEach(views, func(v deviceView) string { return v.announced })
}

// renderServed gives the routes an observer is sent for each device.
func renderServed(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(
		views,
		func(v deviceView) string { return servedRoutes(peerByID(nm, v.nodeID)) },
	)
}

func renderOnline(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(views, func(v deviceView) string {
		p, missing := peerByID(nm, v.nodeID)
		if missing != "" {
			return missing
		}

		return "online " + strconv.FormatBool(p.Online().Get())
	})
}

// selfExpires is whether a client is told that its node key expires: a client whose key
// has a date in the past must log in, one without a date runs.
func selfExpires(nm *netmap.NetworkMap) string {
	if nm == nil || !nm.SelfNode.Valid() {
		return "no self"
	}

	return strconv.FormatBool(!nm.SelfNode.KeyExpiry().IsZero())
}

// renderSelf gives what a client was told of itself: a device that waits for
// approval sees no peers.
func renderSelf(
	nm *netmap.NetworkMap,
	label func(tailcfg.NodeView) string,
) string {
	if nm == nil || !nm.SelfNode.Valid() {
		return "no self"
	}

	return fmt.Sprintf(
		"%s, approved %t, sees peers %t",
		label(nm.SelfNode),
		nm.SelfNode.MachineAuthorized(),
		len(nm.Peers) > 0,
	)
}

func renderEphemeral(views []deviceView) string {
	return renderEach(
		views,
		func(v deviceView) string { return strconv.FormatBool(v.ephemeral) },
	)
}

// renderPeers gives how an observer sees each device: absent, expired or
// valid, and whether headscale sent it a node key the device has no more. A
// SaaS device's key is a label, which a map does not hold.
func renderPeers(views []deviceView, nm *netmap.NetworkMap) string {
	return renderEach(views, func(v deviceView) string {
		p, missing := peerByID(nm, v.nodeID)

		switch {
		case missing != "":
			return missing
		case strings.HasPrefix(v.nodeKey, "nodekey:") && p.Key().String() != v.nodeKey:
			return "old node key"
		case p.Expired():
			return "expired"
		default:
			return "valid"
		}
	})
}

func renderEach(views []deviceView, f func(deviceView) string) string {
	out := make([]string, len(views))
	for i, v := range views {
		out[i] = f(v)
	}

	return strings.Join(out, "; ")
}

// peerKeyState reports whether the observer's peer entry for a node holds
// the node key the node itself uses.
func peerKeyState(observer, self *netmap.NetworkMap) string {
	if self == nil || !self.SelfNode.Valid() {
		return "no self"
	}

	p, missing := peerByID(observer, self.SelfNode.ID())
	if missing != "" {
		return missing
	}

	if p.Key() == self.SelfNode.Key() {
		return "current"
	}

	return "stale"
}

func peerDisco(nm *netmap.NetworkMap, id tailcfg.NodeID) string {
	p, missing := peerByID(nm, id)
	if missing != "" {
		return missing
	}

	return p.DiscoKey().String()
}

func discoChange(before, after string) string {
	switch {
	case strings.HasPrefix(after, "discokey:") && before == after:
		return "kept"
	case strings.HasPrefix(after, "discokey:") && strings.HasPrefix(before, "discokey:"):
		return "rotated"
	default:
		return before + " -> " + after
	}
}

// keyChecks compares each key SaaS read back in the step: valid, invalid
// (spent, revoked or expired) or absent.
func (r *stepReplay) keyChecks(step testcapture.Step) []stepCheck {
	var checks []stepCheck

	for _, a := range step.Actions {
		label, ok := strings.CutPrefix(a.Path, "/tailnet/-/keys/{key:")
		if a.Kind != "api" || a.Method != http.MethodGet || !ok {
			continue
		}

		// A member may read no keys, so his refused read says nothing about
		// the key.
		if a.Status != http.StatusOK && a.Principal != "admin" {
			continue
		}

		label = strings.TrimSuffix(label, "}")

		want := "absent"

		if a.Status == http.StatusOK {
			var k struct {
				Invalid bool      `json:"invalid"`
				Expires time.Time `json:"expires"`
			}

			want = "valid"
			if json.Unmarshal(a.Response, &k) == nil && k.Invalid {
				want = "invalid"
			}

			// SaaS gives the expiry in whole seconds, so a read that close to it
			// does not tell which of the two came first.
			read := step.At.Add(time.Duration(a.OffsetMS) * time.Millisecond)
			if read.Sub(k.Expires).Abs() < time.Second {
				continue
			}
		}

		checks = append(checks, stepCheck{"key:" + label, want, func() string {
			pak, err := r.srv.State().GetPreAuthKeyByID(r.keyIDs[label])

			switch {
			case err != nil:
				return "absent"
			case pak.Validate() != nil:
				return "invalid"
			default:
				return "valid"
			}
		}})
	}

	return checks
}

// saasDeviceAddrs names each SaaS device by its addresses.
func saasDeviceAddrs(devices []saasDevice) map[netip.Addr]string {
	out := map[netip.Addr]string{}

	for _, d := range devices {
		for _, s := range d.Addresses {
			addr, err := netip.ParseAddr(s)
			if err == nil {
				out[addr] = deviceLabelAlias(d.ID)
			}
		}
	}

	return out
}

// filterChecks compares each captured observer's packet filter, as source
// devices, ports and the observer's address family per rule. Whether it still
// lets in the addresses of deleted devices is a check of its own.
func (r *stepReplay) filterChecks(
	t *testing.T,
	step testcapture.Step,
	devices []saasDevice,
	deleted []deviceView,
) []stepCheck {
	t.Helper()

	saasNames := saasDeviceAddrs(devices)

	stale := func(p netip.Prefix) bool {
		return p.IsSingleIP() && saasNames[p.Addr()] == "" &&
			slices.ContainsFunc(deleted, func(v deviceView) bool {
				return slices.Contains(v.ips, p.Addr())
			})
	}

	var checks []stepCheck

	for _, obs := range reauthObservers {
		view, ok := step.Captures[obs]
		if !ok {
			continue
		}

		var (
			want []string
			gone int
		)

		for _, rule := range view.PacketFilterRules {
			var srcs []netip.Prefix

			for _, s := range rule.SrcIPs {
				pfxs, err := parseDstPrefixes(s)
				require.NoError(t, err, "%s: %s filter source", step.Name, obs)

				srcs = append(srcs, pfxs...)
			}

			all := len(srcs)
			srcs = slices.DeleteFunc(srcs, stale)
			gone += all - len(srcs)

			if len(srcs) == 0 {
				continue
			}

			for _, dp := range rule.DstPorts {
				dsts, err := parseDstPrefixes(dp.IP)
				require.NoError(t, err, "%s: %s filter destination", step.Name, obs)

				for _, dst := range dsts {
					want = append(
						want,
						familyLines(srcs, saasNames, dst, dp.Ports, view.Netmap)...,
					)
				}
			}
		}

		checks = append(
			checks,
			stepCheck{
				obs + "/filter-deleted",
				strconv.FormatBool(gone > 0),
				func() string {
					nm := r.clients[obs].Netmap()
					if nm == nil {
						return "no netmap"
					}

					names := r.addrNames()

					return strconv.FormatBool(slices.ContainsFunc(
						nm.PacketFilter,
						func(m filter.Match) bool {
							return slices.ContainsFunc(m.Srcs, func(p netip.Prefix) bool {
								return p.IsSingleIP() && prefixInTailscaleRange(p) &&
									names[p.Addr()] == ""
							})
						},
					))
				},
			},
			stepCheck{obs + "/filter", filterLines(want), func() string {
				nm := r.clients[obs].Netmap()
				if nm == nil {
					return "no netmap"
				}

				names := r.addrNames()

				var got []string

				for _, m := range nm.PacketFilter {
					srcs := slices.Clone(m.Srcs)
					for _, c := range m.SrcCaps {
						srcs = append(srcs, servertest.CapHolders(nm, c)...)
					}

					for _, d := range m.Dsts {
						got = append(
							got,
							familyLines(
								srcs,
								names,
								d.Net,
								tailcfg.PortRange(d.Ports),
								nm,
							)...,
						)
					}
				}

				return filterLines(got)
			}},
		)
	}

	return checks
}

// familyLines renders one rule for one destination, of the sources that can
// reach it: those of its address family. Without any it is no line.
func familyLines(
	srcs []netip.Prefix,
	names map[netip.Addr]string,
	dst netip.Prefix,
	ports tailcfg.PortRange,
	nm *netmap.NetworkMap,
) []string {
	// A family's half of "*" does not show that it is one.
	if slices.Contains(srcs, tsaddr.TailscaleULARange()) {
		names = nil
	}

	srcs = slices.DeleteFunc(slices.Clone(srcs), func(p netip.Prefix) bool {
		return p.Addr().Is4() != dst.Addr().Is4()
	})
	if len(srcs) == 0 {
		return nil
	}

	return []string{
		filterLine(srcs, names, ports.First, ports.Last) + " on " + family(dst, nm),
	}
}

// family names a filter destination that covers the client's own address by
// that address's family, and any other as it is.
func family(dst netip.Prefix, nm *netmap.NetworkMap) string {
	for _, self := range nm.SelfNode.Addresses().All() {
		switch {
		case !dst.Contains(self.Addr()):
		case self.Addr().Is4():
			return "IPv4"
		default:
			return "IPv6"
		}
	}

	return dst.String()
}

// filterLine renders one rule as "sources => first-last".
func filterLine(
	srcs []netip.Prefix,
	names map[netip.Addr]string,
	first, last uint16,
) string {
	return fmt.Sprintf("%s => %d-%d", sourceNames(srcs, names), first, last)
}

// sourceNames renders srcs as the devices they stand for.
func sourceNames(srcs []netip.Prefix, names map[netip.Addr]string) string {
	set := map[string]bool{}

	// "*" goes out as the Tailscale ranges, cut in pieces. Which of them holds a
	// device depends on the addresses each server gave.
	if slices.Contains(srcs, tsaddr.TailscaleULARange()) {
		for _, p := range srcs {
			set[p.String()] = true
		}

		return strings.Join(slices.Sorted(maps.Keys(set)), ",")
	}

	// Headscale merges adjacent addresses into prefixes, so a Tailscale
	// prefix stands for every device inside it.
	for _, p := range srcs {
		matched := false

		if p.Bits() == 0 {
			set["*"], matched = true, true
		} else if prefixInTailscaleRange(p) {
			for addr, name := range names {
				if p.Contains(addr) {
					set[name], matched = true, true
				}
			}
		}

		if !matched {
			set[p.String()] = true
		}
	}

	return strings.Join(slices.Sorted(maps.Keys(set)), ",")
}

func filterLines(lines []string) string {
	slices.Sort(lines)

	return strings.Join(slices.Compact(lines), "\n")
}

// hsLabel names a node alias's machine made as SaaS's devices are labeled: by
// the alias, with "#2" onward for later nodes. [stepReplay.remember] comes
// first.
func (r *stepReplay) hsLabel(alias string, id tailcfg.NodeID) string {
	i := slices.Index(r.made[alias], strconv.FormatInt(int64(id), 10))
	if i > 0 {
		return fmt.Sprintf("%s#%d", alias, i+1)
	}

	return alias
}

// addrNames names each headscale node by [stepReplay.hsLabel].
func (r *stepReplay) addrNames() map[netip.Addr]string {
	out := map[netip.Addr]string{}

	for alias := range r.clients {
		if r.twins[alias] {
			continue
		}

		r.remember(alias)

		for _, v := range r.hsViews(alias) {
			name := r.hsLabel(alias, v.nodeID)

			for _, addr := range v.ips {
				out[addr] = name
			}
		}
	}

	return out
}

// authKeyRefusalRows are fresh machines logging in with a key whose state
// the capture shows: spent, revoked by a delete, expired, and a valid
// control row.
var authKeyRefusalRows = []struct {
	id, step, node string
}{
	{"reauth", "late-pak-spent-key", "late-pak"},
	{"reauth", "t-valid-join", "t-valid"},
	{"ephemeral-lifecycle", "late-revoked", "late"},
	{"ephemeral-lifecycle", "late-expired", "late-exp"},
}

// refusalCheck reports whether a check name belongs to
// [TestAuthKeyRefusalCompat].
func refusalCheck(check string) bool {
	switch strings.TrimPrefix(check, "legacy-") {
	case "refused", "nodes", "text":
		return true
	}

	return false
}

// TestAuthKeyRefusalCompat replays a fresh machine's login with a key in
// the state SaaS shows, and checks that it is refused or accepted as on
// SaaS and that a refusal leaves no node. Each row runs again with the key
// stored under a legacy hash, the path that verifies it on a slower route.
func TestAuthKeyRefusalCompat(t *testing.T) {
	t.Parallel()

	for _, row := range authKeyRefusalRows {
		for _, legacy := range []bool{false, true} {
			name := row.id + "/" + row.step
			if legacy {
				name += "/legacy_hash"
			}

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				runAuthKeyRefusalCompat(t, row.id, row.step, row.node, legacy)
			})
		}
	}

	t.Run("entries", func(t *testing.T) {
		for k := range reauthSkipReasons {
			check := k[strings.LastIndex(k, "/")+1:]
			if !refusalCheck(check) {
				continue
			}

			named := slices.ContainsFunc(
				authKeyRefusalRows,
				func(row struct{ id, step, node string }) bool {
					return strings.HasPrefix(k, row.id+"/"+row.step+"/"+row.node+"/")
				},
			)
			if !named {
				t.Errorf("skip entry %q names no check", k)
			}
		}
	})
}

func runAuthKeyRefusalCompat(t *testing.T, id, stepName, node string, legacy bool) {
	t.Helper()

	c := readStepCapture(t, id)
	r := newStepReplay(t, c)
	// Statuses are compared by the capture's own test; here a difference
	// must not stop the replay.
	r.readAPI = true

	i := slices.IndexFunc(
		c.Steps,
		func(s testcapture.Step) bool { return s.Name == stepName },
	)
	require.GreaterOrEqual(t, i, 0, "%s: no step %s", id, stepName)

	for _, step := range c.Steps[:i] {
		r.apply(t, step)
	}

	step := c.Steps[i]

	j := slices.IndexFunc(
		step.Actions,
		func(a testcapture.Action) bool { return a.Kind == "join" && a.Node == node },
	)
	require.GreaterOrEqual(t, j, 0, "%s: %s does not join", stepName, node)

	// Keys minted in the step exist only once their action ran.
	var refused map[string]error

	if legacy {
		label := step.Actions[j].Key
		head, tail := step, step
		head.Actions, tail.Actions = step.Actions[:j], step.Actions[j:]
		r.apply(t, head)
		r.storeLegacyHash(t, label)
		refused = r.apply(t, tail)

		// Verifying a legacy hash upgrades it, so the login took that path.
		var hash string
		require.NoError(t, r.srv.State().DB().DB.Raw(
			"SELECT hash FROM credentials WHERE id = ?",
			r.keyIDs[label],
		).Scan(&hash).Error)
		require.True(
			t,
			strings.HasPrefix(hash, "$sha256$"),
			"the login verified the legacy hash",
		)
	} else {
		refused = r.apply(t, step)
	}

	devices, _, ok := stepDeviceRead(step)
	require.True(t, ok, "%s: no device list", stepName)

	saas := registerOutcome(step.Register[node])
	saasErr := ""

	for _, a := range step.Register[node] {
		if a.Err != "" && !strings.Contains(a.Err, "context canceled") {
			saasErr = a.Err

			break
		}
	}

	prefix := ""
	if legacy {
		prefix = "legacy-"
	}

	checks := make([]stepCheck, 0, 3)
	checks = append(
		checks,
		stepCheck{
			node + "/" + prefix + "refused",
			strconv.FormatBool(strings.HasSuffix(saas, "refused")),
			func() string {
				return strconv.FormatBool(refused[node] != nil)
			},
		},
		stepCheck{
			node + "/" + prefix + "nodes",
			strconv.Itoa(len(saasDeviceViews(c, devices, node, step.At))),
			func() string {
				return strconv.Itoa(len(r.machineNodes(node)))
			},
		},
	)

	checks = append(
		checks,
		stepCheck{node + "/" + prefix + "text", saasErr, func() string {
			if refused[node] == nil {
				return ""
			}

			// The client wraps the server's message in its own context.
			msg := refused[node].Error()
			if i := strings.LastIndex(msg, ": "); i >= 0 {
				msg = msg[i+2:]
			}

			return msg
		}},
	)

	holdChecks(t, reauthSkipReasons, id+"/"+stepName+"/", checks, map[string]bool{})
}

// storeLegacyHash rewrites a key's stored secret as a legacy bcrypt hash,
// as keys created before the SHA-256 format hold it.
func (r *stepReplay) storeLegacyHash(t *testing.T, label string) {
	t.Helper()

	full, ok := r.keys[label]
	require.True(t, ok, "no key %s", label)

	secret := full[strings.LastIndex(full, "-")+1:]

	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	require.NoError(t, err)

	require.NoError(t, r.srv.State().DB().DB.Exec(
		"UPDATE credentials SET hash = ? WHERE id = ?",
		hash,
		r.keyIDs[label],
	).Error)
}

// matchLines renders m's destinations, a capability source standing for
// the addresses the client holding nm admits for it; a rule that admits no
// one renders as no rule.
func matchLines(
	nm *netmap.NetworkMap,
	m filter.Match,
	names map[netip.Addr]string,
) []string {
	srcs := slices.Clone(m.Srcs)
	for _, c := range m.SrcCaps {
		srcs = append(srcs, servertest.CapHolders(nm, c)...)
	}

	if len(srcs) == 0 {
		return nil
	}

	out := make([]string, 0, len(m.Dsts))
	for _, d := range m.Dsts {
		out = append(out, filterLine(srcs, names, d.Ports.First, d.Ports.Last))
	}

	return out
}
