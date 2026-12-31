package servertest_test

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

const (
	slowAnswer = "SLOW_ANSWER: SaaS took so long to refuse a key nobody made that the client asked again; " +
		"which answer is the first differs"
	nameLate = "NAME_LATE: SaaS gives the device its number at the first report after the login, not at the " +
		"login; the replay gave it the recorded name in between, which headscale keeps"
	newNameLate = "NEW_NAME_LATE: a login that renames the device does not make SaaS send the new name, to its " +
		"clients or its peers; they get it with the next change. headscale sends it at once"
	expiredRouter = "EXPIRED_ROUTER: of a route's routers that are all down, Tailscale prefers one whose key has " +
		"not expired; headscale leaves the route with the last that served it"
	stillTrying = "STILL_TRYING: Tailscale's client goes on trying a refused key and shows what it was before; " +
		"the replay's client stops at the refusal"
	expirySeen = "EXPIRY_SEEN: read seconds after the key ran out, when Tailscale's client had not noticed yet; " +
		"headscale tells it sooner"
	switchWorks = "SWITCH_WORKS: headscale keeps the admin's expiry switch working on purpose"
)

// drawnDiffers are the checks where headscale differs from Tailscale, and why.
// The replay goes on after them.
var drawnDiffers = map[string]string{
	"draw-4179/draw-4179-01-join/dr-1/outcome":                   slowAnswer,
	"draw-4179/draw-4179-01-join/dr-1/refusal-words":             slowAnswer,
	"draw-4179/draw-4179-01-join/dr-1/refused-by":                slowAnswer,
	"draw-4166/draw-4166-15-new-profile/dr-1/expires":            switchWorks,
	"draw-4166/draw-4166-15-new-profile/dr-1/expires-in":         switchWorks,
	"draw-4187/draw-4187-11-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4187/draw-4187-12-relogin/dr-1/expiry-switch":          switchWorks,
	"draw-4187/draw-4187-13-advertise/dr-1/expiry-switch":        switchWorks,
	"draw-4187/draw-4187-16-relogin/dr-1/expires":                switchWorks,
	"draw-4187/draw-4187-16-relogin/dr-1/expires-in":             switchWorks,
	"draw-4187/draw-4187-16-relogin/dr-1/expiry":                 switchWorks,
	"draw-4187/draw-4187-16-relogin/dr-1/expiry-switch":          switchWorks,
	"draw-4187/draw-4187-16-relogin/dr-1/self-expires":           switchWorks,
	"draw-4187/draw-4187-17-join/dr-1/expires":                   switchWorks,
	"draw-4187/draw-4187-17-join/dr-1/expires-in":                switchWorks,
	"draw-4187/draw-4187-17-join/dr-1/expiry":                    switchWorks,
	"draw-4187/draw-4187-17-join/dr-1/expiry-switch":             switchWorks,
	"draw-4187/draw-4187-18-advertise/dr-1/expires":              switchWorks,
	"draw-4187/draw-4187-18-advertise/dr-1/expires-in":           switchWorks,
	"draw-4187/draw-4187-18-advertise/dr-1/expiry":               switchWorks,
	"draw-4187/draw-4187-18-advertise/dr-1/expiry-switch":        switchWorks,
	"draw-4187/draw-4187-18-advertise/dr-1/self-expires":         switchWorks,
	"draw-4187/draw-4187-20-relogin/dr-1/expires":                switchWorks,
	"draw-4187/draw-4187-20-relogin/dr-1/expires-in":             switchWorks,
	"draw-4187/draw-4187-20-relogin/dr-1/expiry":                 switchWorks,
	"draw-4187/draw-4187-20-relogin/dr-1/expiry-switch":          switchWorks,
	"draw-4187/draw-4187-20-relogin/dr-1/self-expires":           switchWorks,
	"draw-4188/draw-4188-14-relogin/dr-1/addresses":              addressesBack,
	"draw-4187/draw-4187-15-expire/dr-1/expiry-switch":           switchWorks,
	"draw-4185/draw-4185-21-bounce/obs/filter-deleted":           deletedKept,
	"draw-4185/draw-4185-20-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4182/draw-4182-21-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4182/draw-4182-09-logout/dr-1/expires-in":              logoutDate,
	"draw-4180/draw-4180-22-relogin/obs/filter-deleted":          deletedKept,
	"draw-4180/draw-4180-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4178/draw-4178-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4178/draw-4178-08-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4178/draw-4178-06-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4176/draw-4176-17-bounce/obs/filter-deleted":           deletedKept,
	"draw-4176/draw-4176-16-wait/obs/filter-deleted":             deletedKept,
	"draw-4176/draw-4176-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4175/draw-4175-09-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4174/draw-4174-18-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4171/draw-4171-11-logout/dr-1/expires-in":              logoutDate,
	"draw-4169/draw-4169-21-logout/dr-1/expires-in":              logoutDate,
	"draw-4169/draw-4169-19-logout/dr-1/expires-in":              logoutDate,
	"draw-4169/draw-4169-07-logout/dr-1/expires-in":              logoutDate,
	"draw-4168/draw-4168-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4166/draw-4166-14-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4165/draw-4165-22-logout/dr-1/expires-in":              logoutDate,
	"draw-4165/draw-4165-14-switch-back/obs/filter-deleted":      deletedKept,
	"draw-4165/draw-4165-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4165/draw-4165-10-switch-back/obs/filter-deleted":      deletedKept,
	"draw-4165/draw-4165-09-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4165/draw-4165-05-relogin/dr-1/addresses":              addressesBack,
	"draw-4163/draw-4163-12-logout/dr-1/expires-in":              logoutDate,
	"draw-4163/draw-4163-04-relogin/dr-1/addresses":              addressesBack,
	"draw-4163/draw-4163-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4162/draw-4162-07-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4162/draw-4162-06-bounce/dr-1/expiry-switch":           switchWorks,
	"draw-4162/draw-4162-05-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4159/draw-4159-14-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4157/draw-4157-20-logout/dr-1/expires-in":              logoutDate,
	"draw-4151/draw-4151-08-relogin/dr-1/addresses":              addressesBack,
	"draw-4150/draw-4150-07-logout/dr-1/expires-in":              logoutDate,
	"draw-4148/draw-4148-18-relogin/dr-2/addresses":              addressesBack,
	"draw-4148/draw-4148-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4147/draw-4147-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4146/draw-4146-07-logout/dr-1/expires-in":              logoutDate,
	"draw-4137/draw-4137-17-relogin/obs/filter":                  filterLate,
	"draw-4137/draw-4137-18-switch-back/obs/filter":              filterLate,
	"draw-4137/draw-4137-19-expire/obs/filter":                   filterLate,
	"draw-4137/draw-4137-20-relogin/obs/filter":                  filterLate,
	"draw-4144/draw-4144-17-relogin/dr-1/served-obs":             routeLate,
	"draw-4144/draw-4144-19-delete-device/dr-1/served-obs":       routeLate,
	"draw-4144/draw-4144-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4142/draw-4142-06-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4140/draw-4140-09-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4139/draw-4139-06-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4138/draw-4138-20-relogin/obs/filter-deleted":          deletedKept,
	"draw-4138/draw-4138-19-switch-back/obs/filter-deleted":      deletedKept,
	"draw-4138/draw-4138-18-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4136/draw-4136-06-logout/dr-1/expires-in":              logoutDate,
	"draw-4135/draw-4135-22-bounce/obs/filter-deleted":           deletedKept,
	"draw-4135/draw-4135-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4135/draw-4135-06-logout/dr-1/expires-in":              logoutDate,
	"draw-4134/draw-4134-20-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4134/draw-4134-19-admin-expiry-off/dr-1-copy/key":      keyToldAtOnce,
	"draw-4134/draw-4134-16-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-4134/draw-4134-16-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4134/draw-4134-09-logout/dr-1/expires-in":              logoutDate,
	"draw-4134/draw-4134-07-logout/dr-1/expires-in":              logoutDate,
	"draw-4133/draw-4133-03-logout/dr-1/expires-in":              logoutDate,
	"draw-4132/draw-4132-20-join/dr-1/expiry-switch":             switchWorks,
	"draw-4132/draw-4132-19-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4131/draw-4131-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4122/draw-4122-16-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4121/draw-4121-18-twin/dr-1/expiry-switch":             switchWorks,
	"draw-4121/draw-4121-17-bounce/dr-1/expiry-switch":           switchWorks,
	"draw-4121/draw-4121-16-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4121/draw-4121-11-bounce/obs/filter-deleted":           deletedKept,
	"draw-4121/draw-4121-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4120/draw-4120-09-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4119/draw-4119-05-relogin/dr-1/addresses":              addressesBack,
	"draw-4118/draw-4118-15-relogin/dr-1/addresses":              addressesBack,
	"draw-4117/draw-4117-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4117/draw-4117-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4116/draw-4116-07-relogin/dr-2/addresses":              addressesBack,
	"draw-4115/draw-4115-08-logout/dr-1/expires-in":              logoutDate,
	"draw-4115/draw-4115-06-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4112/draw-4112-04-relogin/dr-1/addresses":              addressesBack,
	"draw-4112/draw-4112-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4106/draw-4106-09-logout/dr-1/expires-in":              logoutDate,
	"draw-4110/draw-4110-05-relogin/dr-1/addresses":              addressesBack,
	"draw-4109/draw-4109-22-admin-expiry-off/dr-1-copy/self":     newNameLate,
	"draw-4109/draw-4109-21-new-profile/dr-1-copy/self":          newNameLate,
	"draw-4108/draw-4108-22-relogin/dr-1/addresses":              addressesBack,
	"draw-4108/draw-4108-20-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4106/draw-4106-22-policy/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-21-advertise/dr-1-copy/key":             keyToldAtOnce,
	"draw-4106/draw-4106-20-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-19-expire/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-18-policy/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-17-advertise/dr-1-copy/key":             keyToldAtOnce,
	"draw-4106/draw-4106-16-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-15-policy/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-14-advertise/dr-1-copy/key":             keyToldAtOnce,
	"draw-4106/draw-4106-13-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-12-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-11-policy/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-10-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-09-logout/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-08-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4106/draw-4106-07-bounce/dr-1-copy/key":                keyToldAtOnce,
	"draw-4106/draw-4106-06-delete-device/dr-1-copy/key":         keyToldAtOnce,
	"draw-4106/draw-4106-05-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4105/draw-4105-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4105/draw-4105-16-logout/dr-2/expires-in":              logoutDate,
	"draw-4105/draw-4105-15-relogin/dr-2/addresses":              addressesBack,
	"draw-4103/draw-4103-20-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-4103/draw-4103-11-logout/dr-1/expires-in":              logoutDate,
	"draw-4102/draw-4102-11-logout/dr-1/expires-in":              logoutDate,
	"draw-4102/draw-4102-09-bounce/obs/filter-deleted":           deletedKept,
	"draw-4102/draw-4102-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4101/draw-4101-08-relogin/dr-1/addresses":              addressesBack,
	"draw-4100/draw-4100-20-wait/obs/filter-deleted":             deletedKept,
	"draw-4100/draw-4100-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-4100/draw-4100-18-bounce/dr-1/expiry-switch":           switchWorks,
	"draw-4100/draw-4100-17-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-4100/draw-4100-10-logout/dr-1/expires-in":              logoutDate,
	"draw-3054/draw-3054-02-logout/dr-1/expires-in":              logoutDate,
	"draw-3056/draw-3056-20-new-profile/dr-1/expires":            switchWorks,
	"draw-3056/draw-3056-20-new-profile/dr-1/expires-in":         switchWorks,
	"draw-3056/draw-3056-20-new-profile/dr-1/expiry":             switchWorks,
	"draw-3056/draw-3056-20-new-profile/dr-1/expiry-switch":      switchWorks,
	"draw-3056/draw-3056-20-new-profile/dr-1/self-expires":       switchWorks,
	"draw-3056/draw-3056-21-admin-expiry-off/dr-1/expires":       switchWorks,
	"draw-3056/draw-3056-21-admin-expiry-off/dr-1/expires-in":    switchWorks,
	"draw-3056/draw-3056-21-admin-expiry-off/dr-1/expiry":        switchWorks,
	"draw-3056/draw-3056-21-admin-expiry-off/dr-1/expiry-switch": switchWorks,
	"draw-3056/draw-3056-21-admin-expiry-off/dr-1/self-expires":  switchWorks,
	"draw-3056/draw-3056-22-switch-back/dr-1/expires":            switchWorks,
	"draw-3056/draw-3056-22-switch-back/dr-1/expires-in":         switchWorks,
	"draw-3056/draw-3056-22-switch-back/dr-1/expiry":             switchWorks,
	"draw-3056/draw-3056-22-switch-back/dr-1/expiry-switch":      switchWorks,
	"draw-3062/draw-3062-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3062/draw-3062-05-logout/dr-1/expires-in":              logoutDate,
	"draw-3062/draw-3062-04-relogin/dr-1/addresses":              addressesBack,
	"draw-3062/draw-3062-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3060/draw-3060-12-admin-expiry-off/dr-1-copy/key":      keyToldAtOnce,
	"draw-3059/draw-3059-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3059/draw-3059-06-relogin/dr-1/addresses":              addressesBack,
	"draw-3058/draw-3058-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3057/draw-3057-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3056/draw-3056-19-set-expire/dr-1/expiry-switch":       switchWorks,
	"draw-3056/draw-3056-18-relogin/dr-1/expiry-switch":          switchWorks,
	"draw-3056/draw-3056-16-advertise/dr-1/expiry-switch":        switchWorks,
	"draw-3056/draw-3056-15-new-profile/dr-1/expiry-switch":      switchWorks,
	"draw-3056/draw-3056-14-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3055/draw-3055-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3055/draw-3055-08-wait/obs/filter-deleted":             deletedKept,
	"draw-3055/draw-3055-07-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3055/draw-3055-03-logout/dr-1/expires-in":              logoutDate,
	"draw-3051/draw-3051-17-bounce/dr-1/expiry-switch":           switchWorks,
	"draw-3051/draw-3051-16-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3047/draw-3047-04-relogin/dr-1/addresses":              addressesBack,
	"draw-3045/draw-3045-17-relogin/dr-1/addresses":              addressesBack,
	"draw-3045/draw-3045-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3045/draw-3045-14-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3045/draw-3045-05-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3041/draw-3041-11-logout/dr-1/expires-in":              logoutDate,
	"draw-3035/draw-3035-22-admin-expiry-on/dr-2/expiry-switch":  switchWorks,
	"draw-3034/draw-3034-22-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3031/draw-3031-06-logout/dr-1/expires-in":              logoutDate,
	"draw-3025/draw-3025-11-logout/dr-2/expires-in":              logoutDate,
	"draw-3024/draw-3024-07-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3023/draw-3023-13-bounce/obs/filter-deleted":           deletedKept,
	"draw-3023/draw-3023-12-wait/obs/filter-deleted":             deletedKept,
	"draw-3023/draw-3023-11-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3021/draw-3021-19-wait/obs/filter-deleted":             deletedKept,
	"draw-3021/draw-3021-18-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3021/draw-3021-16-bounce/obs/filter-deleted":           deletedKept,
	"draw-3021/draw-3021-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3020/draw-3020-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3020/draw-3020-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3016/draw-3016-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3014/draw-3014-05-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3013/draw-3013-03-relogin/dr-1/addresses":              addressesBack,
	"draw-3011/draw-3011-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3011/draw-3011-06-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3011/draw-3011-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3003/draw-3003-21-relogin/dr-1/expiry-switch":          switchWorks,
	"draw-3003/draw-3003-20-switch-back/dr-1/expiry-switch":      switchWorks,
	"draw-3003/draw-3003-19-admin-routes/dr-1/expiry-switch":     switchWorks,
	"draw-3003/draw-3003-18-new-profile/dr-1/expiry-switch":      switchWorks,
	"draw-3003/draw-3003-17-bounce/dr-1/expiry-switch":           switchWorks,
	"draw-3003/draw-3003-16-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3003/draw-3003-11-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3003/draw-3003-03-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3002/draw-3002-05-admin-expiry-on/dr-1/expiry-switch":  switchWorks,
	"draw-3001/draw-3001-18-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-3001/draw-3001-18-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-3001/draw-3001-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3001/draw-3001-13-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-3001/draw-3001-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3001/draw-3001-10-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-3001/draw-3001-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-3001/draw-3001-08-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-3000/draw-3000-17-relogin/dr-1/addresses":              addressesBack,
	"draw-2380/draw-2380-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2383/draw-2383-19-relogin/dr-1-copy/peers":             newNameLate,
	"draw-2383/draw-2383-20-relogin/dr-1-copy/peers":             newNameLate,
	"draw-2383/draw-2383-21-switch-back/dr-1-copy/peers":         newNameLate,
	"draw-2385/draw-2385-08-relogin/dr-1/state":                  expirySeen,
	"draw-2389/draw-2389-14-down/dr-2-copy/key":                  keyToldAtOnce,
	"draw-2389/draw-2389-13-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2389/draw-2389-07-relogin/dr-1-copy/self":              newNameLate,
	"draw-2389/draw-2389-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2388/draw-2388-07-admin-expiry-off/obs/filter-deleted": deletedKept,
	"draw-2388/draw-2388-06-logout/obs/filter-deleted":           deletedKept,
	"draw-2387/draw-2387-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2386/draw-2386-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2384/draw-2384-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2384/draw-2384-13-relogin/dr-1-copy/self":              newNameLate,
	"draw-2384/draw-2384-05-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2381/draw-2381-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2381/draw-2381-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2378/draw-2378-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2377/draw-2377-05-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2376/draw-2376-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2374/draw-2374-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2374/draw-2374-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2374/draw-2374-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2370/draw-2370-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2370/draw-2370-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2369/draw-2369-16-relogin/dr-2-copy/peers":             newNameLate,
	"draw-2369/draw-2369-11-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2367/draw-2367-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2366/draw-2366-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2365/draw-2365-21-delete-key/dr-2-copy/self":           newNameLate,
	"draw-2365/draw-2365-20-relogin/dr-2-copy/self":              newNameLate,
	"draw-2363/draw-2363-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2362/draw-2362-11-logout/dr-1/expires-in":              logoutDate,
	"draw-2361/draw-2361-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2360/draw-2360-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2358/draw-2358-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2357/draw-2357-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2357/draw-2357-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2356/draw-2356-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2355/draw-2355-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2354/draw-2354-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2354/draw-2354-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2354/draw-2354-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2353/draw-2353-22-logout/dr-1/expires-in":              logoutDate,
	"draw-2352/draw-2352-18-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2352/draw-2352-12-logout/dr-1/expires-in":              logoutDate,
	"draw-2352/draw-2352-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2351/draw-2351-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2350/draw-2350-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2349/draw-2349-22-logout/dr-1/expires-in":              logoutDate,
	"draw-2348/draw-2348-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2348/draw-2348-19-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2348/draw-2348-19-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2347/draw-2347-19-new-profile/dr-2-copy/self":          newNameLate,
	"draw-2346/draw-2346-20-new-profile/dr-2-copy/self":          newNameLate,
	"draw-2346/draw-2346-19-relogin/dr-2-copy/self":              newNameLate,
	"draw-2346/draw-2346-18-admin-tags/dr-2-copy/self":           newNameLate,
	"draw-2346/draw-2346-17-relogin/dr-2-copy/self":              newNameLate,
	"draw-2346/draw-2346-16-relogin/dr-2-copy/self":              newNameLate,
	"draw-2346/draw-2346-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2346/draw-2346-13-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2346/draw-2346-08-logout/dr-2/expires-in":              logoutDate,
	"draw-2345/draw-2345-08-logout/dr-2/expires-in":              logoutDate,
	"draw-2345/draw-2345-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2343/draw-2343-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2343/draw-2343-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2342/draw-2342-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2342/draw-2342-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2341/draw-2341-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2339/draw-2339-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2338/draw-2338-22-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2338/draw-2338-22-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2335/draw-2335-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2334/draw-2334-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2334/draw-2334-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2334/draw-2334-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2333/draw-2333-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2332/draw-2332-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2332/draw-2332-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2331/draw-2331-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2331/draw-2331-02-logout/obs/filter-deleted":           deletedKept,
	"draw-2311/draw-2311-19-relogin/dr-1-copy/state":             expirySeen,
	"draw-2282/draw-2282-17-relogin/dr-1/state":                  expirySeen,
	"draw-2329/draw-2329-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2329/draw-2329-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2329/draw-2329-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2325/draw-2325-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2323/draw-2323-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2323/draw-2323-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2322/draw-2322-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2322/draw-2322-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2322/draw-2322-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2321/draw-2321-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2320/draw-2320-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2318/draw-2318-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2318/draw-2318-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2317/draw-2317-22-expire/obs/filter-deleted":           deletedKept,
	"draw-2317/draw-2317-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2317/draw-2317-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2317/draw-2317-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2317/draw-2317-03-logout/dr-2/expires-in":              logoutDate,
	"draw-2316/draw-2316-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2315/draw-2315-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2314/draw-2314-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2314/draw-2314-09-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2314/draw-2314-08-logout/dr-2/expires-in":              logoutDate,
	"draw-2312/draw-2312-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2310/draw-2310-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2309/draw-2309-20-logout/dr-2/expires-in":              logoutDate,
	"draw-2309/draw-2309-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2309/draw-2309-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2307/draw-2307-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2306/draw-2306-08-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2306/draw-2306-07-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2306/draw-2306-06-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2304/draw-2304-20-logout/dr-2/expires-in":              logoutDate,
	"draw-2304/draw-2304-19-relogin/dr-2-copy/self":              newNameLate,
	"draw-2304/draw-2304-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2303/draw-2303-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2303/draw-2303-15-relogin/obs/filter-deleted":          deletedKept,
	"draw-2303/draw-2303-14-admin-expire/obs/filter-deleted":     deletedKept,
	"draw-2303/draw-2303-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2303/draw-2303-13-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2302/draw-2302-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2300/draw-2300-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2299/draw-2299-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2299/draw-2299-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2299/draw-2299-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2299/draw-2299-08-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2298/draw-2298-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2298/draw-2298-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2297/draw-2297-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2295/draw-2295-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2293/draw-2293-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2292/draw-2292-22-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2292/draw-2292-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2292/draw-2292-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2291/draw-2291-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2291/draw-2291-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2290/draw-2290-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2290/draw-2290-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2289/draw-2289-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2288/draw-2288-08-expire/obs/filter-deleted":           deletedKept,
	"draw-2288/draw-2288-07-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2287/draw-2287-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2286/draw-2286-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2286/draw-2286-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2284/draw-2284-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2283/draw-2283-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2282/draw-2282-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2282/draw-2282-03-logout/dr-2/expires-in":              logoutDate,
	"draw-2281/draw-2281-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2281/draw-2281-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2278/draw-2278-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2278/draw-2278-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2277/draw-2277-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2276/draw-2276-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2272/draw-2272-20-relogin/dr-1-copy/self":              newNameLate,
	"draw-2272/draw-2272-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2271/draw-2271-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2270/draw-2270-19-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2270/draw-2270-19-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2270/draw-2270-18-delete-key/dr-2-copy/state":          keyToldAtOnce,
	"draw-2270/draw-2270-18-delete-key/dr-2-copy/key":            keyToldAtOnce,
	"draw-2270/draw-2270-17-up/dr-2-copy/state":                  keyToldAtOnce,
	"draw-2270/draw-2270-17-up/dr-2-copy/key":                    keyToldAtOnce,
	"draw-2270/draw-2270-16-down/dr-2-copy/state":                keyToldAtOnce,
	"draw-2270/draw-2270-16-down/dr-2-copy/key":                  keyToldAtOnce,
	"draw-2270/draw-2270-15-wait/dr-2-copy/state":                keyToldAtOnce,
	"draw-2270/draw-2270-15-wait/dr-2-copy/key":                  keyToldAtOnce,
	"draw-2270/draw-2270-14-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2270/draw-2270-14-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2268/draw-2268-05-logout/obs/filter-deleted":           deletedKept,
	"draw-2226/draw-2226-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2226/draw-2226-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2213/draw-2213-21-down/dr-1-copy/state":                expirySeen,
	"draw-2213/draw-2213-22-admin-tags/dr-1-copy/state":          expirySeen,
	"draw-2269/draw-2269-22-logout/dr-2/expires-in":              logoutDate,
	"draw-2267/draw-2267-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2264/draw-2264-14-start/dr-1-copy/self":                newNameLate,
	"draw-2264/draw-2264-13-kill/dr-1-copy/self":                 newNameLate,
	"draw-2264/draw-2264-12-relogin/dr-1-copy/self":              newNameLate,
	"draw-2264/draw-2264-11-new-profile/dr-1-copy/self":          newNameLate,
	"draw-2264/draw-2264-10-admin-expire/dr-1-copy/self":         newNameLate,
	"draw-2264/draw-2264-09-relogin/dr-1-copy/self":              newNameLate,
	"draw-2263/draw-2263-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2262/draw-2262-15-expire/obs/filter-deleted":           deletedKept,
	"draw-2262/draw-2262-14-relogin/obs/filter-deleted":          deletedKept,
	"draw-2262/draw-2262-13-admin-routes/obs/filter-deleted":     deletedKept,
	"draw-2262/draw-2262-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2262/draw-2262-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2258/draw-2258-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2257/draw-2257-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2257/draw-2257-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2256/draw-2256-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2255/draw-2255-20-expire/dr-2-copy/self":               newNameLate,
	"draw-2255/draw-2255-20-expire/dr-2-copy/key":                keyToldAtOnce,
	"draw-2255/draw-2255-19-set-expire/dr-2-copy/self":           newNameLate,
	"draw-2255/draw-2255-19-set-expire/dr-2-copy/key":            keyToldAtOnce,
	"draw-2255/draw-2255-18-delete-key/dr-2-copy/self":           newNameLate,
	"draw-2255/draw-2255-18-delete-key/dr-2-copy/key":            keyToldAtOnce,
	"draw-2255/draw-2255-17-relogin/dr-2-copy/self":              newNameLate,
	"draw-2255/draw-2255-17-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2253/draw-2253-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2253/draw-2253-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2252/draw-2252-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2251/draw-2251-22-expire/obs/filter-deleted":           deletedKept,
	"draw-2251/draw-2251-21-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2251/draw-2251-20-relogin/obs/filter-deleted":          deletedKept,
	"draw-2251/draw-2251-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2251/draw-2251-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2250/draw-2250-22-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2250/draw-2250-22-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2250/draw-2250-21-delete-key/dr-2-copy/state":          keyToldAtOnce,
	"draw-2250/draw-2250-21-delete-key/dr-2-copy/key":            keyToldAtOnce,
	"draw-2250/draw-2250-20-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2250/draw-2250-20-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2250/draw-2250-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2250/draw-2250-14-up/dr-2-copy/peers":                  newNameLate,
	"draw-2250/draw-2250-13-down/dr-2-copy/peers":                newNameLate,
	"draw-2250/draw-2250-12-relogin/dr-2-copy/peers":             newNameLate,
	"draw-2250/draw-2250-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2249/draw-2249-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2247/draw-2247-17-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2246/draw-2246-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2244/draw-2244-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2244/draw-2244-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2243/draw-2243-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2243/draw-2243-04-relogin/dr-1/addresses":              addressesBack,
	"draw-2242/draw-2242-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2241/draw-2241-22-logout/dr-2/expires-in":              logoutDate,
	"draw-2240/draw-2240-17-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2240/draw-2240-16-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2240/draw-2240-08-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2239/draw-2239-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2237/draw-2237-22-policy/dr-2-copy/filter":             deletedKept,
	"draw-2237/draw-2237-21-relogin/obs/filter-deleted":          deletedKept,
	"draw-2237/draw-2237-21-relogin/dr-2-copy/filter":            deletedKept,
	"draw-2237/draw-2237-20-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2237/draw-2237-20-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2237/draw-2237-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2236/draw-2236-07-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2234/draw-2234-18-admin-expiry-on/obs/filter-deleted":  deletedKept,
	"draw-2234/draw-2234-18-admin-expiry-on/dr-2-copy/filter":    deletedKept,
	"draw-2234/draw-2234-17-logout/obs/filter-deleted":           deletedKept,
	"draw-2234/draw-2234-17-logout/dr-2-copy/filter":             deletedKept,
	"draw-2233/draw-2233-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2232/draw-2232-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2230/draw-2230-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2230/draw-2230-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2229/draw-2229-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2228/draw-2228-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2228/draw-2228-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2227/draw-2227-09-mint/dr-1-copy/state":                keyToldAtOnce,
	"draw-2227/draw-2227-09-mint/dr-1-copy/key":                  keyToldAtOnce,
	"draw-2227/draw-2227-08-start/dr-1-copy/state":               keyToldAtOnce,
	"draw-2227/draw-2227-08-start/dr-1-copy/key":                 keyToldAtOnce,
	"draw-2227/draw-2227-07-kill/dr-1-copy/state":                keyToldAtOnce,
	"draw-2227/draw-2227-07-kill/dr-1-copy/key":                  keyToldAtOnce,
	"draw-2227/draw-2227-06-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2227/draw-2227-06-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2225/draw-2225-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2224/draw-2224-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2224/draw-2224-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2223/draw-2223-22-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2223/draw-2223-21-relogin/obs/filter-deleted":          deletedKept,
	"draw-2223/draw-2223-20-admin-expire/obs/filter-deleted":     deletedKept,
	"draw-2223/draw-2223-19-relogin/obs/filter-deleted":          deletedKept,
	"draw-2223/draw-2223-18-twin/obs/filter-deleted":             deletedKept,
	"draw-2223/draw-2223-17-relogin/obs/filter-deleted":          deletedKept,
	"draw-2223/draw-2223-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2223/draw-2223-14-relogin/obs/filter-deleted":          deletedKept,
	"draw-2223/draw-2223-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2223/draw-2223-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2222/draw-2222-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2222/draw-2222-13-switch-back/dr-1-copy/key":           keyToldAtOnce,
	"draw-2222/draw-2222-12-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2221/draw-2221-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2220/draw-2220-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2219/draw-2219-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2218/draw-2218-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2216/draw-2216-22-relogin/dr-1-copy/self":              newNameLate,
	"draw-2216/draw-2216-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2216/draw-2216-19-admin-expiry-on/dr-1-copy/state":     keyToldAtOnce,
	"draw-2216/draw-2216-19-admin-expiry-on/dr-1-copy/key":       keyToldAtOnce,
	"draw-2216/draw-2216-18-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2216/draw-2216-18-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2216/draw-2216-15-mint/dr-1-copy/self":                 newNameLate,
	"draw-2216/draw-2216-14-admin-routes/dr-1-copy/self":         newNameLate,
	"draw-2216/draw-2216-13-relogin/dr-1-copy/self":              newNameLate,
	"draw-2216/draw-2216-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2213/draw-2213-12-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2213/draw-2213-12-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2212/draw-2212-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2212/draw-2212-10-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2211/draw-2211-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2211/draw-2211-15-relogin/dr-2-copy/self":              newNameLate,
	"draw-2211/draw-2211-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2211/draw-2211-11-relogin/dr-2-copy/self":              newNameLate,
	"draw-2211/draw-2211-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2265/draw-2265-14-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2207/draw-2207-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2194/draw-2194-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2194/draw-2194-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2209/draw-2209-17-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2209/draw-2209-17-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2208/draw-2208-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2206/draw-2206-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2205/draw-2205-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2205/draw-2205-04-logout/dr-2/expires-in":              logoutDate,
	"draw-2204/draw-2204-16-logout/obs/filter-deleted":           deletedKept,
	"draw-2204/draw-2204-16-logout/dr-1-copy/filter":             deletedKept,
	"draw-2202/draw-2202-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2202/draw-2202-04-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2201/draw-2201-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2199/draw-2199-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2198/draw-2198-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2198/draw-2198-09-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2198/draw-2198-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2196/draw-2196-11-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2195/draw-2195-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2193/draw-2193-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2193/draw-2193-17-switch-back/dr-2-copy/key":           keyToldAtOnce,
	"draw-2193/draw-2193-16-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2193/draw-2193-07-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2193/draw-2193-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2192/draw-2192-21-admin-expire/obs/filter-deleted":     deletedKept,
	"draw-2192/draw-2192-20-expire/obs/filter-deleted":           deletedKept,
	"draw-2192/draw-2192-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2191/draw-2191-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2191/draw-2191-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2190/draw-2190-04-logout/obs/filter-deleted":           deletedKept,
	"draw-2189/draw-2189-22-relogin/obs/filter-deleted":          deletedKept,
	"draw-2189/draw-2189-22-relogin/dr-2-copy/filter":            deletedKept,
	"draw-2189/draw-2189-21-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2189/draw-2189-21-switch-back/dr-2-copy/filter":        deletedKept,
	"draw-2189/draw-2189-20-relogin/obs/filter-deleted":          deletedKept,
	"draw-2189/draw-2189-20-relogin/dr-2-copy/filter":            deletedKept,
	"draw-2189/draw-2189-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2189/draw-2189-19-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2189/draw-2189-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2189/draw-2189-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2189/draw-2189-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2187/draw-2187-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2186/draw-2186-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2185/draw-2185-12-logout/dr-1/expires-in":              logoutDate,
	"draw-2185/draw-2185-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2184/draw-2184-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2183/draw-2183-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2182/draw-2182-17-admin-tags/obs/filter-deleted":       deletedKept,
	"draw-2182/draw-2182-17-admin-tags/dr-1-copy/filter":         deletedKept,
	"draw-2182/draw-2182-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2182/draw-2182-16-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2182/draw-2182-15-expire/obs/filter-deleted":           deletedKept,
	"draw-2182/draw-2182-15-expire/dr-1-copy/filter":             deletedKept,
	"draw-2182/draw-2182-14-admin-routes/obs/filter-deleted":     deletedKept,
	"draw-2182/draw-2182-14-admin-routes/dr-1-copy/filter":       deletedKept,
	"draw-2182/draw-2182-13-start/obs/filter-deleted":            deletedKept,
	"draw-2182/draw-2182-13-start/dr-1-copy/filter":              deletedKept,
	"draw-2182/draw-2182-12-kill/obs/filter-deleted":             deletedKept,
	"draw-2182/draw-2182-12-kill/dr-1-copy/filter":               deletedKept,
	"draw-2182/draw-2182-11-relogin/obs/filter-deleted":          deletedKept,
	"draw-2182/draw-2182-11-relogin/dr-1-copy/filter":            deletedKept,
	"draw-2182/draw-2182-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2182/draw-2182-10-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2181/draw-2181-08-logout/dr-2/expires-in":              logoutDate,
	"draw-2180/draw-2180-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2179/draw-2179-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2179/draw-2179-15-relogin/dr-1-copy/self":              newNameLate,
	"draw-2179/draw-2179-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2178/draw-2178-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2177/draw-2177-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2177/draw-2177-04-logout/dr-2/expires-in":              logoutDate,
	"draw-2176/draw-2176-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2176/draw-2176-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2175/draw-2175-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2175/draw-2175-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2175/draw-2175-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2174/draw-2174-16-relogin/dr-2-copy/peers":             newNameLate,
	"draw-2174/draw-2174-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2172/draw-2172-11-logout/dr-2/expires-in":              logoutDate,
	"draw-2171/draw-2171-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2169/draw-2169-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2169/draw-2169-13-relogin/obs/filter-deleted":          deletedKept,
	"draw-2169/draw-2169-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2168/draw-2168-22-relogin/dr-1-copy/self":              newNameLate,
	"draw-2168/draw-2168-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2168/draw-2168-21-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2168/draw-2168-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2168/draw-2168-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2168/draw-2168-04-logout/dr-2/expires-in":              logoutDate,
	"draw-2167/draw-2167-12-relogin/dr-1-copy/self":              newNameLate,
	"draw-2167/draw-2167-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2166/draw-2166-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2166/draw-2166-14-logout/dr-2/expires-in":              logoutDate,
	"draw-2166/draw-2166-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2166/draw-2166-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2164/draw-2164-22-relogin/dr-2-copy/self":              newNameLate,
	"draw-2163/draw-2163-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2162/draw-2162-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2162/draw-2162-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2160/draw-2160-22-logout/dr-1/expires-in":              logoutDate,
	"draw-2160/draw-2160-14-relogin/dr-1-copy/self":              newNameLate,
	"draw-2159/draw-2159-11-logout/dr-1/expires-in":              logoutDate,
	"draw-2157/draw-2157-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2157/draw-2157-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2157/draw-2157-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2157/draw-2157-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2155/draw-2155-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2153/draw-2153-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2152/draw-2152-21-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2152/draw-2152-21-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2152/draw-2152-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2141/draw-2141-12-switch-back/dr-2/state":              expirySeen,
	"draw-2149/draw-2149-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2148/draw-2148-16-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2148/draw-2148-15-expire/obs/filter-deleted":           deletedKept,
	"draw-2148/draw-2148-14-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2146/draw-2146-09-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2146/draw-2146-09-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2146/draw-2146-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2145/draw-2145-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2144/draw-2144-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2144/draw-2144-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2143/draw-2143-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2142/draw-2142-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2142/draw-2142-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2141/draw-2141-22-logout/dr-2/expires-in":              logoutDate,
	"draw-2140/draw-2140-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2139/draw-2139-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2139/draw-2139-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2137/draw-2137-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2137/draw-2137-03-logout/dr-2/expires-in":              logoutDate,
	"draw-2136/draw-2136-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2135/draw-2135-15-relogin/obs/filter-deleted":          deletedKept,
	"draw-2135/draw-2135-13-logout/obs/filter-deleted":           deletedKept,
	"draw-2134/draw-2134-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2133/draw-2133-19-logout/dr-2/expires-in":              logoutDate,
	"draw-2133/draw-2133-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2133/draw-2133-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2130/draw-2130-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2130/draw-2130-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2129/draw-2129-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2129/draw-2129-03-logout/dr-2/expires-in":              logoutDate,
	"draw-2127/draw-2127-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2126/draw-2126-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2126/draw-2126-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2124/draw-2124-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2123/draw-2123-18-kill/dr-1-copy/self":                 newNameLate,
	"draw-2123/draw-2123-18-kill/dr-1-copy/key":                  keyToldAtOnce,
	"draw-2123/draw-2123-17-down/dr-1-copy/self":                 newNameLate,
	"draw-2123/draw-2123-17-down/dr-1-copy/key":                  keyToldAtOnce,
	"draw-2123/draw-2123-16-relogin/dr-1-copy/self":              newNameLate,
	"draw-2123/draw-2123-16-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2121/draw-2121-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2120/draw-2120-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2119/draw-2119-14-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2119/draw-2119-10-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2119/draw-2119-10-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2118/draw-2118-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2117/draw-2117-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2117/draw-2117-17-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2116/draw-2116-17-logout/obs/filter-deleted":           deletedKept,
	"draw-2116/draw-2116-17-logout/dr-1-copy/filter":             deletedKept,
	"draw-2116/draw-2116-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2116/draw-2116-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2113/draw-2113-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2112/draw-2112-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2112/draw-2112-10-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2112/draw-2112-10-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2112/draw-2112-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2111/draw-2111-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2111/draw-2111-13-kill/dr-1-copy/self":                 newNameLate,
	"draw-2111/draw-2111-12-relogin/dr-1-copy/self":              newNameLate,
	"draw-2111/draw-2111-11-new-profile/dr-1-copy/self":          newNameLate,
	"draw-2111/draw-2111-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2104/draw-2104-22-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2104/draw-2104-21-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2104/draw-2104-20-switch-back/dr-1-copy/state":         keyToldAtOnce,
	"draw-2104/draw-2104-19-relogin/dr-1-copy/state":             keyToldAtOnce,
	"draw-2092/draw-2092-07-new-profile/dr-2-copy/state":         keyToldAtOnce,
	"draw-2092/draw-2092-06-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2092/draw-2092-21-relogin/dr-1/state":                  stillTrying,
	"draw-2101/draw-2101-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2109/draw-2109-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2108/draw-2108-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2107/draw-2107-12-logout/dr-1/expires-in":              logoutDate,
	"draw-2106/draw-2106-22-relogin/dr-2-copy/self":              newNameLate,
	"draw-2106/draw-2106-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2106/draw-2106-12-delete-device/dr-2-copy/self":        newNameLate,
	"draw-2106/draw-2106-11-relogin/dr-2-copy/self":              newNameLate,
	"draw-2106/draw-2106-09-logout/dr-2/expires-in":              logoutDate,
	"draw-2105/draw-2105-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2104/draw-2104-22-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2104/draw-2104-21-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2104/draw-2104-20-switch-back/dr-1-copy/key":           keyToldAtOnce,
	"draw-2104/draw-2104-19-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2103/draw-2103-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2102/draw-2102-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2101/draw-2101-15-admin-tags/obs/filter-deleted":       deletedKept,
	"draw-2101/draw-2101-15-admin-tags/dr-2-copy/filter":         deletedKept,
	"draw-2101/draw-2101-14-logout/obs/filter-deleted":           deletedKept,
	"draw-2101/draw-2101-14-logout/dr-2-copy/filter":             deletedKept,
	"draw-2101/draw-2101-13-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2101/draw-2101-13-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2101/draw-2101-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2100/draw-2100-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2099/draw-2099-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2099/draw-2099-09-logout/dr-1/expires-in":              logoutDate,
	"draw-2098/draw-2098-15-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2098/draw-2098-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2096/draw-2096-22-relogin/dr-1-copy/self":              newNameLate,
	"draw-2095/draw-2095-12-logout/dr-1/expires-in":              logoutDate,
	"draw-2095/draw-2095-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2094/draw-2094-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2094/draw-2094-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2092/draw-2092-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2092/draw-2092-10-relogin/dr-2-copy/self":              newNameLate,
	"draw-2092/draw-2092-07-new-profile/dr-2-copy/key":           keyToldAtOnce,
	"draw-2092/draw-2092-06-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2092/draw-2092-04-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2091/draw-2091-11-set-expire/obs/filter-deleted":       deletedKept,
	"draw-2091/draw-2091-10-relogin/obs/filter-deleted":          deletedKept,
	"draw-2091/draw-2091-09-up/obs/filter-deleted":               deletedKept,
	"draw-2091/draw-2091-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2090/draw-2090-21-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2090/draw-2090-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2090/draw-2090-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2089/draw-2089-20-logout/dr-1/expires-in":              logoutDate,
	"draw-2088/draw-2088-12-logout/dr-1/expires-in":              logoutDate,
	"draw-2087/draw-2087-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2086/draw-2086-03-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2082/draw-2082-22-admin-tags/dr-1/name":                nameLate,
	"draw-2082/draw-2082-21-relogin/dr-1/name":                   nameLate,
	"draw-2082/draw-2082-20-admin-routes/dr-1/name":              nameLate,
	"draw-2082/draw-2082-19-start/dr-1/name":                     nameLate,
	"draw-2082/draw-2082-17-relogin/dr-1/name":                   nameLate,
	"draw-2082/draw-2082-16-admin-expire/dr-1/name":              nameLate,
	"draw-2082/draw-2082-15-admin-expiry-on/dr-1/name":           nameLate,
	"draw-2082/draw-2082-12-switch-back/dr-1/name":               nameLate,
	"draw-2082/draw-2082-11-relogin/dr-1/name":                   nameLate,
	"draw-2083/draw-2083-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2083/draw-2083-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2081/draw-2081-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2080/draw-2080-17-logout/dr-1/expires-in":              logoutDate,
	"draw-2079/draw-2079-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2077/draw-2077-14-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2077/draw-2077-13-admin-routes/obs/filter-deleted":     deletedKept,
	"draw-2077/draw-2077-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2077/draw-2077-10-logout/dr-2/expires-in":              logoutDate,
	"draw-2076/draw-2076-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2076/draw-2076-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2075/draw-2075-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2073/draw-2073-04-logout/dr-1/expires-in":              logoutDate,
	"draw-2071/draw-2071-21-relogin/dr-1-copy/peers":             newNameLate,
	"draw-2071/draw-2071-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2071/draw-2071-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2069/draw-2069-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2069/draw-2069-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2069/draw-2069-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2069/draw-2069-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2069/draw-2069-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2069/draw-2069-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2066/draw-2066-06-logout/dr-1/expires-in":              logoutDate,
	"draw-2068/draw-2068-03-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2067/draw-2067-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2067/draw-2067-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2066/draw-2066-18-new-profile/dr-1-copy/self":          newNameLate,
	"draw-2066/draw-2066-17-relogin/dr-1-copy/self":              newNameLate,
	"draw-2066/draw-2066-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2066/draw-2066-06-logout/dr-2-copy/key":                keyToldAtOnce,
	"draw-2066/draw-2066-05-twin/dr-2-copy/key":                  keyToldAtOnce,
	"draw-2066/draw-2066-04-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2065/draw-2065-14-up/dr-2/addresses":                   addressesBack,
	"draw-2064/draw-2064-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2062/draw-2062-20-logout/dr-2/expires-in":              logoutDate,
	"draw-2062/draw-2062-11-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2061/draw-2061-18-relogin/dr-2-copy/self":              newNameLate,
	"draw-2061/draw-2061-16-new-profile/dr-2-copy/key":           keyToldAtOnce,
	"draw-2061/draw-2061-15-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2057/draw-2057-15-new-profile/dr-2/name":               nameLate,
	"draw-2057/draw-2057-16-relogin/dr-2/name":                   nameLate,
	"draw-2057/draw-2057-17-logout/dr-2/name":                    nameLate,
	"draw-2057/draw-2057-18-admin-routes/dr-2/name":              nameLate,
	"draw-2057/draw-2057-19-policy/dr-2/name":                    nameLate,
	"draw-2057/draw-2057-20-relogin/dr-1/name":                   nameLate,
	"draw-2057/draw-2057-20-relogin/dr-2/name":                   nameLate,
	"draw-2057/draw-2057-21-relogin/dr-1/name":                   nameLate,
	"draw-2057/draw-2057-21-relogin/dr-2/name":                   nameLate,
	"draw-2057/draw-2057-22-set-expire/dr-1/name":                nameLate,
	"draw-2057/draw-2057-22-set-expire/dr-2/name":                nameLate,
	"draw-2057/draw-2057-22-set-expire/dr-2-copy/self":           newNameLate,
	"draw-2057/draw-2057-22-set-expire/dr-2-copy/peers":          newNameLate,
	"draw-2057/draw-2057-21-relogin/dr-2-copy/self":              newNameLate,
	"draw-2057/draw-2057-21-relogin/dr-2-copy/peers":             newNameLate,
	"draw-2057/draw-2057-20-relogin/dr-2-copy/self":              newNameLate,
	"draw-2057/draw-2057-19-policy/dr-2-copy/self":               newNameLate,
	"draw-2057/draw-2057-18-admin-routes/dr-2-copy/self":         newNameLate,
	"draw-2057/draw-2057-17-logout/dr-2-copy/self":               newNameLate,
	"draw-2051/draw-2051-08-relogin/dr-2-copy/state":             keyToldAtOnce,
	"draw-2053/draw-2053-16-relogin/dr-1-copy/state":             expirySeen,
	"draw-2060/draw-2060-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2060/draw-2060-16-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2059/draw-2059-21-logout/dr-1/expires-in":              logoutDate,
	"draw-2059/draw-2059-07-switch-back/dr-2-copy/key":           keyToldAtOnce,
	"draw-2059/draw-2059-06-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2057/draw-2057-17-logout/dr-2/expires-in":              logoutDate,
	"draw-2057/draw-2057-14-relogin/dr-2-copy/self":              newNameLate,
	"draw-2056/draw-2056-11-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2056/draw-2056-08-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2054/draw-2054-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2053/draw-2053-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2051/draw-2051-08-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2050/draw-2050-10-logout/dr-1/expires-in":              logoutDate,
	"draw-2050/draw-2050-03-logout/obs/filter-deleted":           deletedKept,
	"draw-2049/draw-2049-11-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2048/draw-2048-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2047/draw-2047-08-logout/obs/filter-deleted":           deletedKept,
	"draw-2047/draw-2047-08-logout/dr-1-copy/filter":             deletedKept,
	"draw-2044/draw-2044-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2046/draw-2046-22-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2046/draw-2046-22-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2046/draw-2046-22-delete-device/dr-1-copy/key":         keyToldAtOnce,
	"draw-2046/draw-2046-22-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2046/draw-2046-21-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2045/draw-2045-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2044/draw-2044-08-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2043/draw-2043-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2042/draw-2042-19-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2041/draw-2041-22-relogin/dr-1-copy/peers":             newNameLate,
	"draw-2041/draw-2041-11-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2040/draw-2040-15-logout/dr-2/expires-in":              logoutDate,
	"draw-2039/draw-2039-12-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2036/draw-2036-22-logout/dr-1/expires-in":              logoutDate,
	"draw-2036/draw-2036-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2036/draw-2036-09-admin-routes/obs/filter-deleted":     deletedKept,
	"draw-2036/draw-2036-08-relogin/obs/filter-deleted":          deletedKept,
	"draw-2036/draw-2036-07-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2038/draw-2038-22-logout/dr-2/expires-in":              logoutDate,
	"draw-2037/draw-2037-15-expire/obs/filter-deleted":           deletedKept,
	"draw-2037/draw-2037-14-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2037/draw-2037-13-relogin/obs/filter-deleted":          deletedKept,
	"draw-2037/draw-2037-12-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2034/draw-2034-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2034/draw-2034-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2032/draw-2032-21-admin-tags/dr-2-copy/key":            keyToldAtOnce,
	"draw-2032/draw-2032-20-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2031/draw-2031-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2027/draw-2027-17-logout/dr-1-copy/filter":             deletedKept,
	"draw-2026/draw-2026-22-down/dr-1-copy/filter":               deletedKept,
	"draw-2026/draw-2026-21-relogin/dr-1-copy/filter":            deletedKept,
	"draw-2026/draw-2026-20-delete-device/dr-1-copy/filter":      deletedKept,
	"draw-2022/draw-2022-10-kill/dr-1-copy/peers":                newNameLate,
	"draw-2022/draw-2022-09-relogin/dr-1-copy/peers":             newNameLate,
	"draw-2030/draw-2030-18-logout/dr-2/expires-in":              logoutDate,
	"draw-2029/draw-2029-20-logout/dr-2/expires-in":              logoutDate,
	"draw-2029/draw-2029-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2029/draw-2029-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2028/draw-2028-20-relogin/dr-1/addresses":              addressesBack,
	"draw-2028/draw-2028-18-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2028/draw-2028-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2028/draw-2028-06-logout/dr-2/expires-in":              logoutDate,
	"draw-2027/draw-2027-17-logout/obs/filter-deleted":           deletedKept,
	"draw-2026/draw-2026-22-down/obs/filter-deleted":             deletedKept,
	"draw-2026/draw-2026-21-relogin/obs/filter-deleted":          deletedKept,
	"draw-2026/draw-2026-20-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2025/draw-2025-08-relogin/dr-2-copy/key":               keyToldAtOnce,
	"draw-2024/draw-2024-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2023/draw-2023-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2023/draw-2023-05-logout/dr-2/expires-in":              logoutDate,
	"draw-2021/draw-2021-07-logout/dr-1/expires-in":              logoutDate,
	"draw-2021/draw-2021-05-relogin/dr-1-copy/self":              newNameLate,
	"draw-2021/draw-2021-05-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2020/draw-2020-20-logout/obs/filter-deleted":           deletedKept,
	"draw-2020/draw-2020-19-set-expire/obs/filter-deleted":       deletedKept,
	"draw-2020/draw-2020-18-relogin/obs/filter-deleted":          deletedKept,
	"draw-2020/draw-2020-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2020/draw-2020-16-logout/dr-2/expires-in":              logoutDate,
	"draw-2020/draw-2020-08-logout/dr-2/expires-in":              logoutDate,
	"draw-2020/draw-2020-03-logout/obs/filter-deleted":           deletedKept,
	"draw-2019/draw-2019-15-logout/dr-1/expires-in":              logoutDate,
	"draw-2019/draw-2019-10-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2019/draw-2019-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2017/draw-2017-21-logout/dr-2/expires-in":              logoutDate,
	"draw-2017/draw-2017-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2016/draw-2016-18-relogin/obs/filter-deleted":          deletedKept,
	"draw-2016/draw-2016-17-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2015/draw-2015-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2015/draw-2015-12-logout/dr-2/expires-in":              logoutDate,
	"draw-2014/draw-2014-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2012/draw-2012-20-delete-device/dr-2-copy/filter":      deletedKept,
	"draw-2012/draw-2012-22-logout/dr-1/expires-in":              logoutDate,
	"draw-2012/draw-2012-20-delete-device/obs/filter-deleted":    deletedKept,
	"draw-2012/draw-2012-19-logout/dr-1/expires-in":              logoutDate,
	"draw-2009/draw-2009-11-admin-expire/dr-1-copy/key":          keyToldAtOnce,
	"draw-2009/draw-2009-10-start/dr-1-copy/key":                 keyToldAtOnce,
	"draw-2009/draw-2009-09-kill/dr-1-copy/key":                  keyToldAtOnce,
	"draw-2009/draw-2009-08-relogin/dr-1-copy/key":               keyToldAtOnce,
	"draw-2010/draw-2010-07-logout/dr-2/expires-in":              logoutDate,
	"draw-2010/draw-2010-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2009/draw-2009-14-logout/dr-1/expires-in":              logoutDate,
	"draw-2009/draw-2009-13-admin-routes/dr-1-copy/self":         newNameLate,
	"draw-2009/draw-2009-12-relogin/dr-1-copy/self":              newNameLate,
	"draw-2006/draw-2006-10-relogin/dr-1-copy/self":              newNameLate,
	"draw-2006/draw-2006-09-start/dr-1-copy/self":                newNameLate,
	"draw-2006/draw-2006-08-kill/dr-1-copy/self":                 newNameLate,
	"draw-2006/draw-2006-07-relogin/dr-1-copy/self":              newNameLate,
	"draw-2008/draw-2008-08-logout/dr-1/expires-in":              logoutDate,
	"draw-2008/draw-2008-03-logout/dr-1/expires-in":              logoutDate,
	"draw-2007/draw-2007-13-logout/dr-1/expires-in":              logoutDate,
	"draw-2006/draw-2006-05-logout/dr-1/expires-in":              logoutDate,
	"draw-2003/draw-2003-14-expire/dr-2/served-obs":              expiredRouter,
	"draw-2005/draw-2005-13-logout/dr-2/expires-in":              logoutDate,
	"draw-2004/draw-2004-02-logout/dr-1/expires-in":              logoutDate,
	"draw-2003/draw-2003-16-logout/dr-1/expires-in":              logoutDate,
	"draw-2002/draw-2002-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2001/draw-2001-18-logout/dr-1/expires-in":              logoutDate,
	"draw-2000/draw-2000-11-up/obs/filter-deleted":               deletedKept,
	"draw-2000/draw-2000-10-down/obs/filter-deleted":             deletedKept,
	"draw-2000/draw-2000-09-switch-back/obs/filter-deleted":      deletedKept,
	"draw-2000/draw-2000-08-up/obs/filter-deleted":               deletedKept,
	"draw-2000/draw-2000-07-admin-expiry-off/obs/filter-deleted": deletedKept,
	"draw-2000/draw-2000-06-logout/obs/filter-deleted":           deletedKept,
	"draw-270/draw-270-18-expire/dr-1/name":                      nameLate,
	"draw-270/draw-270-18-expire/dr-1/expiry-switch":             switchWorks,
	"draw-270/draw-270-17-admin-routes/dr-1/name":                nameLate,
	"draw-270/draw-270-17-admin-routes/dr-1/expiry-switch":       switchWorks,
	"draw-270/draw-270-15-bounce/dr-1/name":                      nameLate,
	"draw-270/draw-270-15-bounce/dr-1/expiry-switch":             switchWorks,
	"draw-270/draw-270-14-admin-expiry-on/dr-1/name":             nameLate,
	"draw-270/draw-270-14-admin-expiry-on/dr-1/expiry-switch":    switchWorks,
	"draw-270/draw-270-13-advertise/dr-1/name":                   nameLate,
	"draw-247/draw-247-18-relogin/dr-1/refusal-words":            slowAnswer,
	"draw-247/draw-247-18-relogin/dr-1/outcome":                  slowAnswer,
	"draw-247/draw-247-18-relogin/dr-1/refused-by":               slowAnswer,
	"draw-276/draw-276-16-logout/dr-1/expires-in":                logoutDate,
	"draw-272/draw-272-17-relogin/obs/filter-deleted":            deletedKept,
	"draw-236/draw-236-12-delete-device/obs/filter-deleted":      deletedKept,
	"draw-1143/draw-1143-13-logout/dr-1/expires-in":              logoutDate,
	"draw-276/draw-276-14-delete-device/obs/filter-deleted":      deletedKept,
	"draw-272/draw-272-16-bounce/obs/filter-deleted":             deletedKept,
	"draw-261/draw-261-14-logout/dr-3/expires-in":                logoutDate,
	"draw-244/draw-244-17-relogin/dr-1/addresses":                addressesBack,
	"draw-236/draw-236-08-logout/dr-3/expires-in":                logoutDate,
	"draw-232/draw-232-15-relogin/dr-2/addresses":                addressesBack,
	"draw-1161/draw-1161-14-relogin/dr-2/addresses":              addressesBack,
	"draw-1156/draw-1156-13-logout/dr-1/expires-in":              logoutDate,
	"draw-1154/draw-1154-12-relogin/dr-2/addresses":              addressesBack,
	"draw-1143/draw-1143-12-logout/dr-2/expires-in":              logoutDate,
	"draw-1041/draw-1041-15-relogin/dr-3/addresses":              addressesBack,
	"draw-276/draw-276-05-logout/dr-1/expires-in":                logoutDate,
	"draw-275/draw-275-02-logout/dr-1/expires-in":                logoutDate,
	"draw-274/draw-274-09-logout/dr-3/expires-in":                logoutDate,
	"draw-273/draw-273-16-logout/dr-1/expires-in":                logoutDate,
	"draw-272/draw-272-15-logout/obs/filter-deleted":             deletedKept,
	"draw-268/draw-268-03-logout/dr-1/expires-in":                logoutDate,
	"draw-264/draw-264-15-delete-device/obs/filter-deleted":      deletedKept,
	"draw-263/draw-263-04-logout/dr-1/expires-in":                logoutDate,
	"draw-262/draw-262-10-delete-device/obs/filter-deleted":      deletedKept,
	"draw-261/draw-261-11-logout/dr-2/expires-in":                logoutDate,
	"draw-258/draw-258-15-delete-device/obs/filter-deleted":      deletedKept,
	"draw-257/draw-257-14-logout/dr-1/expires-in":                logoutDate,
	"draw-256/draw-256-13-logout/dr-2/expires-in":                logoutDate,
	"draw-252/draw-252-06-logout/dr-2/expires-in":                logoutDate,
	"draw-251/draw-251-05-delete-device/obs/filter-deleted":      deletedKept,
	"draw-249/draw-249-09-delete-device/obs/filter-deleted":      deletedKept,
	"draw-247/draw-247-05-relogin/dr-3/addresses":                addressesBack,
	"draw-246/draw-246-14-delete-device/obs/filter-deleted":      deletedKept,
	"draw-244/draw-244-11-logout/obs/filter-deleted":             deletedKept,
	"draw-242/draw-242-11-logout/obs/filter-deleted":             deletedKept,
	"draw-241/draw-241-10-admin-expiry-on/dr-2/expiry-switch":    switchWorks,
	"draw-240/draw-240-18-logout/dr-2/expires-in":                logoutDate,
	"draw-238/draw-238-17-logout/dr-1/expires-in":                logoutDate,
	"draw-237/draw-237-16-logout/dr-2/expires-in":                logoutDate,
	"draw-236/draw-236-02-logout/dr-1/expires-in":                logoutDate,
	"draw-1176/draw-1176-15-logout/dr-1/expires-in":              logoutDate,
	"draw-1162/draw-1162-15-logout/dr-2/expires-in":              logoutDate,
	"draw-1156/draw-1156-12-logout/dr-2/expires-in":              logoutDate,
	"draw-1144/draw-1144-14-logout/dr-1/expires-in":              logoutDate,
	"draw-1143/draw-1143-02-delete-device/obs/filter-deleted":    deletedKept,
	"draw-1142/draw-1142-07-logout/dr-2/expires-in":              logoutDate,
	"draw-1138/draw-1138-03-logout/dr-2/expires-in":              logoutDate,
	"draw-1129/draw-1129-06-logout/obs/filter-deleted":           deletedKept,
	"draw-1128/draw-1128-17-relogin/dr-3/addresses":              addressesBack,
	"draw-1102/draw-1102-04-logout/dr-1/expires-in":              logoutDate,
	"draw-1101/draw-1101-08-logout/dr-1/expires-in":              logoutDate,
	"draw-1080/draw-1080-09-logout/dr-3/expires-in":              logoutDate,
	"draw-1059/draw-1059-16-relogin/dr-3/addresses":              addressesBack,
	"draw-1051/draw-1051-02-logout/dr-1/expires-in":              logoutDate,
	"draw-1027/draw-1027-05-logout/dr-1/expires-in":              logoutDate,
	"draw-147/draw-147-14-relogin/dr-3/outcome":                  slowAnswer,
	"draw-181/draw-181-10-admin-tags/dr-2/expiry-switch":         switchWorks,
	"draw-181/draw-181-11-join/dr-2/expiry-switch":               switchWorks,
	"draw-181/draw-181-12-set-hostname/dr-2/expiry-switch":       switchWorks,
	"draw-181/draw-181-13-relogin/dr-2/expiry-switch":            switchWorks,
	"draw-181/draw-181-14-admin-routes/dr-2/expiry-switch":       switchWorks,
	"draw-181/draw-181-16-admin-tags/dr-2/expiry-switch":         switchWorks,
	"draw-181/draw-181-18-relogin/dr-2/expiry-switch":            switchWorks,
	"draw-181/draw-181-15-admin-routes/dr-2/expiry-switch":       switchWorks,
	"draw-181/draw-181-17-advertise/dr-2/expiry-switch":          switchWorks,
	"draw-115/draw-115-18-relogin/dr-1/addresses":                addressesBack,
	"draw-146/draw-146-15-relogin/dr-1/outcome":                  slowAnswer,
	"draw-147/draw-147-12-relogin/dr-3/addresses":                addressesBack,
	"draw-152/draw-152-18-relogin/dr-2/addresses":                addressesBack,
	"draw-153/draw-153-07-relogin/dr-1/addresses":                addressesBack,
	"draw-160/draw-160-16-relogin/dr-1/addresses":                addressesBack,
	"draw-164/draw-164-07-relogin/dr-1/outcome":                  slowAnswer,
	"draw-181/draw-181-09-admin-expiry-on/dr-2/expiry-switch":    switchWorks,
	"draw-184/draw-184-15-relogin/dr-1/addresses":                addressesBack,
	"draw-201/draw-201-07-relogin/dr-1/addresses":                addressesBack,
	"draw-207/draw-207-17-relogin/dr-1/addresses":                addressesBack,
	"draw-210/draw-210-05-relogin/dr-1/addresses":                addressesBack,
	"draw-220/draw-220-16-relogin/dr-3/addresses":                addressesBack,
	"draw-228/draw-228-04-relogin/dr-1/addresses":                addressesBack,
	"draw-4/draw-4-05-relogin/dr-1/addresses":                    addressesBack,
	"draw-8/draw-8-18-relogin/dr-1/addresses":                    addressesBack,
}

// drawnAdminTags are the steps, by history, at which an owner or admin of the
// tailnet gets a tag for a device of theirs that the policy lets others give.
// SaaS lets them have any tag it defines (node-tags-ask-back); headscale has no
// such roles, refuses and expires the device, so the replay ends there.
var drawnAdminTags = map[string]string{
	"draw-1027": "draw-1027-11-bounce",
	"draw-1129": "draw-1129-11-set-tags",
	"draw-1134": "draw-1134-02-relogin",
	"draw-1153": "draw-1153-09-set-tags",
	"draw-1160": "draw-1160-03-set-tags",
	"draw-2101": "draw-2101-21-relogin",
	"draw-2153": "draw-2153-16-relogin",
	"draw-2165": "draw-2165-03-relogin",
	"draw-2184": "draw-2184-18-relogin",
	"draw-2215": "draw-2215-13-relogin",
	"draw-2226": "draw-2226-15-relogin",
	"draw-2268": "draw-2268-20-relogin",
	"draw-2285": "draw-2285-03-relogin",
	"draw-2288": "draw-2288-14-relogin",
	"draw-2330": "draw-2330-02-relogin",
	"draw-2331": "draw-2331-11-relogin",
	"draw-2337": "draw-2337-07-relogin",
	"draw-2357": "draw-2357-17-relogin",
	"draw-2368": "draw-2368-08-relogin",
	"draw-2378": "draw-2378-19-relogin",
	"draw-4161": "draw-4161-15-relogin",
}

// drawnWaitingRole are the captures, by the step their replay ends at, whose later
// steps depend on [waitingRole]: which of two devices got a login.
var drawnWaitingRole = map[string]string{
	"draw-2265": "draw-2265-15-admin-expiry-off",
	"draw-4000": "draw-4000-08-admin-expiry-off",
	"draw-4133": "draw-4133-19-admin-expiry-off",
	"draw-4149": "draw-4149-12-admin-expiry-off",
	"draw-4167": "draw-4167-15-admin-expiry-off",
}

// drawnWaitingTagged are the captures, by the step their replay ends at, whose later
// steps have a user's device where headscale keeps a tagged one: see [waitingTagged].
var drawnWaitingTagged = map[string]string{
	"draw-3064": "draw-3064-06-admin-expiry-off",
	"draw-3060": "draw-3060-16-admin-expiry-off",
	"draw-3053": "draw-3053-04-admin-expiry-off",
	"draw-3046": "draw-3046-11-admin-expiry-off",
	"draw-3044": "draw-3044-12-admin-expiry-off",
	"draw-3043": "draw-3043-05-admin-expiry-off",
	"draw-3042": "draw-3042-16-admin-expiry-off",
	"draw-3040": "draw-3040-08-admin-expiry-off",
	"draw-3037": "draw-3037-05-admin-expiry-off",
	"draw-3036": "draw-3036-20-admin-expiry-off",
	"draw-3032": "draw-3032-21-admin-expiry-off",
	"draw-3030": "draw-3030-05-admin-expiry-off",
	"draw-3029": "draw-3029-09-admin-expiry-off",
	"draw-3028": "draw-3028-09-admin-expiry-off",
	"draw-3019": "draw-3019-19-admin-expiry-off",
	"draw-3018": "draw-3018-05-admin-expiry-off",
	"draw-3017": "draw-3017-04-admin-expiry-off",
	"draw-3015": "draw-3015-15-admin-expiry-off",
	"draw-3012": "draw-3012-07-admin-expiry-off",
	"draw-3010": "draw-3010-04-admin-expiry-off",
	"draw-3008": "draw-3008-07-admin-expiry-off",
	"draw-3007": "draw-3007-05-admin-expiry-off",
	"draw-3006": "draw-3006-08-admin-expiry-off",
	"draw-3005": "draw-3005-17-admin-expiry-off",
	"draw-3004": "draw-3004-14-admin-expiry-off",
}

// drawnAddressesBack are the logins, by capture, step and machine, that get the
// addresses of a deleted device back that was not the machine's oldest. The
// addresses check knows the oldest only.
var drawnAddressesBack = map[string]bool{
	"draw-3026/draw-3026-09-relogin/dr-1": true,
	"draw-7/draw-7-06-relogin/dr-1":       true,
	"draw-4102/draw-4102-06-relogin/dr-1": true,
	"draw-4144/draw-4144-08-relogin/dr-1": true,
	"draw-4146/draw-4146-21-relogin/dr-1": true,
}

// drawnCaptures are all the draw-* captures.
func drawnCaptures(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/steps/draw-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = strings.TrimSuffix(filepath.Base(f), ".hujson")
	}

	return ids
}

// addrPairs pairs recorded addresses with headscale's, in both directions.
type addrPairs struct {
	toHS, toSaaS map[netip.Addr]netip.Addr
}

// pairAddrs adds the addresses of every device listed now to the pairs, and
// tells whether they still are one to one. A pair changes only for a new device
// of a step whose addresses are in [drawnDiffers] or [drawnAddressesBack].
func (run *reauthRun) pairAddrs(
	step string,
	devices []saasDevice,
	at time.Time,
) (*addrPairs, string) {
	pairs := &addrPairs{maps.Clone(run.addrs.toHS), maps.Clone(run.addrs.toSaaS)}

	var wrong []string

	for _, alias := range slices.Sorted(maps.Keys(run.r.clients)) {
		if run.r.twins[alias] {
			continue
		}

		want, got := saasDeviceViews(run.c, devices, alias, at), run.r.hsViews(alias)
		if len(want) != len(got) {
			wrong = append(
				wrong,
				fmt.Sprintf("%s: %d devices, not %d", alias, len(got), len(want)),
			)

			continue
		}

		_, listed := run.skips[run.c.TestID+"/"+step+"/"+alias+"/addresses"]
		listed = listed || drawnAddressesBack[run.c.TestID+"/"+step+"/"+alias]

		for i := range want {
			_, had := run.saasPrev[want[i].id]
			a, b := slices.Clone(want[i].ips), slices.Clone(got[i].ips)
			slices.SortFunc(a, netip.Addr.Compare)
			slices.SortFunc(b, netip.Addr.Compare)

			if len(a) != len(b) {
				wrong = append(wrong, fmt.Sprintf("%s: %v for %v", want[i].id, b, a))

				continue
			}

			for j := range a {
				if a[j].Is4() != b[j].Is4() ||
					cmp.Or(pairs.toSaaS[b[j]], a[j]) != a[j] ||
					cmp.Or(pairs.toHS[a[j]], b[j]) != b[j] && (had || !listed) {
					wrong = append(
						wrong,
						fmt.Sprintf("%s: %v for %v", want[i].id, b[j], a[j]),
					)
				}

				pairs.toHS[a[j]], pairs.toSaaS[b[j]] = b[j], a[j]
			}
		}
	}

	if len(wrong) > 0 {
		return pairs, strings.Join(wrong, "; ")
	}

	return pairs, "one to one"
}

// clockedHistory reports whether history id has keys that expire and clients that
// stop for a while, so its replay keeps to the recorded times.
func clockedHistory(id string) bool {
	seed, err := strconv.Atoi(strings.TrimPrefix(id, "draw-"))

	return err == nil && seed >= 2000 || strings.HasPrefix(id, "node-route-expired") ||
		strings.HasPrefix(id, "node-route-return")
}

// drawnClientChecks hold the step's clients that share a state to what theirs
// showed, and of the others whether they run. A client the probe stopped after a
// refused login shows what it was before.
func (run *reauthRun) drawnClientChecks(
	step testcapture.Step,
	devices []saasDevice,
) []stepCheck {
	for _, a := range step.Actions {
		switch a.Kind {
		case "disconnect_control":
			run.cut[a.Node] = true
		case "join", "relogin", "login", "switch_profile", "start", "up":
			run.cut[a.Node] = run.cut[a.Node] && len(step.Register[a.Node]) == 0
		}
	}

	var checks []stepCheck

	for _, name := range slices.Sorted(maps.Keys(step.Captures)) {
		view := step.Captures[name]

		switch {
		case name == "obs", run.cut[name]:
		case run.r.twins[name]:
			again := run.clients.clientChecks(name, view, devices)
			state := again[0].got
			again[0].got = func() string {
				err := run.r.pollAgain(name)
				if err != nil {
					return err.Error()
				}

				return state()
			}
			checks = append(checks, again...)
		default:
			checks = append(checks, stepCheck{
				name + "/state",
				view.BackendState,
				func() string { return run.clients.state(name) },
			})
		}
	}

	return checks
}

func TestDrawnHistories(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("testdata/steps/draw-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".hujson"), func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) { runDrawnHistory(t, f) })
		})
	}
}

func runDrawnHistory(t *testing.T, file string) {
	t.Helper()

	c, err := testcapture.Read(file)
	require.NoError(t, err)

	run := newReauthRun(t, c, false)

	run.addrs = &addrPairs{
		map[netip.Addr]netip.Addr{},
		map[netip.Addr]netip.Addr{},
	}

	for k, reason := range drawnDiffers {
		if !strings.HasPrefix(k, c.TestID+"/") {
			continue
		}

		run.skips[k] = reason
		if reason == addressesBack {
			run.headscale[k] = "new: IPv4 fresh, IPv6 fresh, node key reused"
		}
	}

	last, ends := drawnAdminTags[c.TestID], "headscale has no owner or admin role"
	if last == "" {
		last, ends = drawnWaitingRole[c.TestID], waitingRole
	}

	if last == "" {
		last, ends = drawnWaitingTagged[c.TestID], waitingTagged
	}

	require.True(
		t,
		last == "" || slices.ContainsFunc(
			c.Steps,
			func(s testcapture.Step) bool { return s.Name == last },
		),
		"no step %q",
		last,
	)

	for i, step := range c.Steps {
		if step.Name == "teardown" {
			break
		}

		if step.Name == last {
			run.ends = ends
			run.step(t, step)
			t.Logf("ENDS %s: %s", step.Name, ends)

			break
		}

		// A rename to a taken name, or a tag the policy no longer has: the
		// refusal is what the replay must answer too.
		adminRefused := step.Result == "setup-failed" &&
			(strings.Contains(step.Note, "admin-name") ||
				strings.Contains(step.Note, "admin-tags")) &&
			strings.Contains(step.Note, "status 400")

		// The recorder's wait ran out, but the step's list came after it and is
		// what the replay is held to.
		slowDelete := step.Result == "not-converged" &&
			strings.Contains(step.Note, "is still listed")

		if !adminRefused && !slowDelete &&
			!slices.Contains(
				[]string{"observed", "expected-refusal"},
				step.Result,
			) {
			t.Logf("ENDS %s: %s: %s", step.Name, step.Result, step.Note)

			break
		}

		run.step(t, step)

		if t.Failed() {
			t.Fatalf("FIRST %s (%d of %d)", step.Name, i, len(c.Steps))
		}
	}

	for k := range run.skips {
		if strings.HasPrefix(k, c.TestID+"/") && !run.evaluated[k] {
			t.Errorf("entry %q names no check", k)
		}
	}

	run.r.requireAnswered(t)
}
