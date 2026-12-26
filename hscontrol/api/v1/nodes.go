// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	registrations = append(registrations, registerNodes)
}

// errBackfillNotConfirmed guards BackfillNodeIPs behind explicit confirmed=true.
var errBackfillNotConfirmed = errors.New("not confirmed, aborting")

// registerMethodToV1Enum maps the stored register method onto the
// SCREAMING_SNAKE enum string the v1 contract emits.
var registerMethodToV1Enum = map[string]string{
	util.RegisterMethodAuthKey: "REGISTER_METHOD_AUTH_KEY",
	util.RegisterMethodOIDC:    "REGISTER_METHOD_OIDC",
	util.RegisterMethodCLI:     "REGISTER_METHOD_CLI",
}

// Node mirrors the v1 Node message. The protojson contract emits unpopulated
// fields: scalars and slices always (no omitempty), nested messages and optional
// timestamps as JSON null when unset.
type Node struct {
	ID              string          `format:"uint64"                                                                                      json:"id"`
	MachineKey      string          `json:"machineKey"`
	NodeKey         string          `json:"nodeKey"`
	DiscoKey        string          `json:"discoKey"`
	IPAddresses     []string        `json:"ipAddresses"                                                                                   nullable:"false"`
	Name            string          `json:"name"`
	User            *User           `json:"user"`
	LastSeen        *time.Time      `json:"lastSeen"                                                                                      nullable:"true"`
	Expiry          *time.Time      `json:"expiry"                                                                                        nullable:"true"`
	PreAuthKey      *NodePreAuthKey `json:"preAuthKey"`
	CreatedAt       time.Time       `json:"createdAt"`
	RegisterMethod  string          `enum:"REGISTER_METHOD_UNSPECIFIED,REGISTER_METHOD_AUTH_KEY,REGISTER_METHOD_CLI,REGISTER_METHOD_OIDC" json:"registerMethod"`
	GivenName       string          `json:"givenName"`
	Online          bool            `json:"online"`
	Ephemeral       bool            `json:"ephemeral"`
	ApprovedRoutes  []string        `json:"approvedRoutes"                                                                                nullable:"false"`
	AvailableRoutes []string        `json:"availableRoutes"                                                                               nullable:"false"`
	SubnetRoutes    []string        `json:"subnetRoutes"                                                                                  nullable:"false"`
	Tags            []string        `json:"tags"                                                                                          nullable:"false"`
}

// NodePreAuthKey is the PreAuthKey shape embedded in a Node response. The
// /preauthkey endpoints own the standalone request/response surface.
type NodePreAuthKey struct {
	User       *User      `json:"user"`
	ID         string     `format:"uint64"   json:"id"`
	Key        string     `json:"key"`
	Reusable   bool       `json:"reusable"`
	Ephemeral  bool       `json:"ephemeral"`
	Used       bool       `json:"used"`
	Expiration *time.Time `json:"expiration" nullable:"true"`
	CreatedAt  *time.Time `json:"createdAt"  nullable:"true"`
	AclTags    []string   `json:"aclTags"    nullable:"false"`
}

// SetTagsRequestBody mirrors v1.SetTagsRequest.
type SetTagsRequestBody struct {
	Tags []string `json:"tags,omitempty"`
}

// SetApprovedRoutesRequestBody mirrors v1.SetApprovedRoutesRequest.
type SetApprovedRoutesRequestBody struct {
	Routes []string `json:"routes,omitempty"`
}

// DebugCreateNodeRequestBody mirrors v1.DebugCreateNodeRequest.
type DebugCreateNodeRequestBody struct {
	User   string   `json:"user,omitempty"`
	Key    string   `json:"key,omitempty"`
	Name   string   `json:"name,omitempty"`
	Routes []string `json:"routes,omitempty"`
}

type (
	getNodeInput struct {
		NodeID string `format:"uint64" path:"nodeId"`
	}
	nodeOutput struct {
		Body struct {
			Node Node `json:"node"`
		}
	}
)

type (
	listNodesInput struct {
		User string `query:"user"`
	}
	listNodesOutput struct {
		Body struct {
			Nodes []Node `json:"nodes" nullable:"false"`
		}
	}
)

type (
	deleteNodeInput struct {
		NodeID string `format:"uint64" path:"nodeId"`
	}
	deleteNodeOutput struct {
		Body struct{}
	}
)

// ExpireNodeRequestBody mirrors v1.ExpireNodeRequest. Both fields are optional;
// an absent body, or one that gives neither, expires the node immediately, as
// gRPC does. Both are pointers so a member given, even false or the zero
// time, is told from one not given (absent or null, as protojson reads null).
type ExpireNodeRequestBody struct {
	Expiry        *time.Time `json:"expiry,omitempty"`
	DisableExpiry *bool      `json:"disableExpiry,omitempty"`
}

// expireNodeInput takes expiry and disableExpiry in the query, where 0.29 read
// them and web UIs still send them, or in the body. Resolve fills the query
// fields.
type expireNodeInput struct {
	NodeID string                 `format:"uint64"  path:"nodeId"`
	Body   *ExpireNodeRequestBody `required:"false"`

	queryExpiry  *time.Time
	queryDisable *bool
}

// expireQueryParams documents the query Resolve reads; the input struct
// cannot, since Huma's parser would read some forms the gateway refused.
var expireQueryParams = []*huma.Param{
	{
		Name:   "expiry",
		In:     "query",
		Schema: &huma.Schema{Type: huma.TypeString, Format: "date-time"},
	},
	{
		Name:        "disableExpiry",
		In:          "query",
		Description: "When true, sets expiry to null (node will never expire).",
		Schema:      &huma.Schema{Type: huma.TypeBoolean},
	},
}

// Resolve reads the query by the rules 0.29's grpc-gateway applied to
// ExpireNodeRequest (runtime/query.go, v2.29.0): a field by its JSON or proto
// name, a Timestamp in RFC 3339 or by its seconds and nanos, one value per
// name. A form the gateway refused, an unknown parameter, or two forms that
// disagree is a 400, so no query this cannot read changes the node.
func (in *expireNodeInput) Resolve(ctx huma.Context) []error {
	u := ctx.URL()

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return []error{huma.Error400BadRequest(err.Error())}
	}

	var (
		errs     []error
		disables []bool
		whole    *time.Time
		parts    bool
		seconds  int64
		nanos    int64
	)

	refuse := func(format string, a ...any) {
		errs = append(errs, huma.Error400BadRequest(fmt.Sprintf(format, a...)))
	}

	for _, key := range slices.Sorted(maps.Keys(query)) {
		path, values := gatewayQueryKey(key, query[key])

		// The path's own field, by either name, was filtered out
		// (query.go:57); queryMiddleware refuses nodeId.x, which was not.
		if path[0] == "node_id" || path[0] == "nodeId" {
			continue
		}

		name := strings.Join(path, ".")

		if len(values) > 1 {
			refuse("too many values for field %q: %s", name, strings.Join(values, ", "))

			continue
		}

		value := values[0]

		switch name {
		case "disableExpiry", "disable_expiry":
			v, err := strconv.ParseBool(value)
			if err != nil {
				refuse("parsing field %q: %v", name, err)

				continue
			}

			disables = append(disables, v)
		case "expiry":
			t, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				refuse("parsing field %q: %v", name, err)

				continue
			}

			// timestamppb.Timestamp.IsValid: years 1 to 9999.
			if t = t.UTC(); t.Year() < 1 {
				refuse("parsing field %q: %s before 0001-01-01", name, value)

				continue
			}

			whole = &t
		case "expiry.seconds", "expiry.nanos":
			bits := 64
			if name == "expiry.nanos" {
				bits = 32
			}

			v, err := strconv.ParseInt(value, 10, bits)
			if err != nil {
				refuse("parsing field %q: %v", name, err)

				continue
			}

			parts = true

			if name == "expiry.seconds" {
				seconds = v
			} else {
				nanos = v
			}
		default:
			refuse("unknown query parameter %q", key)
		}
	}

	// The gateway set the field once per name, in map order.
	if len(disables) == 2 && disables[0] != disables[1] {
		refuse("disableExpiry and disable_expiry differ")
	}

	if whole != nil && parts {
		refuse("expiry given whole and by its fields")
	}

	if len(errs) > 0 {
		return errs
	}

	if len(disables) > 0 {
		in.queryDisable = &disables[0]
	}

	switch {
	case whole != nil:
		in.queryExpiry = whole
	case parts:
		t := time.Unix(seconds, nanos).UTC()
		in.queryExpiry = &t
	}

	return nil
}

type renameNodeInput struct {
	NodeID  string `format:"uint64" path:"nodeId"`
	NewName string `path:"newName"`
}

type setTagsInput struct {
	NodeID string `format:"uint64" path:"nodeId"`
	Body   SetTagsRequestBody
}

type setApprovedRoutesInput struct {
	NodeID string `format:"uint64" path:"nodeId"`
	Body   SetApprovedRoutesRequestBody
}

type registerNodeInput struct {
	User string `query:"user"`
	Key  string `query:"key"`
}

type backfillNodeIPsInput struct {
	Confirmed bool `query:"confirmed"`
}

type backfillNodeIPsOutput struct {
	Body struct {
		Changes []string `json:"changes" nullable:"false"`
	}
}

type debugCreateNodeInput struct {
	Body DebugCreateNodeRequestBody
}

func registerNodes(api huma.API, b Backend) {
	registerNodeReadOps(api, b)
	registerNodeWriteOps(api, b)
	registerNodeAdminOps(api, b)
}

func registerNodeReadOps(api huma.API, b Backend) {
	huma.Register(api, huma.Operation{
		OperationID: "getNode",
		Method:      http.MethodGet,
		Path:        "/api/v1/node/{nodeId}",
		Summary:     "Get node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *getNodeInput) (*nodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		node, ok := b.State.GetNodeByID(nodeID)
		if !ok {
			return nil, huma.Error404NotFound("node not found")
		}

		joined, err := b.joinedWith(node)
		if err != nil {
			return nil, err
		}

		return b.nodeOut(node, joined), nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "listNodes",
		Method:      http.MethodGet,
		Path:        "/api/v1/node",
		Summary:     "List nodes",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *listNodesInput) (*listNodesOutput, error) {
		// One snapshot, so a failover mid-list cannot show a prefix under
		// two routers or none.
		snap := b.State.NodeSnapshot()

		nodes := snap.ListNodes()

		if in.User != "" {
			user, err := b.State.GetUserByName(in.User)
			if err != nil {
				return nil, mapError("listing nodes", err)
			}

			nodes = snap.ListNodesByUser(types.UserID(user.ID))
		}

		keys, err := b.State.NodeAuthKeys(nodes)
		if err != nil {
			return nil, mapError("reading the nodes' auth keys", err)
		}

		out := &listNodesOutput{}
		out.Body.Nodes = make([]Node, nodes.Len())

		for i, node := range nodes.All() {
			n := nodeFromView(node)
			n.PreAuthKey = nodePreAuthKey(keys[node.AuthKeyID().GetOr(0)])

			// Tags-as-identity: tagged nodes are presented as the special
			// TaggedDevices user.
			if node.IsTagged() {
				user := userFromView(types.TaggedDevices.View())
				n.User = &user
			}

			// SubnetRoutes is the routes actively served, exit routes included.
			n.SubnetRoutes = util.PrefixesToString(
				append(snap.PrimaryRoutesForNode(node.ID()), node.ExitRoutes()...),
			)

			out.Body.Nodes[i] = n
		}

		// Match the gRPC handler's ascending-ID ordering.
		slices.SortFunc(out.Body.Nodes, func(a, b Node) int {
			return cmpNodeID(a.ID, b.ID)
		})

		return out, nil
	})
}

// asked is what the query and the body ask for: disableExpiry turns key expiry off and
// keeps the time, which v1 shows as none; explicit expiry honoured; neither given expires
// now. Both set is a 400.
func (in *expireNodeInput) asked() (bool, *time.Time, error) {
	disableExpiry := in.queryDisable != nil && *in.queryDisable
	customExpiry := in.queryExpiry

	if in.Body != nil {
		// A query and a body that disagree are no request to read either
		// way.
		if b := in.Body.DisableExpiry; b != nil {
			if in.queryDisable != nil && *in.queryDisable != *b {
				return false, nil, huma.Error400BadRequest(
					"disableExpiry in the query and the body differ",
				)
			}

			disableExpiry = disableExpiry || *b
		}

		// Two different times leave no safe guess; expiring now would lose
		// the node.
		if customExpiry != nil && in.Body.Expiry != nil &&
			!customExpiry.Equal(*in.Body.Expiry) {
			return false, nil, huma.Error400BadRequest(
				"expiry in the query and the body differ",
			)
		}

		if customExpiry == nil {
			customExpiry = in.Body.Expiry
		}
	}

	if disableExpiry && customExpiry != nil {
		return false, nil, huma.Error400BadRequest(
			"cannot set both disable_expiry and expiry",
		)
	}

	return disableExpiry, customExpiry, nil
}

func registerNodeWriteOps(api huma.API, b Backend) {
	huma.Register(api, huma.Operation{
		OperationID: "deleteNode",
		Method:      http.MethodDelete,
		Path:        "/api/v1/node/{nodeId}",
		Summary:     "Delete node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *deleteNodeInput) (*deleteNodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		node, ok := b.State.GetNodeByID(nodeID)
		if !ok {
			return nil, huma.Error404NotFound("node not found")
		}

		err = b.State.DeleteNode(node)

		// Another delete removed it after the lookup.
		if errors.Is(err, state.ErrNodeNotInNodeStore) {
			return nil, huma.Error404NotFound("node not found")
		}

		if err != nil {
			return nil, mapError("deleting node", err)
		}

		return &deleteNodeOutput{}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "expireNode",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/{nodeId}/expire",
		Summary:     "Expire node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
		Parameters:  expireQueryParams,
	}, func(ctx context.Context, in *expireNodeInput) (*nodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		disableExpiry, customExpiry, err := in.asked()
		if err != nil {
			return nil, err
		}

		joined, err := b.keyOf(nodeID)
		if err != nil {
			return nil, err
		}

		expiry := time.Now()

		switch {
		case disableExpiry:
			node, expErr := b.State.SetNodeKeyExpiryDisabled(nodeID, true)
			if expErr != nil {
				return nil, mapError("expiring node", expErr)
			}

			return b.nodeOut(node, joined), nil
		case customExpiry != nil:
			expiry = *customExpiry
		}

		// As before key expiry could be turned off: the node expires.
		node, err := b.State.ExpireNodeAt(nodeID, expiry)
		if err != nil {
			return nil, mapError("expiring node", err)
		}

		return b.nodeOut(node, joined), nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "renameNode",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/{nodeId}/rename/{newName}",
		Summary:     "Rename node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *renameNodeInput) (*nodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		joined, err := b.keyOf(nodeID)
		if err != nil {
			return nil, err
		}

		node, err := b.State.RenameNode(nodeID, in.NewName)
		if err != nil {
			return nil, mapError("renaming node", err)
		}

		return b.nodeOut(node, joined), nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "setTags",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/{nodeId}/tags",
		Summary:     "Set tags",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *setTagsInput) (*nodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		// Tagged nodes must keep at least one tag, so reject an empty set
		// before touching state, as gRPC does.
		if len(in.Body.Tags) == 0 {
			return nil, huma.Error400BadRequest(
				"cannot remove all tags from a node - tagged nodes must have at least one tag",
			)
		}

		for _, tag := range in.Body.Tags {
			tagErr := validateTag(tag)
			if tagErr != nil {
				return nil, huma.Error400BadRequest("setting tags", tagErr)
			}
		}

		_, found := b.State.GetNodeByID(nodeID)
		if !found {
			return nil, huma.Error404NotFound("node not found")
		}

		joined, err := b.keyOf(nodeID)
		if err != nil {
			return nil, err
		}

		node, err := b.State.SetNodeTags(nodeID, in.Body.Tags)
		if state.Unsure(err) != nil {
			return nil, mapError("setting tags", err)
		}

		if err != nil {
			return nil, huma.Error400BadRequest("setting tags", err)
		}

		return b.nodeOut(node, joined), nil
	})
}

func registerNodeAdminOps(api huma.API, b Backend) {
	huma.Register(api, huma.Operation{
		OperationID: "setApprovedRoutes",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/{nodeId}/approve_routes",
		Summary:     "Set approved routes",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *setApprovedRoutesInput) (*nodeOutput, error) {
		nodeID, err := parseNodeID(in.NodeID)
		if err != nil {
			return nil, err
		}

		var newApproved []netip.Prefix

		for _, route := range in.Body.Routes {
			prefix, parseErr := netip.ParsePrefix(route)
			if parseErr != nil {
				return nil, huma.Error400BadRequest("parsing route", parseErr)
			}

			maskErr := util.CheckRouteMasked(prefix)
			if maskErr != nil {
				return nil, huma.Error400BadRequest(
					prefix.String() + " " + maskErr.Error(),
				)
			}

			// One exit route implies both families, else the client won't
			// annotate the node as an exit node.
			if prefix == tsaddr.AllIPv4() || prefix == tsaddr.AllIPv6() {
				newApproved = append(newApproved, tsaddr.AllIPv4(), tsaddr.AllIPv6())
			} else {
				newApproved = append(newApproved, prefix)
			}
		}

		slices.SortFunc(newApproved, netip.Prefix.Compare)
		newApproved = slices.Compact(newApproved)

		joined, err := b.keyOf(nodeID)
		if err != nil {
			return nil, err
		}

		node, err := b.State.SetApprovedRoutes(nodeID, newApproved)
		if err != nil {
			return nil, mapError("setting approved routes", err)
		}

		out := b.nodeOut(node, joined)
		// SubnetRoutes here excludes exit routes, unlike the list handler.
		out.Body.Node.SubnetRoutes = util.PrefixesToString(
			b.State.GetNodePrimaryRoutes(node.ID()),
		)

		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "registerNode",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/register",
		Summary:     "Register node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *registerNodeInput) (*nodeOutput, error) {
		registrationID, err := types.AuthIDFromString(in.Key)
		if err != nil {
			return nil, huma.Error400BadRequest("registering node", err)
		}

		user, err := b.State.GetUserByName(in.User)
		if err != nil {
			return nil, mapError("looking up user", err)
		}

		node, _, err := b.State.HandleNodeFromAuthPathBy(
			ctx,
			registrationID,
			nil,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodCLI,
		)
		if err != nil {
			return nil, mapError("registering node", err)
		}

		return b.registeredOut(node), nil
	})

	// TODO(0.33): remove with /api/v1. No CLI calls it since 0.30.
	huma.Register(api, huma.Operation{
		OperationID: "backfillNodeIPs",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/backfillips",
		Summary:     "Backfill node IPs",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *backfillNodeIPsInput) (*backfillNodeIPsOutput, error) {
		if !in.Confirmed {
			return nil, huma.Error400BadRequest(
				"backfilling node IPs",
				errBackfillNotConfirmed,
			)
		}

		changes, err := b.State.BackfillNodeIPs()
		if err != nil {
			return nil, huma.Error500InternalServerError("backfilling node IPs", err)
		}

		out := &backfillNodeIPsOutput{}
		out.Body.Changes = changes

		if out.Body.Changes == nil {
			out.Body.Changes = []string{}
		}

		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "debugCreateNode",
		Method:      http.MethodPost,
		Path:        "/api/v1/debug/node",
		Summary:     "Debug create node",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, in *debugCreateNodeInput) (*nodeOutput, error) {
		user, err := b.State.GetUserByName(in.Body.User)
		if err != nil {
			return nil, mapError("looking up user", err)
		}

		routes, err := util.StringToIPPrefix(in.Body.Routes)
		if err != nil {
			return nil, huma.Error400BadRequest("parsing routes", err)
		}

		registrationID, err := types.AuthIDFromString(in.Body.Key)
		if err != nil {
			return nil, huma.Error400BadRequest("debug creating node", err)
		}

		regData := &types.RegistrationData{
			NodeKey:    key.NewNode().Public(),
			MachineKey: key.NewMachine().Public(),
			Hostname:   in.Body.Name,
			// zero time, not nil, to keep proto JSON round-trip semantics
			Expiry: &time.Time{},
		}

		authRegReq := types.NewRegisterAuthRequest(regData)

		err = b.State.SetAuthCacheEntry(registrationID, authRegReq)
		if err != nil {
			return nil, mapError("starting authentication", err)
		}

		// Synthetic echo; the real node is created later via the auth path
		// from the cached registration data.
		echoNode := types.Node{
			NodeKey:    regData.NodeKey,
			MachineKey: regData.MachineKey,
			Hostname:   regData.Hostname,
			User:       user,
			Expiry:     &time.Time{},
			LastSeen:   &time.Time{},
			Hostinfo: &tailcfg.Hostinfo{
				Hostname:    in.Body.Name,
				OS:          "TestOS",
				RoutableIPs: routes,
			},
		}

		out := &nodeOutput{}
		out.Body.Node = nodeFromView(echoNode.View())

		return out, nil
	})
}

// nodeFromView builds the Node response from a NodeView, reading through the
// view accessors. SubnetRoutes and PreAuthKey are left empty; callers that
// serve them set them explicitly.
func nodeFromView(view types.NodeView) Node {
	n := Node{
		ID:              view.StringID(),
		MachineKey:      view.MachineKey().String(),
		NodeKey:         view.NodeKey().String(),
		DiscoKey:        view.DiscoKey().String(),
		IPAddresses:     nonNilStrings(view.IPsAsString()),
		Name:            view.Hostname(),
		CreatedAt:       view.CreatedAt(),
		RegisterMethod:  registerMethodEnum(view.RegisterMethod()),
		GivenName:       view.GivenName(),
		Online:          view.IsOnline().Valid() && view.IsOnline().Get(),
		Ephemeral:       view.IsEphemeral(),
		ApprovedRoutes:  nonNilStrings(util.PrefixViewToString(view.ApprovedRoutes())),
		AvailableRoutes: nonNilStrings(util.PrefixViewToString(view.AnnouncedRoutes())),
		SubnetRoutes:    []string{},
		Tags:            nonNilStrings(view.Tags().AsSlice()),
	}

	if view.User().Valid() {
		user := userFromView(view.User())
		n.User = &user
	}

	if view.LastSeen().Valid() {
		ls := view.LastSeen().Get()
		n.LastSeen = &ls
	}

	// A node with key expiry off shows none, as before the switch existed.
	if exp, ok := view.KeyExpiry(); ok {
		n.Expiry = &exp
	}

	return n
}

// keyOf is [Backend.joinedWith] of the node id as it is now. A write reads it first:
// once the write is stored, a failed read must not answer it.
func (b Backend) keyOf(id types.NodeID) (*types.PreAuthKey, error) {
	node, ok := b.State.GetNodeByID(id)
	if !ok {
		return nil, nil //nolint:nilnil // the write says so
	}

	return b.joinedWith(node)
}

// joinedWith is the auth key that node refers to, as stored; nil without one.
func (b Backend) joinedWith(node types.NodeView) (*types.PreAuthKey, error) {
	if !node.AuthKeyID().Valid() {
		return nil, nil //nolint:nilnil // no key is no error
	}

	key, err := b.State.GetPreAuthKeyByID(node.AuthKeyID().Get())
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // the key is deleted
	}

	if err != nil {
		return nil, mapError("reading the node's auth key", err)
	}

	return key, nil
}

// nodeOut is node, with the auth key it refers to: joined, unless a login changed the
// key since that was read.
func (b Backend) nodeOut(node types.NodeView, joined *types.PreAuthKey) *nodeOutput {
	out := &nodeOutput{}
	out.Body.Node = nodeFromView(node)

	id, ok := node.AuthKeyID().GetOk()
	if !ok {
		return out
	}

	if joined == nil || joined.ID != id {
		var err error

		// What was asked is done and stored: a failed read leaves the key out.
		joined, err = b.joinedWith(node)
		if err != nil {
			log.Warn().
				Err(err).
				EmbedObject(node).
				Msg("answering without the node's auth key")
		}
	}

	out.Body.Node.PreAuthKey = nodePreAuthKey(joined)

	return out
}

// registeredOut is the node that a login gave, which only now says which one it took.
func (b Backend) registeredOut(node types.NodeView) *nodeOutput {
	return b.nodeOut(node, nil)
}

// nodePreAuthKey builds the embedded NodePreAuthKey, masking the secret to its
// identifier prefix; nil without a key.
func nodePreAuthKey(key *types.PreAuthKey) *NodePreAuthKey {
	if key == nil {
		return nil
	}

	pak := &NodePreAuthKey{
		ID:         formatID(key.ID),
		Key:        maskedPreAuthKey(key.Prefix),
		Reusable:   key.Reusable,
		Ephemeral:  key.Ephemeral,
		Used:       key.Used,
		Expiration: key.Expiration,
		CreatedAt:  key.CreatedAt,
		AclTags:    nonNilStrings(key.Tags),
	}

	if key.User != nil {
		user := userFromView(key.User.View())
		pak.User = &user
	}

	return pak
}

// registerMethodEnum maps the stored register method onto the v1 enum string,
// defaulting to REGISTER_METHOD_UNSPECIFIED for unknown values.
func registerMethodEnum(method string) string {
	if enum, ok := registerMethodToV1Enum[method]; ok {
		return enum
	}

	return "REGISTER_METHOD_UNSPECIFIED"
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}

// cmpNodeID orders two decimal node-ID strings numerically, matching the gRPC
// handler's ascending-ID ordering.
func cmpNodeID(a, b string) int {
	ai, _ := strconv.ParseUint(a, 10, 64)
	bi, _ := strconv.ParseUint(b, 10, 64)

	switch {
	case ai < bi:
		return -1
	case ai > bi:
		return 1
	default:
		return 0
	}
}

func parseNodeID(s string) (types.NodeID, error) {
	err := refuseLeadingZero(s, "node_id")
	if err != nil {
		return 0, err
	}

	id, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, huma.Error400BadRequest(
			"type mismatch, parameter: node_id, error: " + err.Error(),
		)
	}

	return types.NodeID(id), nil
}
