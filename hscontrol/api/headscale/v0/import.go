package apiv0

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/types/key"
)

// ImportBody is the body of POST /import: a tailnet as another control
// server holds it.
type ImportBody struct {
	Users  []ImportUserBody `doc:"Users to create. A user of the same name that exists is reused as it is, when the email and providerId given are its own." json:"users"           nullable:"false"`
	Policy Optional[string] `doc:"The policy, HuJSON, to put in force once the users exist; left out keeps the policy in force. Database mode only."         json:"policy,omitzero"`
	Nodes  []ImportNodeBody `doc:"Nodes to create, each with its keys and addresses."                                                                        json:"nodes"           nullable:"false"`
}

// ImportUserBody is a user of an import.
type ImportUserBody struct {
	Name          string           `doc:"The username."                                                                                                                                                                                         json:"name"                maxLength:"254"`
	DisplayName   string           `doc:"\"\" for none."                                                                                                                                                                                        json:"displayName"         maxLength:"128"`
	Email         string           `doc:"\"\" for none."                                                                                                                                                                                        json:"email"               maxLength:"254"`
	ProfilePicURL string           `doc:"An absolute http or https URL; \"\" for none."                                                                                                                                                         json:"profilePicUrl"       maxLength:"2048"`
	ProviderID    Optional[string] `doc:"The identity at the identity provider that logs in as the user: the issuer, a slash and the subject, stored as a login would store it. Left out for a local user. A user that is reused must have it." json:"providerId,omitzero" maxLength:"2048"`
}

// ImportNodeBody is a node of an import.
type ImportNodeBody struct {
	ID                string              `doc:"The ID it has elsewhere; \"\" for one this server picks."                                                                                                                                                                                                                                      json:"id"                       maxLength:"20"`
	StableID          string              `doc:"The stable ID it has elsewhere, nodeId on Tailscale: letters and digits, not only digits; \"\" for its ID in decimal."                                                                                                                                                                         json:"stableId"                 maxLength:"64"`
	MachineKey        string              `doc:"mkey:…, the key a client that logs in again is known by."                                                                                                                                                                                                                                      json:"machineKey"               maxLength:"80"`
	NodeKey           string              `doc:"nodekey:…"                                                                                                                                                                                                                                                                                     json:"nodeKey"                  maxLength:"80"`
	Name              string              `doc:"The name, a DNS label."                                                                                                                                                                                                                                                                        json:"name"                     maxLength:"63"`
	Hostname          string              `doc:"What the node reports. A name made from it follows it when the client reports another."                                                                                                                                                                                                        json:"hostname"                 maxLength:"255"`
	IPv4              string              `doc:"\"\" for none; one of ipv4 and ipv6 is needed."                                                                                                                                                                                                                                                json:"ipv4"                     maxLength:"15"`
	IPv6              string              `doc:"\"\" for none."                                                                                                                                                                                                                                                                                json:"ipv6"                     maxLength:"39"`
	User              string              `doc:"The name of the owner among users; \"\" for a tagged node."                                                                                                                                                                                                                                    json:"user"                     maxLength:"254"`
	Tags              []string            `doc:"The tags that own the node, each in tagOwners of the policy; [] for a node a user owns."                                                                                                                                                                                                       json:"tags"                     maxItems:"256"  nullable:"false"`
	ApprovedRoutes    []string            `doc:"IP prefixes, approved as given: an exit node needs both 0.0.0.0/0 and ::/0."                                                                                                                                                                                                                   json:"approvedRoutes"           maxItems:"4096" nullable:"false"`
	AnnouncedRoutes   Optional[[]string]  `doc:"IP prefixes the node announced elsewhere, held until it announces here: the policy is judged by them. A route serves once announced, approved and its node back, as for any node; an exit node needs both families. An exit prefix announces its family alone. Left out: its approved routes." json:"announcedRoutes,omitzero" maxItems:"4096" nullable:"false"`
	Expiry            Optional[time.Time] `doc:"Left out: the default node expiry, unless keyExpiryDisabled."                                                                                                                                                                                                                                  json:"expiry,omitzero"`
	KeyExpiryDisabled bool                `json:"keyExpiryDisabled"`
	Created           time.Time           `json:"created"`
	Approved          bool                `doc:"Whether the device may join the tailnet, as device approval decides."                                                                                                                                                                                                                          json:"approved"`
}

// ImportResult is what an import made, or in a dry run would make.
type ImportResult struct {
	DryRun    bool            `doc:"Nothing was written."                                                    json:"dryRun"`
	Users     []ImportedUser  `doc:"Each user of the request, in its order."                                 json:"users"     nullable:"false"`
	PolicySet bool            `doc:"The policy was replaced, or in a dry run would be."                      json:"policySet"`
	Nodes     []NodeReference `doc:"Each node of the request, in its order; in a dry run each with id \"\"." json:"nodes"     nullable:"false"`
}

// ImportedUser is a user of an import.
type ImportedUser struct {
	ID      string `doc:"\"\" for a user a dry run would create."       json:"id"`
	Name    string `json:"name"`
	Created bool   `doc:"false for a user that existed and was reused." json:"created"`
}

// ImportRefusal is one field of an import that the server refuses, in
// details.refusals of import_refused.
type ImportRefusal struct {
	Location string         `doc:"The field, such as body.nodes[2].ipv4."                                    json:"location"`
	Reason   string         `doc:"Why. A client must accept a reason it does not know."                      enum:"idInUse,idRetired,stableIdInUse,machineKeyInUse,nodeKeyInUse,addressInUse,addressOutsidePrefixes,addressReserved,nameTaken,nameInvalid,tagNotInPolicy,userNameTaken,userEmailTaken,userProviderIdTaken" json:"reason"`
	Holder   *ProblemObject `doc:"The node or user that holds what the field asks for; null when none does." json:"holder"`
}

// ImportRefusedDetails is details of import_refused.
type ImportRefusedDetails struct {
	Refusals []ImportRefusal `json:"refusals" nullable:"false"`
}

// MaxImportBody is the most bytes of an import, the ceiling of every v0 body.
//
// shortcut: a whole tailnet in one body of 1 MiB, some thousands of nodes;
// split the import into pages when a tailnet outgrows it.
const MaxImportBody = maxBodyCeiling

type importInput struct {
	DryRun bool `doc:"Run every check, answer what the import would make, and write nothing." query:"dryRun"`
	Body   ImportBody
}

// tokenCannotImport keeps a token from importing: an import puts machines
// into users' tailnets and can give users identities of the identity
// provider, both of which a token may never do on their own operations.
var tokenCannotImport = tokenRule{
	name:       "token_cannot_import",
	why:        "An OAuth access token cannot import a tailnet, whatever its scopes: an import registers nodes to users and can bind users to identities of the identity provider. Use an API key or the unix socket.",
	everyToken: true,
}

func registerImport(api huma.API, b Backend) {
	op := huma.Operation{
		OperationID: "importTailnet",
		Method:      http.MethodPost,
		Path:        Prefix + "/import",
		Summary:     "Create users, a policy and nodes as another control server holds them",
		Description: "Makes the users, then the policy, then the nodes, each node with the ID, stable ID, keys, addresses, name, owner and approved routes it has elsewhere, so that its client, pointed at this server, logs in again as the same node: with an auth key of its user, or a tagged auth key. Everything is checked, then written in one transaction: an import that is refused or fails writes nothing, except one answered import_unsettled. " +
			"A field another node or user holds is import_refused, never merged or renamed; a user of the same name is reused when the email and providerId given are its own. The policy is checked against the users and nodes the import leaves; in file mode an import with a policy is policy_read_only.",
		Tags:         []string{"Import"},
		MaxBodyBytes: MaxImportBody,
	}

	register(api, op, needs(scope.All).withTokenRules(&tokenCannotImport), []answer{
		{code: CodeImportRefused},
		{code: CodePolicyInvalid},
		{code: CodePolicyReadOnly},
		{code: CodeImportUnsettled},
	}, func(ctx context.Context, in *importInput) (*struct{ Body ImportResult }, error) {
		res, changes, err := b.State.ImportTailnet(ctx, in.Body.toImport(), in.DryRun)
		b.Change(changes...)

		refused, isRefused := errors.AsType[*state.ImportRefusedError](err)

		switch {
		case errors.Is(err, state.ErrPolicyReadOnly):
			p := newProblem(
				CodePolicyReadOnly,
				"The policy is read from a file; import without one and put it in that file.",
			)
			p.Details["path"] = b.State.Policy().Path

			return nil, p
		case isRefused:
			return nil, b.importRefused(refused)
		case errors.Is(err, state.ErrImportUnsettled):
			return nil, newProblem(
				CodeImportUnsettled,
				"The import was written, or may have been, or one before it was, but is not all in force. Restart Headscale to load what the database holds, then list the users and nodes before sending it again.",
			)
		case err != nil:
			return nil, policyInvalid(
				err,
				"The policy is not valid against the tailnet the import leaves. Nothing was written.",
			)
		}

		return &struct{ Body ImportResult }{Body: importAnswer(in, res)}, nil
	})

	problemDetails(api, op.Path, op.Method)

	details, _ := api.OpenAPI().Paths[op.Path].Post.Extensions["x-problem-details"].(map[string]any)
	details[string(CodeImportRefused)] = api.OpenAPI().Components.Schemas.Schema(
		reflect.TypeFor[ImportRefusedDetails](),
		true,
		"",
	)
}

// toImport is the import the body asks for, checked by its fieldErrors.
func (b *ImportBody) toImport() state.Import {
	imp := state.Import{
		Users: make([]state.ImportUser, len(b.Users)),
		Nodes: make([]state.ImportNode, len(b.Nodes)),
	}

	if b.Policy.Set {
		imp.Policy = &b.Policy.Value
	}

	for i, u := range b.Users {
		imp.Users[i] = state.ImportUser{
			Name:          u.Name,
			DisplayName:   u.DisplayName,
			Email:         u.Email,
			ProfilePicURL: u.ProfilePicURL,
			// "" when left out.
			ProviderIdentifier: types.CleanIdentifier(u.ProviderID.Value),
		}
	}

	for i, n := range b.Nodes {
		node := state.ImportNode{
			StableID:          n.StableID,
			Name:              n.Name,
			Hostname:          n.Hostname,
			User:              n.User,
			Tags:              n.Tags,
			ApprovedRoutes:    literalRoutes(n.ApprovedRoutes),
			Expiry:            n.Expiry.Value,
			KeyExpiryDisabled: n.KeyExpiryDisabled,
			Created:           n.Created,
			Approved:          n.Approved,
		}
		if n.AnnouncedRoutes.Set {
			node.AnnouncedRoutes = literalRoutes(n.AnnouncedRoutes.Value)
		}

		node.ID, _ = pathID[types.NodeID](n.ID)
		_ = node.MachineKey.UnmarshalText([]byte(n.MachineKey))
		_ = node.NodeKey.UnmarshalText([]byte(n.NodeKey))
		node.IPv4, _ = netip.ParseAddr(n.IPv4)
		node.IPv6, _ = netip.ParseAddr(n.IPv6)
		imp.Nodes[i] = node
	}

	return imp
}

// literalRoutes is routes, checked by [routeErrors], sorted and once each.
// Unlike [approvedRoutes] it adds no exit prefix: an import approves nothing
// the other server did not.
func literalRoutes(routes []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		out = append(out, netip.MustParsePrefix(r))
	}

	slices.SortFunc(out, netip.Prefix.Compare)

	return slices.Compact(out)
}

// CheckImport is every field of body, an import as JSON, that POST /import
// refuses before it reads the server: a client that plans an import checks
// it here, so that the server refuses nothing the client could have seen.
// The server stops at the first of its size, schema and own checks that
// fails; this reports all three, a body too large at location body.
func CheckImport(body []byte) ([]FieldError, error) {
	var (
		b   ImportBody
		raw any
	)

	err := bodyFormat.Unmarshal(body, &b)
	if err != nil {
		return nil, err
	}

	err = bodyFormat.Unmarshal(body, &raw)
	if err != nil {
		return nil, err
	}

	reg, schema := importSchema()
	pb := huma.NewPathBuffer([]byte{}, 0)
	pb.Push("body")

	res := &huma.ValidateResult{}
	huma.Validate(reg, schema, pb, huma.ModeWriteToServer, raw, res)

	em := &huma.ErrorModel{Status: http.StatusUnprocessableEntity}

	for _, e := range res.Errors {
		d := &huma.ErrorDetail{}
		if errors.As(e, &d) {
			em.Errors = append(em.Errors, d)
		}
	}

	for _, f := range b.fieldErrors() {
		em.Errors = append(
			em.Errors,
			&huma.ErrorDetail{
				Location: f.Location,
				Message:  f.Message,
				Value:    userFieldError{FieldError: f},
			},
		)
	}

	errs := fromHumaError(em).Errors

	var absent []FieldError

	nulls(reflect.ValueOf(&b).Elem(), "body", false, &absent)

	for _, e := range absent {
		// The schema may have refused the null already.
		if !slices.ContainsFunc(errs, func(have FieldError) bool {
			return have.Location == e.Location
		}) {
			errs = append(errs, e)
		}
	}

	if len(body) > MaxImportBody {
		errs = append(errs, FieldError{
			Location: "body",
			Message: "is more than the " + strconv.Itoa(
				MaxImportBody,
			) + " bytes the server takes",
		})
	}

	return errs, nil
}

// importSchema is the schema the server checks the body of POST /import by.
var importSchema = sync.OnceValues(func() (huma.Registry, *huma.Schema) {
	oapi := NewAPI(chi.NewMux(), Backend{}, specVersion).OpenAPI()
	op := oapi.Paths[Prefix+"/import"].Post

	return oapi.Components.Schemas, op.RequestBody.Content["application/json"].Schema
})

// userFieldErrors is what is wrong with the users, and the names an owner
// can be named by.
func (b *ImportBody) userFieldErrors() ([]FieldError, map[string]bool) {
	var errs []FieldError

	add := func(loc, msg string) {
		errs = append(errs, FieldError{Location: loc, Message: msg})
	}

	// The users before, each with its place as ID; an owner is named exactly.
	before := make([]types.User, 0, len(b.Users))

	names := map[string]bool{}
	taken := func(field string, err error) {
		if t, ok := errors.AsType[*db.UserTakenError](err); ok {
			add(
				field,
				"is also the name, email or providerId of users["+
					strconv.FormatUint(uint64(t.Holder.ID)-1, 10)+"]",
			)
		}
	}

	for i, u := range b.Users {
		at := "body.users[" + strconv.Itoa(i) + "]."

		for _, f := range []struct{ name, text string }{
			{"name", u.Name},
			{"displayName", u.DisplayName},
			{"email", u.Email},
			{"profilePicUrl", u.ProfilePicURL},
		} {
			c := userFieldChecks[f.name]

			switch {
			case types.ValidateUserText(f.text) != nil:
				add(at+f.name, hasControlCharacter)
			case f.text == "" && f.name != "name":
			case c.check(f.text) != nil:
				add(at+f.name, c.message)
			}
		}

		taken(at+"name", db.CheckUserTexts(before, 0, u.Name, ""))
		taken(at+"email", db.CheckUserTexts(before, 0, "", u.Email))

		user := types.User{
			Name: u.Name, Email: u.Email,
			//nolint:gosec // an index
			ID: uint(i + 1),
		}

		// A null is refused as one.
		if u.ProviderID.Set && !u.ProviderID.Null {
			id, message := checkProviderID(u.ProviderID.Value)

			if message != "" {
				add(at+"providerId", message)
			} else {
				taken(at+"providerId", db.CheckUserProviderIdentifier(before, 0, id))
				user.ProviderIdentifier = sql.NullString{String: id, Valid: true}
			}
		}

		before = append(before, user)
		names[u.Name] = true
	}

	return errs, names
}

// ownerAndTimeErrors checks who owns n, its routes and its times.
func (n *ImportNodeBody) ownerAndTimeErrors(
	at string,
	names map[string]bool,
) []FieldError {
	var errs []FieldError

	add := func(loc, msg string) {
		errs = append(errs, FieldError{Location: loc, Message: msg})
	}

	switch {
	case (n.User == "") == (len(n.Tags) == 0):
		add(
			at+"user",
			"is set with tags, or neither is; a node is owned by one user or by tags",
		)
	case n.User != "" && !names[n.User]:
		add(at+"user", "names no user of users")
	}

	for j, t := range n.Tags {
		if !strings.HasPrefix(t, "tag:") {
			add(at+"tags["+strconv.Itoa(j)+"]", "is not a tag, tag: and a name")
		}
	}

	errs = append(
		errs,
		routeErrors(at+"approvedRoutes", n.ApprovedRoutes)...,
	)
	errs = append(
		errs,
		routeErrors(at+"announcedRoutes", n.AnnouncedRoutes.Value)...,
	)

	// An offset can carry a time past the year 9999 in UTC, which the
	// map to the client cannot hold.
	_, expiryErr := types.ValidateExpiry(n.Expiry.Value)
	if n.Expiry.Set && expiryErr != nil {
		add(at+"expiry", "is not a time between the years 0 and 9999")
	}

	_, createdErr := types.ValidateExpiry(n.Created)
	if createdErr != nil {
		add(at+"created", "is not a time between the years 0 and 9999")
	}

	return errs
}

func (b *ImportBody) fieldErrors() []FieldError {
	errs, names := b.userFieldErrors()

	add := func(loc, msg string) {
		errs = append(errs, FieldError{Location: loc, Message: msg})
	}

	// Each node holds its keys, addresses and name alone.
	held := map[string]string{}
	hold := func(at, field, value string) {
		if value == "" {
			return
		}

		if j, ok := held[field+" "+value]; ok {
			add(at+field, "is also "+j)
		}

		held[field+" "+value] = strings.TrimPrefix(at, "body.") + field
	}

	for i, n := range b.Nodes {
		at := "body.nodes[" + strconv.Itoa(i) + "]."

		id, err := pathID[types.NodeID](n.ID)

		switch {
		case n.ID == "":
		case err != nil:
			add(at+"id", "is not a node ID")
		case id > state.MaxImportNodeID:
			add(at+"id", "is too high: it would leave no IDs for the nodes after it")
		}

		if n.StableID != "" && types.ValidateStableID(n.StableID) != nil {
			add(
				at+"stableId",
				"is not a stable ID: letters and digits, with a letter among them",
			)
		}

		var mk key.MachinePublic
		if mk.UnmarshalText([]byte(n.MachineKey)) != nil || mk.IsZero() {
			add(
				at+"machineKey",
				"is not a machine key, mkey: and 64 hex digits, that is not zero",
			)
		}

		var nk key.NodePublic
		if nk.UnmarshalText([]byte(n.NodeKey)) != nil || nk.IsZero() {
			add(
				at+"nodeKey",
				"is not a node key, nodekey: and 64 hex digits, that is not zero",
			)
		}

		if msg := nodeNameProblem(n.Name); msg != "" {
			add(at+"name", msg)
		}

		switch {
		case types.ValidateUserText(n.Hostname) != nil:
			add(at+"hostname", hasControlCharacter)
		case len(n.Hostname) > types.MaxHostnameLength:
			add(
				at+"hostname",
				"is longer than "+strconv.Itoa(types.MaxHostnameLength)+" bytes",
			)
		}

		for _, a := range []struct {
			field, text, family string
			is4                 bool
		}{{"ipv4", n.IPv4, "IPv4", true}, {"ipv6", n.IPv6, "IPv6", false}} {
			ip, err := netip.ParseAddr(a.text)
			if a.text != "" && (err != nil || ip.Is4() != a.is4 || ip.Zone() != "") {
				add(at+a.field, "is not an "+a.family+" address")
			}

			// One address has many spellings; two nodes must not share it.
			if err == nil && ip.Is4() == a.is4 {
				hold(at, a.field, ip.String())
			}
		}

		if n.IPv4 == "" && n.IPv6 == "" {
			add(at+"ipv4", "is empty, and so is ipv6; a node needs an address")
		}

		errs = append(errs, n.ownerAndTimeErrors(at, names)...)

		hold(at, "id", n.ID)
		hold(at, "stableId", n.StableID)
		// Keys are held as parsed: hex in either case is one key.
		if !mk.IsZero() {
			hold(at, "machineKey", mk.String())
		}

		if !nk.IsZero() {
			hold(at, "nodeKey", nk.String())
		}

		hold(at, "name", n.Name)
	}

	return errs
}

// importRefused is the import_refused problem of e.
func (b Backend) importRefused(e *state.ImportRefusedError) *Problem {
	p := newProblem(
		CodeImportRefused,
		"The import collides with the server; details.refusals names each field.",
	)

	refusals := make([]ImportRefusal, len(e.Refusals))
	for i, r := range e.Refusals {
		refusals[i] = ImportRefusal{Location: "body." + r.Path, Reason: string(r.Reason)}

		switch {
		case r.Node.Valid():
			refusals[i].Holder = new(nodeObject(r.Node.ID(), b.State))
		case r.User.Valid():
			refusals[i].Holder = new(userObject(types.UserID(r.User.ID()), r.User))
		}
	}

	p.Details["refusals"] = refusals

	return p
}

// importAnswer is res, the result of in, with the names in.
func importAnswer(in *importInput, res *state.ImportResult) ImportResult {
	out := ImportResult{
		DryRun:    in.DryRun,
		Users:     make([]ImportedUser, len(res.Users)),
		PolicySet: res.PolicySet,
		Nodes:     make([]NodeReference, len(in.Body.Nodes)),
	}

	for i, u := range res.Users {
		out.Users[i] = ImportedUser{Name: in.Body.Users[i].Name, Created: u.Created}
		if u.ID != 0 {
			out.Users[i].ID = strconv.FormatUint(uint64(u.ID), 10)
		}
	}

	for i, n := range in.Body.Nodes {
		out.Nodes[i] = NodeReference{Name: n.Name}
		if i < len(res.Nodes) && res.Nodes[i].Valid() {
			out.Nodes[i].ID = strconv.FormatUint(uint64(res.Nodes[i].ID()), 10)
		}
	}

	return out
}
