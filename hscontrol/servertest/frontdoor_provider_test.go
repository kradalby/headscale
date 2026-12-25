package servertest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
)

// fdAdmission is whom the server lets in of those the identity provider knows
// (docs/ref/oidc.md, "Authorize users with filters"). Nothing set lets in everybody.
type fdAdmission struct{ domains, emails, groups []string }

const fdGroup = "headscale_users"

func drawAdmission(t *rapid.T) fdAdmission {
	var a fdAdmission

	who := uniform(t, 6, "who may log in")

	if who == 1 || who == 4 {
		// "Domains match in any case".
		a.domains = []string{"EXAMPLE.com", "example.org"}
	}

	if who == 2 || who == 4 {
		for _, e := range fdUserEmails[1:] {
			a.emails = append(a.emails, e, capital(e))
		}
	}

	if who == 3 || who == 4 {
		a.groups = []string{"admins", fdGroup}
	}

	return a
}

func (a fdAdmission) configure(c *types.OIDCConfig) {
	c.AllowedDomains, c.AllowedEmails, c.AllowedGroups = a.domains, a.emails, a.groups
}

func (a fdAdmission) byEmail() bool { return len(a.domains)+len(a.emails) > 0 }

func (a fdAdmission) open() bool { return !a.byEmail() && len(a.groups) == 0 }

// admits reports whether a verified address lets a person in who has the group.
func (a fdAdmission) admits(email string) bool {
	_, domain, _ := strings.CutLast(email, "@")

	return !a.byEmail() ||
		(len(a.domains) == 0 || slices.ContainsFunc(
			a.domains,
			func(d string) bool { return strings.EqualFold(d, domain) },
		)) && (len(a.emails) == 0 || slices.Contains(a.emails, email))
}

// capital is email as another provider writes it.
func capital(email string) string {
	return strings.ToUpper(email[:1]) + email[1:]
}

// fdStranger is a person whom the server must refuse, as the provider knows them.
type fdStranger struct {
	what        string
	token, info map[string]any
}

// stranger is somebody the server refuses for one reason alone, who has the subject
// sub or one that never came: a person's address and groups can change.
func (fd *frontDoor) stranger(sub string) *fdStranger {
	var reasons []string

	if len(fd.admission.domains) > 0 {
		reasons = append(
			reasons,
			"mallory@example.net",
			"mallory@example.com.example.net",
			"example.com",
			"",
		)
	}

	if len(fd.admission.emails) > 0 {
		reasons = append(reasons, "mallory@example.com")
	}

	const (
		unverified = "an unverified address"
		noGroup    = "no group"
		otherGroup = "another group"
		// OpenID Connect Core 1.0, 5.3.2: such an answer must not be used.
		notTheirs = "the group of another subject"
	)

	if fd.admission.byEmail() && fd.verifiedOnly {
		reasons = append(reasons, unverified)
	}

	if len(fd.admission.groups) > 0 {
		reasons = append(reasons, noGroup, otherGroup, notTheirs)
	}

	why := rapid.SampledFrom(reasons).Draw(fd.t, "a stranger")

	if rapid.Bool().Draw(fd.t, "a stranger's own subject") {
		sub = "stranger"
	}

	// A person the server lets in, but for the reason.
	s := &fdStranger{what: why, token: map[string]any{
		"sub":                sub,
		"preferred_username": "mallory",
		"name":               "Mallory M.",
		"picture":            fdPictures[0],
		"email":              fdUserEmails[1],
		"email_verified":     true,
		"groups":             []string{fdGroup},
		"exp":                time.Now().Add(time.Hour).Unix(),
	}}

	switch why {
	case unverified:
		s.token["email_verified"] = false
	case noGroup:
		delete(s.token, "groups")
	case otherGroup:
		s.token["groups"] = []string{"guests"}
	case notTheirs:
		delete(s.token, "groups")

		s.info = map[string]any{"sub": sub + "x", "groups": []string{fdGroup}}
	default:
		s.token["email"] = why
	}

	fd.run.tally.step("the provider sends somebody not let in: " + why)

	return s
}

// comes has s answer the login authID and reports what is wrong: s is not let in, and
// the login goes on waiting.
func (s *fdStranger) comes(fd *frontDoor, authID string) (string, error) {
	fd.idp.SetUserInfo(s.info)
	fd.idp.SetClaims(s.token)

	err := DriveOIDCLogin(fd.tb, fd.srv, fd.idp, authID)

	refused, ok := errors.AsType[*callbackRefusedError](err)

	switch {
	case err == nil:
		return fmt.Sprintf("the server lets somebody in with %q", s.what), nil
	case ok && refused.status/100 == 4:
		return "", nil
	default:
		return "", err
	}
}

// fdMeddler is a browser without the cookie of the one that logged in, which has the
// link of the confirmation page: whose device it is knows it. It opens the page or
// confirms, with no cookie or one that it made up, and with the token of the form or
// another.
type fdMeddler struct {
	confirms bool
	cookie   string
	guessed  bool
}

func drawMeddler(t *rapid.T) *fdMeddler {
	return &fdMeddler{
		confirms: rapid.Bool().Draw(t, "another browser confirms"),
		cookie: rapid.SampledFrom([]string{"", "guessed"}).
			Draw(t, "another browser's cookie"),
		guessed: rapid.Bool().Draw(t, "another browser's token is its cookie"),
	}
}

// comes reports what is wrong: the server lets the browser do neither.
func (b fdMeddler) comes(fd *frontDoor, page, token string) string {
	const name = "headscale_register_confirm"

	if b.guessed {
		token = b.cookie
	}

	method, body := http.MethodGet, ""
	if b.confirms {
		method, body = http.MethodPost, url.Values{name: {token}}.Encode()
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, page, strings.NewReader(body))
	if err != nil {
		return err.Error()
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if b.cookie != "" {
		req.Header.Set("Cookie", name+"="+b.cookie)
	}

	resp, err := fd.http.Do(req)
	if err != nil {
		return fmt.Sprintf("another browser at the confirmation page: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 4 {
		return fmt.Sprintf(
			"another browser at the confirmation page (%+v) is answered %d",
			b,
			resp.StatusCode,
		)
	}

	return ""
}

// verdict is the request, of v1 or v0, by which an administrator answers the auth
// request id: verb is approve, of an SSH check, or reject.
func (fd *frontDoor) verdict(verb string, id types.AuthID) (string, any) {
	if rapid.Bool().Draw(fd.t, "answered in v0") {
		return "/api/headscale/v0/auth-requests/" + id.Raw() + "/" + verb, nil
	}

	return "/api/v1/auth/" + verb, map[string]any{"authId": id.Raw()}
}
