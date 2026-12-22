package types

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
)

// userPolicyInputs classifies every User field, those of embedded structs
// included: true when user aliases resolve on it, so PolicyEqual must
// compare it. Each comes with a change to it.
var userPolicyInputs = map[string]struct {
	read   bool
	change func(*User)
}{
	"ID": {
		true,
		func(u *User) { u.ID = 2 },
	},
	"Name": {
		true,
		func(u *User) { u.Name = "b" },
	},
	"Email": {
		true,
		func(u *User) { u.Email = "b@example.com" },
	},
	"ProviderIdentifier": {
		true,
		func(u *User) { u.ProviderIdentifier = sql.NullString{String: "oidc|b", Valid: true} },
	},
	"CreatedAt": {
		false,
		func(u *User) { u.CreatedAt = time.Unix(1, 0) },
	},
	"UpdatedAt": {
		false,
		func(u *User) { u.UpdatedAt = time.Unix(1, 0) },
	},
	"DeletedAt": {
		false,
		func(u *User) { u.DeletedAt = gorm.DeletedAt{Time: time.Unix(1, 0), Valid: true} },
	},
	"DisplayName": {
		false,
		func(u *User) { u.DisplayName = "B" },
	},
	"Provider": {
		false,
		func(u *User) { u.Provider = "oidc" },
	},
	"ProfilePicURL": {
		false,
		func(u *User) { u.ProfilePicURL = "https://example.com/b.png" },
	},
}

// TestPolicyEqualCoversEveryUserField fails on a User field nobody
// classified, and on one PolicyEqual compares or ignores against its
// classification: one the policy resolves on that PolicyEqual misses is a
// policy never recompiled when it changes.
func TestPolicyEqualCoversEveryUserField(t *testing.T) {
	var walk func(reflect.Type)

	walk = func(typ reflect.Type) {
		for f := range typ.Fields() {
			if f.Anonymous && f.Type.Kind() == reflect.Struct {
				walk(f.Type)

				continue
			}

			if _, ok := userPolicyInputs[f.Name]; f.IsExported() && !ok {
				t.Errorf(
					"User.%s is not in userPolicyInputs; if the policy reads it, teach PolicyEqual",
					f.Name,
				)
			}
		}
	}

	walk(reflect.TypeFor[User]())

	base := User{ID: 1, Name: "a", Email: "a@example.com"}

	for name, field := range userPolicyInputs {
		changed := base
		field.change(&changed)
		assert.Equal(t, !field.read, base.PolicyEqual(&changed), name)
	}
}

func TestUnmarshallOIDCClaims(t *testing.T) {
	tests := []struct {
		name    string
		jsonstr string
		want    OIDCClaims
	}{
		{
			name: "normal-bool",
			jsonstr: `
{
  "sub": "test",
  "email": "test@test.no",
  "email_verified": true
}
			`,
			want: OIDCClaims{
				Sub:           "test",
				Email:         "test@test.no",
				EmailVerified: true,
			},
		},
		{
			name: "string-bool-true",
			jsonstr: `
{
  "sub": "test2",
  "email": "test2@test.no",
  "email_verified": "true"
}
			`,
			want: OIDCClaims{
				Sub:           "test2",
				Email:         "test2@test.no",
				EmailVerified: true,
			},
		},
		{
			name: "string-bool-false",
			jsonstr: `
{
  "sub": "test3",
  "email": "test3@test.no",
  "email_verified": "false"
}
			`,
			want: OIDCClaims{
				Sub:           "test3",
				Email:         "test3@test.no",
				EmailVerified: false,
			},
		},
		{
			name: "groups-array",
			jsonstr: `
{
  "sub": "test4",
  "email": "test4@test.no",
  "email_verified": true,
  "groups": ["Group1", "Group2"]
}
			`,
			want: OIDCClaims{
				Sub:           "test4",
				Email:         "test4@test.no",
				EmailVerified: true,
				Groups:        FlexibleStringSlice{"Group1", "Group2"},
			},
		},
		{
			name: "groups-single-string",
			jsonstr: `
{
  "sub": "test5",
  "email": "test5@test.no",
  "email_verified": true,
  "groups": "SingleGroup"
}
			`,
			want: OIDCClaims{
				Sub:           "test5",
				Email:         "test5@test.no",
				EmailVerified: true,
				Groups:        FlexibleStringSlice{"SingleGroup"},
			},
		},
		{
			name: "groups-empty-array",
			jsonstr: `
{
  "sub": "test6",
  "email": "test6@test.no",
  "email_verified": true,
  "groups": []
}
			`,
			want: OIDCClaims{
				Sub:           "test6",
				Email:         "test6@test.no",
				EmailVerified: true,
				Groups:        FlexibleStringSlice{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got OIDCClaims

			err := json.Unmarshal([]byte(tt.jsonstr), &got)
			if err != nil {
				t.Errorf("UnmarshallOIDCClaims() error = %v", err)
				return
			}

			if diff := cmp.Diff(got, tt.want); diff != "" {
				t.Errorf("UnmarshallOIDCClaims() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOIDCClaimsIdentifier(t *testing.T) {
	tests := []struct {
		name     string
		iss      string
		sub      string
		expected string
	}{
		{
			name:     "standard URL with trailing slash",
			iss:      "https://oidc.example.com/",
			sub:      "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
			expected: "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
		},
		{
			name:     "standard URL without trailing slash",
			iss:      "https://oidc.example.com",
			sub:      "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
			expected: "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
		},
		{
			name:     "standard URL with uppercase protocol",
			iss:      "HTTPS://oidc.example.com/",
			sub:      "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
			expected: "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
		},
		{
			name:     "standard URL with path and trailing slash",
			iss:      "https://login.microsoftonline.com/v2.0/",
			sub:      "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
			expected: "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
		},
		{
			name:     "standard URL with path without trailing slash",
			iss:      "https://login.microsoftonline.com/v2.0",
			sub:      "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
			expected: "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
		},
		{
			name:     "non-URL identifier with slash",
			iss:      "oidc",
			sub:      "sub",
			expected: "oidc/sub",
		},
		{
			name:     "non-URL identifier with trailing slash",
			iss:      "oidc/",
			sub:      "sub",
			expected: "oidc/sub",
		},
		{
			name:     "subject with slash",
			iss:      "oidc/",
			sub:      "sub/",
			expected: "oidc/sub",
		},
		{
			name:     "whitespace",
			iss:      "   oidc/   ",
			sub:      "   sub   ",
			expected: "oidc/sub",
		},
		{
			name:     "newline",
			iss:      "\noidc/\n",
			sub:      "\nsub\n",
			expected: "oidc/sub",
		},
		{
			name:     "tab",
			iss:      "\toidc/\t",
			sub:      "\tsub\t",
			expected: "oidc/sub",
		},
		{
			name:     "empty issuer",
			iss:      "",
			sub:      "sub",
			expected: "sub",
		},
		{
			name:     "empty subject",
			iss:      "https://oidc.example.com",
			sub:      "",
			expected: "https://oidc.example.com",
		},
		{
			name:     "both empty",
			iss:      "",
			sub:      "",
			expected: "",
		},
		{
			name:     "URL with double slash",
			iss:      "https://login.microsoftonline.com//v2.0",
			sub:      "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
			expected: "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
		},
		{
			name:     "FTP URL protocol",
			iss:      "ftp://example.com/directory",
			sub:      "resource",
			expected: "ftp://example.com/directory/resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := OIDCClaims{
				Iss: tt.iss,
				Sub: tt.sub,
			}
			result := claims.Identifier()
			assert.Equal(t, tt.expected, result)

			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("Identifier() mismatch (-want +got):\n%s", diff)
			}

			// Now clean the identifier and verify it's still the same
			cleaned := CleanIdentifier(result)

			// Double-check with cmp.Diff for better error messages
			if diff := cmp.Diff(tt.expected, cleaned); diff != "" {
				t.Errorf("CleanIdentifier(Identifier()) mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCleanIdentifier(t *testing.T) {
	tests := []struct {
		name       string
		identifier string
		expected   string
	}{
		{
			name:       "empty identifier",
			identifier: "",
			expected:   "",
		},
		{
			name:       "simple identifier",
			identifier: "oidc/sub",
			expected:   "oidc/sub",
		},
		{
			name:       "double slashes in the middle",
			identifier: "oidc//sub",
			expected:   "oidc/sub",
		},
		{
			name:       "trailing slash",
			identifier: "oidc/sub/",
			expected:   "oidc/sub",
		},
		{
			name:       "multiple double slashes",
			identifier: "oidc//sub///id//",
			expected:   "oidc/sub/id",
		},
		{
			name:       "HTTP URL with proper scheme",
			identifier: "http://example.com/path",
			expected:   "http://example.com/path",
		},
		{
			name:       "HTTP URL with double slashes in path",
			identifier: "http://example.com//path///resource",
			expected:   "http://example.com/path/resource",
		},
		{
			name:       "HTTPS URL with empty segments",
			identifier: "https://example.com///path//",
			expected:   "https://example.com/path",
		},
		{
			name:       "URL with double slashes in domain",
			identifier: "https://login.microsoftonline.com//v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
			expected:   "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
		},
		{
			name:       "FTP URL with double slashes",
			identifier: "ftp://example.com//resource//",
			expected:   "ftp://example.com/resource",
		},
		{
			name:       "Just slashes",
			identifier: "///",
			expected:   "",
		},
		{
			name:       "Leading slash without URL",
			identifier: "/path//to///resource",
			expected:   "path/to/resource",
		},
		{
			name:       "Non-standard protocol",
			identifier: "ldap://example.org//path//to//resource",
			expected:   "ldap://example.org/path/to/resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := CleanIdentifier(tt.identifier)
			assert.Equal(t, tt.expected, result)

			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("CleanIdentifier() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOIDCClaimsJSONToUser(t *testing.T) {
	tests := []struct {
		name                  string
		jsonstr               string
		emailVerifiedRequired bool
		want                  User
	}{
		{
			name:                  "normal-bool",
			emailVerifiedRequired: true,
			jsonstr: `
{
  "sub": "test",
  "email": "test@test.no",
  "email_verified": true
}
			`,
			want: User{
				Provider: util.RegisterMethodOIDC,
				Email:    "test@test.no",
				ProviderIdentifier: sql.NullString{
					String: "/test",
					Valid:  true,
				},
			},
		},
		{
			name:                  "string-bool-true",
			emailVerifiedRequired: true,
			jsonstr: `
{
  "sub": "test2",
  "email": "test2@test.no",
  "email_verified": "true"
}
			`,
			want: User{
				Provider: util.RegisterMethodOIDC,
				Email:    "test2@test.no",
				ProviderIdentifier: sql.NullString{
					String: "/test2",
					Valid:  true,
				},
			},
		},
		{
			name:                  "string-bool-false",
			emailVerifiedRequired: true,
			jsonstr: `
{
  "sub": "test3",
  "email": "test3@test.no",
  "email_verified": "false"
}
			`,
			want: User{
				Provider: util.RegisterMethodOIDC,
				ProviderIdentifier: sql.NullString{
					String: "/test3",
					Valid:  true,
				},
			},
		},
		{
			name:                  "allow-unverified-email",
			emailVerifiedRequired: false,
			jsonstr: `
{
  "sub": "test4",
  "email": "test4@test.no",
  "email_verified": "false"
}
			`,
			want: User{
				Provider: util.RegisterMethodOIDC,
				Email:    "test4@test.no",
				ProviderIdentifier: sql.NullString{
					String: "/test4",
					Valid:  true,
				},
			},
		},
		{
			// From https://github.com/juanfont/headscale/issues/2333
			name:                  "okta-oidc-claim-20250121",
			emailVerifiedRequired: true,
			jsonstr: `
{
  "sub": "00u7dr4qp7XXXXXXXXXX",
  "name": "Tim Horton",
  "email": "tim.horton@company.com",
  "ver": 1,
  "iss": "https://sso.company.com/oauth2/default",
  "aud": "0oa8neto4tXXXXXXXXXX",
  "iat": 1737455152,
  "exp": 1737458752,
  "jti": "ID.zzJz93koTunMKv5Bq-XXXXXXXXXXXXXXXXXXXXXXXXX",
  "amr": [
    "pwd"
  ],
  "idp": "00o42r3s2cXXXXXXXX",
  "nonce": "nonce",
  "preferred_username": "tim.horton@company.com",
  "auth_time": 1000,
  "at_hash": "preview_at_hash"
}
			`,
			want: User{
				Provider:    util.RegisterMethodOIDC,
				DisplayName: "Tim Horton",
				Email:       "",
				Name:        "tim.horton@company.com",
				ProviderIdentifier: sql.NullString{
					String: "https://sso.company.com/oauth2/default/00u7dr4qp7XXXXXXXXXX",
					Valid:  true,
				},
			},
		},
		{
			// From https://github.com/juanfont/headscale/issues/2333
			name:                  "okta-oidc-claim-20250121",
			emailVerifiedRequired: true,
			jsonstr: `
{
  "aud": "79xxxxxx-xxxx-xxxx-xxxx-892146xxxxxx",
  "iss": "https://login.microsoftonline.com//v2.0",
  "iat": 1737346441,
  "nbf": 1737346441,
  "exp": 1737350341,
  "aio": "AWQAm/8ZAAAABKne9EWr6ygVO2DbcRmoPIpRM819qqlP/mmK41AAWv/C2tVkld4+znbG8DaXFdLQa9jRUzokvsT7rt9nAT6Fg7QC+/ecDWsF5U+QX11f9Ox7ZkK4UAIWFcIXpuZZvRS7",
  "email": "user@domain.com",
  "name": "XXXXXX XXXX",
  "oid": "54c2323d-5052-4130-9588-ad751909003f",
  "preferred_username": "user@domain.com",
  "rh": "1.AXUAXdg0Rfc11UifLDJv67ChfSluoXmD9z1EmK-JIUYuSK9cAQl1AA.",
  "sid": "5250a0a2-0b4e-4e68-8652-b4e97866411d",
  "sub": "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
  "tid": "<redacted>",
  "uti": "zAuXeEtMM0GwcTAcOsBZAA",
  "ver": "2.0"
}
			`,
			want: User{
				Provider:    util.RegisterMethodOIDC,
				DisplayName: "XXXXXX XXXX",
				Name:        "user@domain.com",
				Email:       "",
				ProviderIdentifier: sql.NullString{
					String: "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
					Valid:  true,
				},
			},
		},
		{
			// From https://github.com/juanfont/headscale/issues/2333
			name:                  "casby-oidc-claim-20250513",
			emailVerifiedRequired: true,
			jsonstr: `
			{
  "sub": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "iss": "https://oidc.example.com/",
  "aud": "xxxxxxxxxxxx",
  "preferred_username": "user001",
  "name": "User001",
  "email": "user001@example.com",
  "email_verified": true,
  "picture": "https://cdn.casbin.org/img/casbin.svg",
  "groups": [
    "org1/department1",
    "org1/department2"
  ]
}
			`,
			want: User{
				Provider:    util.RegisterMethodOIDC,
				Name:        "user001",
				DisplayName: "User001",
				Email:       "user001@example.com",
				ProviderIdentifier: sql.NullString{
					String: "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
					Valid:  true,
				},
				ProfilePicURL: "https://cdn.casbin.org/img/casbin.svg",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got OIDCClaims

			err := json.Unmarshal([]byte(tt.jsonstr), &got)
			if err != nil {
				t.Errorf("TestOIDCClaimsJSONToUser() error = %v", err)
				return
			}

			var user User

			user.FromClaim(&got, tt.emailVerifiedRequired)

			if diff := cmp.Diff(user, tt.want); diff != "" {
				t.Errorf("TestOIDCClaimsJSONToUser() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOIDCClaimsIdentifierKeepsSubject(t *testing.T) {
	kept := []string{
		"c8872e9e-9a4f-4b8f-b111-c6191595d450",
		"1234567890", "0123456789abcdef", "ab_C-dEF0123",
		"ab/cd+ef==", "auth0|12345", "google-oauth2|12345",
		"samlp|connection|alice@example.com", "f:realm:alice",
		"alice@example.com", "\u7528\u6237", "alice smith", ".", "..",
	}
	refused := []string{
		"", "/alice", "alice/", "alice//smith", " alice", "alice ",
		"alice/ smith", "alice /smith", "alice#", "alice?x", "alice%23",
		"alice%3Fx", "alice%2F", "alice%252F", "alice%20", "alice%2520",
		"alice%zz", "a\x01b", "a\nb", "a\tb",
	}

	for _, issuer := range []string{
		"https://sso.example.com",
		"https://sso.example.com/realm/",
		"https://login.microsoftonline.com/tenant/v2.0",
	} {
		t.Run(issuer, func(t *testing.T) {
			identifiers := make(map[string]string)

			for _, subject := range kept {
				claims := OIDCClaims{Iss: issuer, Sub: subject}
				assert.True(t, claims.IdentifierKeepsSubject(), "subject %q", subject)
				identifier := claims.Identifier()
				assert.NotContains(t, identifiers, identifier, "subject %q", subject)
				identifiers[identifier] = subject
			}

			for _, subject := range refused {
				claims := OIDCClaims{Iss: issuer, Sub: subject}
				assert.False(t, claims.IdentifierKeepsSubject(), "subject %q", subject)
			}
		})
	}
}

func TestFromClaimReplacesEmail(t *testing.T) {
	for _, tt := range []struct {
		name     string
		email    string
		verified FlexibleBoolean
		required bool
		want     string
	}{
		{"verified", "current@example.com", true, true, "current@example.com"},
		{"unverified", "current@example.com", false, true, ""},
		{"absent", "", false, true, ""},
		{"malformed", "not-an-address", true, true, ""},
		{"verification optional", "current@example.com", false, false, "current@example.com"},
		{"optional but absent", "", false, false, ""},
		{"optional but malformed", "not-an-address", false, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := User{Name: "alice", Email: "previous@example.com"}
			user.FromClaim(
				&OIDCClaims{
					Iss: "https://idp.example.com", Sub: "alice",
					Email: tt.email, EmailVerified: tt.verified,
				},
				tt.required,
			)
			assert.Equal(t, tt.want, user.Email)
			assert.Equal(t, "alice", user.Name)
		})
	}
}

func TestValidateEmail(t *testing.T) {
	for _, ok := range []string{"", "dave@example.com", "a.b+c@sub.example.org"} {
		require.NoError(t, ValidateEmail(ok), ok)
	}

	for _, bad := range []string{"dave", "@example.com", "Dave <dave@example.com>", "dave@example.com (work)", " dave@example.com", "a@b@c"} {
		assert.ErrorIs(t, ValidateEmail(bad), ErrUserEmailInvalid, bad)
	}
}

func TestValidateProfilePicURL(t *testing.T) {
	for _, ok := range []string{"", "https://example.com/a.png", "http://example.com:8080/a?b=c", "HTTPS://example.com/a.png", "http://192.0.2.1/a.png", "http://[2001:db8::1]/a.png"} {
		require.NoError(t, ValidateProfilePicURL(ok), ok)
	}

	for _, bad := range []string{
		"javascript:alert(1)", "/a.png", "a.png", "//example.com/a.png", "ftp://example.com/a.png",
		"data:image/png;base64,AAAA", "https://", "https:///a.png", "https://exa\nmple.com/",
		"https://user:pass@example.com/a.png", "https://user@example.com/a.png", "https://:443/a.png",
	} {
		assert.ErrorIs(t, ValidateProfilePicURL(bad), ErrUserProfilePicURLInvalid, bad)
	}
}

func TestValidateUserText(t *testing.T) {
	for _, ok := range []string{"", "Alice A.", "Åse Ødegård", "Ελένη", "Ирина"} {
		require.NoError(t, ValidateUserText(ok), ok)
	}

	for _, bad := range []string{"a\x00b", "\x1b]0;pwn\x07", "a\nb", "a\x7fb", "a\u0085b", "evil\u202egnp.exe", "a\u202ab", "a\u2066b", "a\u2069b"} {
		assert.ErrorIs(t, ValidateUserText(bad), ErrUserTextInvalid, bad)
	}
}

// TestValidateUsername judges initials and length by rune, not byte. An ASCII
// digit may lead a name (#3835); other digits and symbols may not.
func TestValidateUsername(t *testing.T) {
	for _, tt := range []struct {
		name, username string
		want           error
	}{
		{"ascii", "ab", nil},
		{"latin initial", "øyvind", nil},
		{"hebrew initial", "אב", nil},
		{"empty", "", ErrUsernameTooShort},
		{"one ascii letter", "a", ErrUsernameTooShort},
		{"one letter outside ascii", "Å", ErrUsernameTooShort},
		{"ascii digit initial", "0x", nil},
		{"issue 3835", "81reap", nil},
		{"only digits", "81", nil},
		{"arabic-indic digit initial", "٠x", ErrUsernameMustStartLetterOrDigit},
		{"hyphen initial", "-a", ErrUsernameMustStartLetterOrDigit},
		{"dot initial", ".a", ErrUsernameMustStartLetterOrDigit},
		{"underscore initial", "_a", ErrUsernameMustStartLetterOrDigit},
		{"at initial", "@a", ErrUsernameMustStartLetterOrDigit},
		{"two at signs", "a@b@c", ErrUsernameTooManyAt},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, ValidateUsername(tt.username), tt.want)
		})
	}
}

// letter draws a letter of any script; the seeds cover each UTF-8 width.
func letter() *rapid.Generator[rune] {
	return rapid.RuneFrom([]rune("aÅש李𐐀"), unicode.Letter) //nolint:gosmopolitan
}

// TestRapidUsernameLetters: letters of any script make a name from two of
// them on; one is too short, however many bytes it takes.
func TestRapidUsernameLetters(t *testing.T) {
	for _, size := range []int{1, 2, 4} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				name := string(rapid.SliceOfN(letter(), size, size).Draw(rt, "letters"))

				err := ValidateUsername(name)
				rt.Logf("name %q: %v", name, err)

				if size == 1 && !errors.Is(err, ErrUsernameTooShort) {
					rt.Fatal("one letter is not too short")
				}

				if size > 1 && err != nil {
					rt.Fatal("letters are refused")
				}
			})
		})
	}
}

// TestRapidUsernameDigits: a decimal digit of any script may follow the
// initial letter; only 0-9 may be the initial.
func TestRapidUsernameDigits(t *testing.T) {
	digit := rapid.RuneFrom([]rune("0٠"), unicode.Nd)

	rapid.Check(t, func(rt *rapid.T) {
		initial := string(letter().Draw(rt, "letter"))
		lead := digit.Draw(rt, "leading digit")
		digits := string(rapid.SliceOfN(digit, 1, 8).Draw(rt, "decimal digits"))

		err := ValidateUsername(string(lead) + initial)
		rt.Logf("digit first %q: %v", string(lead)+initial, err)

		if ascii := lead >= '0' && lead <= '9'; ascii != (err == nil) {
			rt.Fatalf("digit first: want accepted=%v, got %v", ascii, err)
		}

		if err != nil && !errors.Is(err, ErrUsernameMustStartLetterOrDigit) {
			rt.Fatalf("digit first refused for another reason: %v", err)
		}

		err = ValidateUsername(initial + digits)
		rt.Logf("letter first %q: %v", initial+digits, err)

		if err != nil {
			rt.Fatal("digits after a letter are refused")
		}
	})
}

// TestRapidUsernameFollowsDocs: a name of any characters is accepted exactly
// when docs/ref/oidc.md allows it: two characters at least, only letters,
// digits, '-', '.', '_' and up to a single '@', and a letter or a digit 0-9
// first.
func TestRapidUsernameFollowsDocs(t *testing.T) {
	// Each class the docs name is drawn alike, '@' too, so a name holds
	// several of one class as often as one; half the names keep to them.
	allowedChar := rapid.OneOf(
		letter(),
		rapid.RuneFrom([]rune("0٠"), unicode.Nd),
		rapid.SampledFrom([]rune("-._")),
		rapid.Just('@'),
	)
	anyChar := rapid.OneOf(
		allowedChar,
		rapid.SampledFrom([]rune(" +/\\!#")),
	)

	allowed := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) ||
			strings.ContainsRune("-._@", r)
	}

	// A check judges several names: each is cheap, and a rule's edge needs
	// many draws to meet.
	rapid.Check(t, func(rt *rapid.T) {
		for range 10 {
			char := anyChar
			if rapid.Bool().Draw(rt, "allowed characters only") {
				char = allowedChar
			}

			n := rapid.IntRange(0, 8).Draw(rt, "length")
			rs := rapid.SliceOfN(char, n, n).Draw(rt, "name")
			name := string(rs)

			want := len(rs) >= 2 &&
				(unicode.IsLetter(rs[0]) || rs[0] >= '0' && rs[0] <= '9') &&
				!slices.ContainsFunc(rs, func(r rune) bool { return !allowed(r) }) &&
				strings.Count(name, "@") <= 1

			err := ValidateUsername(name)
			if want != (err == nil) {
				rt.Fatalf("name %q: %v, want accepted=%v", name, err, want)
			}
		}
	})
}
