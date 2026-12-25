package crawl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/juanfont/headscale/tscompat"
)

// logTypes are the two log streams a tailnet can configure.
var logTypes = []string{"configuration", "network"}

// Tailnet reads the tailnet cfg points at. Devices, users and the policy must
// be readable; whatever else the server refuses lands in [tscompat.Snapshot.Unread].
// A device's routes come with the device list, so only its posture attributes
// are a request of their own. Requests run one after the other, as no rate
// limit is documented: the time grows with the devices.
func Tailnet(ctx context.Context, cfg Config) (*tscompat.Snapshot, error) {
	c, err := newClient(cfg)
	if err != nil {
		return nil, err
	}

	snap := &tscompat.Snapshot{}
	t := "/tailnet/" + c.tailnet

	err = list(ctx, c, t+"/devices?fields=all", "devices", &snap.Devices)
	if err != nil {
		return nil, err
	}

	err = list(ctx, c, t+"/users?type=all", "users", &snap.Users)
	if err != nil {
		return nil, err
	}

	// Headscale 0.30 before its release answers no user to a type it lacks.
	if len(snap.Users) == 0 {
		err = list(ctx, c, t+"/users", "users", &snap.Users)
		if err != nil {
			return nil, err
		}
	}

	policy, err := c.raw(ctx, t+"/acl", "application/hujson")
	if err != nil {
		return nil, err
	}

	// A tailnet always has a policy; a source that serves a blank one, such
	// as a Headscale with an empty policy file, would leave the
	// destination's in force.
	if strings.TrimSpace(string(policy)) == "" {
		return nil, fmt.Errorf("GET %s/acl: %w", t, ErrNoPolicy)
	}

	snap.Policy = string(policy)

	// A device gone since the list is left out, so the import does not bring
	// back what the tailnet deleted. A 404 of the attributes alone does not
	// say so: a source answers it for a key that may not read them. Any
	// other refusal, such as a rate limit, stands for every device.
	gone := map[int]bool{}

	for i := range snap.Devices {
		d := &snap.Devices[i]

		id := d.ID
		if id == "" {
			id = d.NodeID
		}

		err = c.read(
			ctx,
			"/device/"+url.PathEscape(id)+"/attributes",
			"attributes",
			&d.PostureAttributes,
		)
		if status, ok := errors.AsType[*StatusError](err); ok {
			unread := []tscompat.Unread{{
				Path:   "/device/{id}/attributes",
				Status: status.Code,
			}}

			if status.Code == http.StatusNotFound {
				code, err := c.deviceStatus(ctx, id)

				switch {
				case err != nil:
					return nil, err
				case code == http.StatusNotFound:
					gone[i] = true

					snap.Gone = append(snap.Gone, d.Name)

					continue
				case code != http.StatusOK:
					status = &StatusError{Code: code}
					unread = append(
						unread,
						tscompat.Unread{Path: "/device/{id}", Status: code},
					)
				}
			}

			for _, u := range unread {
				if !slices.Contains(c.unread, u) {
					c.unread = append(c.unread, u)
				}
			}

			if status.Code == http.StatusNotFound {
				continue
			}

			break
		}

		if err != nil {
			return nil, err
		}
	}

	kept := snap.Devices[:0]
	for i, d := range snap.Devices {
		if !gone[i] {
			kept = append(kept, d)
		}
	}

	snap.Devices = kept

	dns := &snap.DNS

	optionals := []struct {
		path, key string
		out       any
	}{
		{t + "/keys?all=true", "keys", &snap.Keys},
		{t + "/dns/nameservers", "dns", &dns.Nameservers},
		{t + "/dns/searchpaths", "searchPaths", &dns.SearchPaths},
		{t + "/dns/split-dns", "", &dns.SplitDNS},
		{t + "/dns/preferences", "magicDNS", &dns.MagicDNS},
		{t + "/dns/configuration", "", &dns.Configuration},
		{t + "/settings", "", &snap.Settings},
		{t + "/contacts", "", &snap.Contacts},
		{t + "/webhooks", "webhooks", &snap.Webhooks},
		{t + "/services", "vipServices", &snap.Services},
		{t + "/user-invites", "", &snap.UserInvites},
		{t + "/posture/integrations", "integrations", &snap.PostureIntegrations},
	}
	for _, o := range optionals {
		err = c.optional(ctx, o.path, o.key, o.out)
		if err != nil {
			return nil, err
		}
	}

	for _, logType := range logTypes {
		var stream json.RawMessage

		err = c.optional(ctx, t+"/logging/"+logType+"/stream", "", &stream)
		if err != nil {
			return nil, err
		}

		if stream != nil {
			if snap.LogStreams == nil {
				snap.LogStreams = map[string]json.RawMessage{}
			}

			snap.LogStreams[logType] = stream
		}
	}

	snap.Unread = c.unread

	return snap, nil
}

// deviceStatus is the HTTP status the source answers for the device: 404 when
// it no longer has it.
func (c *client) deviceStatus(ctx context.Context, id string) (int, error) {
	_, err := c.raw(ctx, "/device/"+url.PathEscape(id), "application/json")
	if status, ok := errors.AsType[*StatusError](err); ok {
		return status.Code, nil
	}

	return http.StatusOK, err
}
