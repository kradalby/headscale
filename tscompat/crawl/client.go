// Package crawl reads a whole tailnet through the Tailscale API into a
// [tscompat.Snapshot]. It speaks the part of the API that Headscale serves
// too, so the same crawl works against either.
package crawl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/juanfont/headscale/tscompat"
)

const (
	defaultTailnet = "-"
	apiPrefix      = "/api/v2"
	defaultTimeout = 30 * time.Second

	// A server we were pointed at is not trusted to stop sending.
	maxBody = 64 << 20
)

var (
	// ErrNoAPIKey is returned when [Config.APIKey] is empty.
	ErrNoAPIKey = errors.New("no API key")
	// ErrUnauthorized is a 401: the key is wrong, expired or revoked.
	ErrUnauthorized = errors.New("API key not accepted")
	// ErrStatus is any other refusal, see [StatusError].
	ErrStatus = errors.New("unexpected status")
	// ErrBaseURL is a [Config.BaseURL] that names no server.
	ErrBaseURL = errors.New(
		"the API URL is not http or https with a host, or has a user, ? or #",
	)
	// ErrNoList is an answer without the list the crawl cannot do without.
	ErrNoList = errors.New("the answer holds no list")
	// ErrNoPolicy is a policy that is blank: an import would keep the
	// destination's policy in force instead.
	ErrNoPolicy = errors.New("the policy is empty")
)

// StatusError is a non-2xx answer that is not a 401.
type StatusError struct {
	Path string
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: %d %s", e.Path, e.Code, http.StatusText(e.Code))
}

func (e *StatusError) Unwrap() error { return ErrStatus }

// Config says where and as whom to crawl.
type Config struct {
	// BaseURL is the server root with or without /api/v2.
	BaseURL string
	// Tailnet is the path segment of the tailnet; default "-", the key's own.
	Tailnet string
	APIKey  string
	// Client defaults to one with a timeout.
	Client *http.Client
}

type client struct {
	base    string
	tailnet string
	key     string
	http    *http.Client
	unread  []tscompat.Unread
}

func newClient(cfg Config) (*client, error) {
	if cfg.APIKey == "" {
		return nil, ErrNoAPIKey
	}

	// No default: the key of another server would go to Tailscale.
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(cfg.BaseURL, "?#") {
		return nil, ErrBaseURL
	}

	c := &client{
		base:    strings.TrimSuffix(strings.TrimRight(cfg.BaseURL, "/"), apiPrefix),
		tailnet: url.PathEscape(cfg.Tailnet),
		key:     cfg.APIKey,
		http:    cfg.Client,
	}
	if cfg.Tailnet == "" {
		c.tailnet = defaultTailnet
	}

	if c.http == nil {
		c.http = &http.Client{Timeout: defaultTimeout}
	}

	return c, nil
}

// raw GETs path and returns the body of a 200. The error carries the path
// once and never the key.
func (c *client) raw(ctx context.Context, path, accept string) ([]byte, error) {
	target := c.base + apiPrefix + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}

	req.SetBasicAuth(c.key, "")
	req.Header.Set("Accept", accept)

	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error repeats the URL, which the path already names.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}

		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("GET %s: %w", path, ErrUnauthorized)
	case resp.StatusCode != http.StatusOK:
		return nil, &StatusError{Path: path, Code: resp.StatusCode}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("GET %s: reading body: %w", path, err)
	}

	return body, nil
}

// read decodes the JSON answer of path into out. With a key the answer is an
// object and only that member is decoded; a missing member leaves out as it is.
func (c *client) read(ctx context.Context, path, key string, out any) error {
	body, err := c.raw(ctx, path, "application/json")
	if err != nil {
		return err
	}

	if key != "" {
		var members map[string]json.RawMessage

		err = json.Unmarshal(body, &members)
		if err != nil {
			return wrapDecode(path, err)
		}

		if body = members[key]; body == nil {
			return nil
		}
	}

	return wrapDecode(path, json.Unmarshal(body, out))
}

// list reads the list member key of path into out: an answer without it, or
// with null, is an error, so that a tailnet is never read as empty when the
// server answered something else.
func list[T any](ctx context.Context, c *client, path, key string, out *[]T) error {
	// So that nil below says this answer has no list, whatever out held.
	*out = nil

	err := c.read(ctx, path, key, out)
	if err != nil {
		return err
	}

	if *out == nil {
		return fmt.Errorf("GET %s: %q: %w", path, key, ErrNoList)
	}

	return nil
}

func wrapDecode(path string, err error) error {
	if err != nil {
		return fmt.Errorf("GET %s: decoding: %w", path, err)
	}

	return nil
}

// optional is read for what the crawl can do without: any refusal but a 401
// is recorded in the snapshot and the crawl goes on, as a Headscale answers 404
// for what it does not serve.
func (c *client) optional(ctx context.Context, path, key string, out any) error {
	err := c.read(ctx, path, key, out)

	if status, ok := errors.AsType[*StatusError](err); ok {
		p, _, _ := strings.Cut(path, "?")
		c.unread = append(c.unread, tscompat.Unread{Path: p, Status: status.Code})

		return nil
	}

	return err
}
