package command

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	lib "github.com/juanfont/headscale/cmdline/command"
	"github.com/juanfont/headscale/cmdline/table"
	"github.com/juanfont/headscale/tscompat"
	"github.com/juanfont/headscale/tscompat/crawl"
)

// tailscaleAPIKey starts an API key of the Tailscale API.
//
//nolint:gosec // a prefix to mask, not a credential
const tailscaleAPIKey = "tskey-api-"

// tailscaleTimeout bounds each request of a crawl; cli.timeout is for this
// server, not Tailscale's.
const tailscaleTimeout = 30 * time.Second

// errNoTailscale is a run whose Env has no way to the Tailscale API: a fault
// of the test that runs it.
var errNoTailscale = errors.New("this run has no way to the Tailscale API")

// Tailnet is the tailnet cfg names, read once in a run: import asks its
// question and writes from one crawl, so it writes what it showed.
func (a *API) Tailnet(ctx context.Context, cfg crawl.Config) (*tscompat.Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.tailnet != nil {
		return a.tailnet, nil
	}

	if a.tailscale == nil {
		return nil, errNoTailscale
	}

	cfg.Client = &http.Client{Transport: a.tailscale, Timeout: tailscaleTimeout}

	s, err := crawl.Tailnet(ctx, cfg)
	if err != nil {
		return nil, crawlError(cfg.BaseURL, err)
	}

	a.tailnet = s

	return s, nil
}

// crawlError is the sentence of a crawl that failed. No error of the crawl
// holds the key.
func crawlError(base string, err error) error {
	status, isStatus := errors.AsType[*crawl.StatusError](err)

	switch {
	case errors.Is(err, crawl.ErrBaseURL):
		//nolint:err113,staticcheck // a sentence of the CLI
		// Not the value: a copied URL can hold a password or a token.
		return errors.New(
			"--api-url names no server: give it as https://host, without a user, ? and #.",
		)
	case errors.Is(err, crawl.ErrNoPolicy):
		//nolint:err113,staticcheck // a sentence of the CLI
		return fmt.Errorf(
			"the tailnet at %s has no policy; an import would leave this server's in force. Give it the policy it should have first.",
			table.Visible(base, ""),
		)
	case errors.Is(err, crawl.ErrUnauthorized):
		//nolint:err113,staticcheck // a sentence of the CLI
		return errors.New(
			"the Tailscale API did not accept the API key in TAILSCALE_API_KEY: it is wrong, expired or revoked.",
		)
	case isStatus:
		//nolint:err113,staticcheck // a sentence of the CLI
		return fmt.Errorf(
			"the Tailscale API at %s answered GET %s with %d %s. The key needs to read devices, users and the policy file.",
			table.Visible(base, ""),
			table.Visible(status.Path, ""),
			status.Code,
			http.StatusText(status.Code),
		)
	}

	//nolint:err113,staticcheck // a sentence of the CLI
	return fmt.Errorf(
		"the Tailscale API at %s cannot be read: %s.",
		table.Visible(base, ""),
		lib.CauseOf(err),
	)
}
