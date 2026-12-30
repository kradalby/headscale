package apiv2

import (
	"database/sql"
	"fmt"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMapErrorNodeGoneMidWrite pins that a write whose node was deleted after
// it was read is not-found, as in /api/v1 and the CLI API.
func TestMapErrorNodeGoneMidWrite(t *testing.T) {
	t.Parallel()

	err := mapError(
		"setting expiry",
		fmt.Errorf("%w: %d", state.ErrNodeNotInNodeStore, 1),
	)

	var statusErr huma.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusNotFound, statusErr.GetStatus())
}

// A policy check that waited out the one running is the server's to retry.
func TestMapErrorPolicyCheckBusy(t *testing.T) {
	t.Parallel()

	err := mapError(
		"setting policy",
		fmt.Errorf("checking: %w", state.ErrPolicyCheckBusy),
	)

	var statusErr huma.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusServiceUnavailable, statusErr.GetStatus())

	var headersErr huma.HeadersError
	require.ErrorAs(t, err, &headersErr)
	assert.Equal(t, "10", headersErr.GetHeaders().Get("Retry-After"))
}

// An approval that was not decided is to be sent again.
func TestMapErrorDeviceUnsure(t *testing.T) {
	t.Parallel()

	for _, told := range []error{
		state.ErrDeviceUnsure, state.ErrStoredLater, state.ErrNodeLeaving,
	} {
		err := mapError(
			"setting device authorization",
			fmt.Errorf("%w: %w", told, db.ErrCommitUnknown),
		)

		var statusErr huma.StatusError
		require.ErrorAs(t, err, &statusErr)
		assert.Equal(t, http.StatusServiceUnavailable, statusErr.GetStatus())
		assert.Equal(t, told.Error(), err.Error())
	}
}

// TestMapErrorClassifiesVanishedNode pins that a node whose row a lifetime
// delete already dropped maps to 404, not 500: the v1 API and the lite map
// endpoint classify the same error as not-found.
func TestMapErrorClassifiesVanishedNode(t *testing.T) {
	err := mapError(
		"vanishing",
		fmt.Errorf("setting expiry: %w", state.ErrNodeNotInNodeStore),
	)

	statusErr, ok := err.(interface{ GetStatus() int })
	require.True(t, ok, "mapError must return a status error")
	assert.Equal(t, 404, statusErr.GetStatus())
}

// TestMapErrorClassifiesPolicyRevalidation keeps drift refusals in the policy
// envelope while preserving genuine storage failures as server errors.
func TestMapErrorClassifiesPolicyRevalidation(t *testing.T) {
	refusal := mapError(
		"setting policy",
		fmt.Errorf("revalidating live inputs: %w: unknown owner", state.ErrInvalidPolicy),
	)

	var policyError *apiError
	require.ErrorAs(
		t,
		refusal,
		&policyError,
		"a refused candidate uses the policy error envelope",
	)
	assert.Equal(t, 400, policyError.GetStatus())
	assert.Contains(t, policyError.Message, "unknown owner")

	storage := mapError("setting policy", sql.ErrConnDone)
	status, ok := storage.(interface{ GetStatus() int })
	require.True(t, ok)
	assert.Equal(t, 500, status.GetStatus(), "SQL failure is not a refused candidate")
}
