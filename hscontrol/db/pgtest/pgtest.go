// Package pgtest starts the PostgreSQL server of a test.
package pgtest

import (
	"context"
	"time"

	"zombiezen.com/go/postgrestest"
)

// startLimit is how long a server may take to answer. [postgrestest.Start] asks until its
// context ends, also a server that died, as when another took its port: it does not look.
const startLimit = time.Minute

// Start is [postgrestest.Start] with a limit. The error has what the server logged.
func Start(ctx context.Context) (*postgrestest.Server, error) {
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()

	return postgrestest.Start(ctx)
}
