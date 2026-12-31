package pgtest

import (
	"io"
	"net"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStartKnowsItsServer: a server lets any password in, so one that another test
// started on the port of ours must be told apart by more than a login.
func TestStartKnowsItsServer(t *testing.T) {
	t.Parallel()

	srv := New(t)

	ours, err := url.Parse(srv.DefaultDatabase())
	require.NoError(t, err)
	require.NoError(t, checkOurs(t.Context(), ours.String()))

	other := *ours
	other.User = url.UserPassword(ours.User.Username(), "of another server")
	require.ErrorIs(t, checkOurs(t.Context(), other.String()), errNotOurs)
}

// TestStartKnowsEachAddress: a server whose port another has at one address runs at the
// other alone, and a client of its name can reach either.
func TestStartKnowsEachAddress(t *testing.T) {
	t.Parallel()

	srv := New(t)

	ours, err := url.Parse(srv.DefaultDatabase())
	require.NoError(t, err)

	for _, tt := range []struct{ ours, others string }{
		{"127.0.0.1", "::1"},
		{"::1", "127.0.0.1"},
	} {
		l, err := new(net.ListenConfig).Listen(
			t.Context(),
			"tcp",
			net.JoinHostPort(tt.ours, "0"),
		)
		if err != nil {
			t.Logf("no %s here: %v", tt.ours, err)

			continue
		}
		defer l.Close()

		_, port, err := net.SplitHostPort(l.Addr().String())
		require.NoError(t, err)

		go passesOn(l, net.JoinHostPort(tt.ours, ours.Port()))

		at := *ours
		at.Host = net.JoinHostPort("localhost", port)

		err = checkOurs(t.Context(), at.String())
		if tt.ours == "127.0.0.1" {
			require.NoError(t, err, "nobody at the other address")
		} else {
			require.ErrorIs(t, err, errNotOurs, "nobody at 127.0.0.1")
		}

		other, err := new(net.ListenConfig).Listen(
			t.Context(),
			"tcp",
			net.JoinHostPort(tt.others, port),
		)
		if err != nil {
			t.Logf("no %s here: %v", tt.others, err)

			continue
		}
		defer other.Close()

		// A server of another kind: it hangs up.
		go func() {
			for {
				c, err := other.Accept()
				if err != nil {
					return
				}

				_ = c.Close()
			}
		}()

		require.ErrorIs(t, checkOurs(t.Context(), at.String()), errNotOurs)
	}
}

// passesOn has who connects to l talk to the server at addr.
func passesOn(l net.Listener, addr string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}

		go func() {
			defer c.Close()

			s, err := new(net.Dialer).Dial("tcp", addr)
			if err != nil {
				return
			}
			defer s.Close()

			go func() { _, _ = io.Copy(s, c) }()

			_, _ = io.Copy(c, s)
		}()
	}
}
