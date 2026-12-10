package servertest

import (
	"os"
	"testing"

	"github.com/juanfont/headscale/hscontrol/state"
)

func TestMain(m *testing.M) { os.Exit(state.RunAudited(m)) }
