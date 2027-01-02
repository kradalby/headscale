package state

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(RunAudited(m)) }
