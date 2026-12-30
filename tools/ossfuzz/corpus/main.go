// Command corpus carries inputs of the property fuzz targets to and from
// OSS-Fuzz, whose Go adapter takes the first byte of each for itself.
package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/juanfont/headscale/hscontrol/rapidfuzz"
)

var errUsage = errors.New(`usage:
  corpus seeds <directory>           write the inputs a target starts from
  corpus replay <testcase> <target>  add OSS-Fuzz's testcase to a target's corpus,
                                     <package>/testdata/fuzz/<Fuzz function>`)

func main() {
	err := run(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "seeds":
		return seeds(args[1])
	case len(args) == 3 && args[0] == "replay":
		return replay(args[1], args[2])
	}

	return errUsage
}

//nolint:gosec // paths are the caller's own
func seeds(dir string) error {
	for i, in := range rapidfuzz.Seeds() {
		name := filepath.Join(dir, fmt.Sprintf("seed-%02d", i))

		err := os.WriteFile(name, append([]byte{0}, in...), 0o600)
		if err != nil {
			return err
		}
	}

	return nil
}

//nolint:gosec // paths are the caller's own
func replay(testcase, target string) error {
	in, err := os.ReadFile(testcase)
	if err != nil {
		return err
	}

	in = in[min(1, len(in)):]

	err = os.MkdirAll(target, 0o755)
	if err != nil {
		return err
	}

	return os.WriteFile(
		filepath.Join(target, filepath.Base(testcase)),
		fmt.Appendf(nil, "go test fuzz v1\n[]byte(%q)\n", in),
		0o600,
	)
}
