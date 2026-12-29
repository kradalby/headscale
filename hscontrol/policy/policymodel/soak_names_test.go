package policymodel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// notProperties call rapid.Check on their own *testing.T without being
// properties the soak should run.
var notProperties = map[string]string{
	// Runs a probe property in a child process to count its checks.
	"TestCheckCount": "cmd/headscale/cli",
	// TestRapidCredentialsEnd has the same joins, and more.
	"TestEveryJoinIsTimed": "hscontrol/servertest",
}

// TestSoakFindsEveryProperty holds the nightly soak's selection by name to
// the code: a test reaching rapid.Check on its own *testing.T, directly or
// through a helper of its package, is named TestRapid*, and a TestRapid*
// reaches one; soak.yml's MIN_PROPERTIES is their count. It reads syntax,
// so a helper is known by name within its directory. It judges a test as a
// whole: a TestRapid* subtest with no rapid.Check beside one that has it
// passes here and is caught only by soak.yml's per-subtest guard.
//
//nolint:gocyclo // one branch per way a test can reach rapid.Check
func TestSoakFindsEveryProperty(t *testing.T) {
	t.Parallel()

	root := "../../.."
	byDir := map[string][]*ast.File{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if path != root &&
				(strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}

		byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], f)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// A test that skips itself on the budget or CI runs only where a soak
	// slot meets its gate: the soak must name it.
	var plans []byte

	for _, glob := range []string{"tools/pbt-soak.sh", "tools/soak-guard.sh", ".github/workflows/*.yml"} {
		paths, _ := filepath.Glob(filepath.Join(root, glob))
		for _, path := range paths {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			plans = append(plans, b...)
		}
	}

	stepped, err := steppedIn(filepath.Join(root, "tools/pbt-soak.sh"))
	if err != nil {
		t.Fatal(err)
	}

	count := 0

	for dir, files := range byDir {
		rel, _ := filepath.Rel(root, dir)

		// A property -rapid.steps lengthens that no slot lengthens never
		// runs past the short histories of its default.
		for name, takes := range reachIn(files, takesSteps) {
			if takes && !stepped[name] {
				t.Errorf(
					"%s: %s takes -rapid.steps, and STEPPED in tools/pbt-soak.sh does not list it",
					rel,
					name,
				)
			}

			if takes {
				delete(stepped, name)
			}
		}

		for name, gated := range reachIn(files, skipsOnBudget) {
			if gated && !regexp.MustCompile(`\b`+name+`\b`).Match(plans) {
				t.Errorf(
					"%s: %s skips itself on the budget or CI, and no soak plan names a slot for it",
					rel,
					name,
				)
			}
		}

		for name, prop := range propertiesIn(files) {
			named := strings.HasPrefix(name, "TestRapid")
			if named {
				count++
			}

			switch {
			case notProperties[name] == filepath.ToSlash(rel):
			case prop && !named:
				t.Errorf(
					"%s: %s calls rapid.Check but is not named TestRapid*, so the soak skips it",
					rel,
					name,
				)
			case named && !prop:
				t.Errorf(
					"%s: %s calls no rapid.Check, so the soak counts a property that is none",
					rel,
					name,
				)
			}
		}
	}

	for name := range stepped {
		t.Errorf(
			"STEPPED in tools/pbt-soak.sh lists %s, which takes no -rapid.steps",
			name,
		)
	}

	wf, err := os.ReadFile(filepath.Join(root, ".github/workflows/soak.yml"))
	if err != nil {
		t.Fatal(err)
	}

	m := regexp.MustCompile(`MIN_PROPERTIES: "(\d+)"`).FindSubmatch(wf)
	if m == nil {
		t.Fatal("soak.yml sets no MIN_PROPERTIES")
	}

	if floor, _ := strconv.Atoi(string(m[1])); floor != count {
		t.Errorf(
			"soak.yml MIN_PROPERTIES is %d, the tree has %d TestRapid properties",
			floor,
			count,
		)
	}
}

// steppedIn is the properties the soak runner at path lengthens.
func steppedIn(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	out := map[string]bool{}

	if m := regexp.MustCompile(`(?m)^STEPPED="([^"]*)"`).FindSubmatch(b); m != nil {
		for name := range strings.FieldsSeq(string(m[1])) {
			out[name] = true
		}
	}

	return out, nil
}

// takesSteps reports whether fd reads -rapid.steps, itself or through
// rapid's own Repeat.
func takesSteps(fd *ast.FuncDecl) bool {
	found := false

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			found = found || n.Value == `"rapid.steps"`
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Repeat" &&
				len(n.Args) == 1 {
				found = true
			}
		}

		return !found
	})

	return found
}

// TestSoakStepsGuard holds takesSteps to what it must see.
func TestSoakStepsGuard(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, src string
		takes     bool
	}{
		{"flag in a helper", `func n() int { flag.Lookup("rapid.steps"); return 1 }; func TestX(t *testing.T) { n() }`, true},
		{"repeat", `func TestX(t *testing.T) { rapid.Check(t, func(t *rapid.T) { t.Repeat(nil) }) }`, true},
		{"a string's repeat", `func TestX(t *testing.T) { strings.Repeat("x", 3) }`, false},
	} {
		f, err := parser.ParseFile(
			token.NewFileSet(),
			"x_test.go",
			"package x\n"+tt.src,
			0,
		)
		if err != nil {
			t.Fatal(err)
		}

		if got := reachIn([]*ast.File{f}, takesSteps)["TestX"]; got != tt.takes {
			t.Errorf("%s: takes steps %v, want %v", tt.name, got, tt.takes)
		}
	}
}

// TestSoakFindsEveryPropertyGuard holds propertiesIn to what it must see.
func TestSoakFindsEveryPropertyGuard(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, src string
		prop      bool
	}{
		{"direct", `func TestX(t *testing.T) { rapid.Check(t, nil) }`, true},
		{"subtest", `func TestX(t *testing.T) { t.Run("a", func(t *testing.T) { rapid.Check(t, nil) }) }`, true},
		{"make check", `func TestX(t *testing.T) { t.Run("a", rapid.MakeCheck(nil)) }`, true},
		{"helper", `func h(t *testing.T) { rapid.Check(t, nil) }; func g(t *testing.T) { h(t) }; func TestX(t *testing.T) { g(t) }`, true},
		{"helper as value", `func h(t *testing.T) { rapid.Check(t, nil) }; func TestX(t *testing.T) { t.Run("a", h) }`, true},
		{"fake handle", `func h(t *testing.T) { rapid.Check(&fake{}, nil) }; func TestX(t *testing.T) { h(t) }`, false},
		{"none", `func TestX(t *testing.T) { t.Log() }`, false},
	} {
		f, err := parser.ParseFile(
			token.NewFileSet(),
			"x_test.go",
			"package x\n"+tt.src,
			0,
		)
		if err != nil {
			t.Fatal(err)
		}

		if got := propertiesIn([]*ast.File{f})["TestX"]; got != tt.prop {
			t.Errorf("%s: property %v, want %v", tt.name, got, tt.prop)
		}
	}
}

// TestSoakBudgetGateGuard holds skipsOnBudget to what it must see.
func TestSoakBudgetGateGuard(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, src string
		gated     bool
	}{
		{"budget helper", `func deep() bool { return false }; func h(t *testing.T) { if !deep() { t.Skip() } }; func TestX(t *testing.T) { h(t) }`, true},
		{"CI", `func TestX(t *testing.T) { if util.IsCI() { t.Skip("x") } }`, true},
		{"flag", `func TestX(t *testing.T) { if flag.Lookup("rapid.checks") == nil { t.SkipNow() } }`, true},
		{"race only", `func TestX(t *testing.T) { if util.RaceEnabled { t.Skip() } }`, false},
		{"short", `func TestX(t *testing.T) { if testing.Short() { t.Skip() } }`, false},
		{"gate without skip", `func TestX(t *testing.T) { if deep() { t.Log() } }`, false},
	} {
		f, err := parser.ParseFile(
			token.NewFileSet(),
			"x_test.go",
			"package x\n"+tt.src,
			0,
		)
		if err != nil {
			t.Fatal(err)
		}

		if got := reachIn([]*ast.File{f}, skipsOnBudget)["TestX"]; got != tt.gated {
			t.Errorf("%s: gated %v, want %v", tt.name, got, tt.gated)
		}
	}
}

// propertiesIn reports, for each top-level Test function of one package's
// files, whether it reaches rapid.Check on a *testing.T it was handed, or
// rapid.MakeCheck.
func propertiesIn(
	files []*ast.File,
) map[string]bool {
	return reachIn(files, checksDirectly)
}

// reachIn returns, for every Test* function of files, whether it, or a
// function of files it names, is one direct holds of.
func reachIn(files []*ast.File, direct func(*ast.FuncDecl) bool) map[string]bool {
	funcs := map[string]*ast.FuncDecl{}
	prop := map[string]bool{}

	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Body != nil {
				funcs[fd.Name.Name] = fd
				prop[fd.Name.Name] = direct(fd)
			}
		}
	}

	for changed := true; changed; {
		changed = false

		for name, fd := range funcs {
			if prop[name] {
				continue
			}

			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name != name && prop[id.Name] {
					prop[name], changed = true, true
				}

				return !prop[name]
			})
		}
	}

	out := map[string]bool{}

	for name := range funcs {
		if strings.HasPrefix(name, "Test") {
			out[name] = prop[name]
		}
	}

	return out
}

// budgetGates are what a test reads to skip itself on the run it is in,
// rather than on what it tests: the budget or CI. A test skipped only
// under the race detector still runs in every plain test run.
var budgetGates = []string{"deep", "rapidChecks", "IsCI", `"rapid.checks"`, `"CI"`}

// skipsOnBudget reports whether fd skips its test under a condition that
// reads a budget gate. Such a test runs in no rotation that misses its
// gate, so the soak plan must name it.
func skipsOnBudget(fd *ast.FuncDecl) bool {
	found := false

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || found {
			return !found
		}

		gated := false

		ast.Inspect(ifs.Cond, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				gated = gated || slices.Contains(budgetGates, n.Name)
			case *ast.SelectorExpr:
				gated = gated || slices.Contains(budgetGates, n.Sel.Name)
			case *ast.BasicLit:
				gated = gated || slices.Contains(budgetGates, n.Value)
			}

			return !gated
		})

		if !gated {
			return true
		}

		ast.Inspect(ifs.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok &&
					strings.HasPrefix(sel.Sel.Name, "Skip") {
					found = true
				}
			}

			return !found
		})

		return !found
	})

	return found
}

// checksDirectly reports whether fd calls rapid.MakeCheck, or rapid.Check
// on a *testing.T parameter of fd or of a function literal in it; a check
// on any other handle tests rapid itself.
func checksDirectly(fd *ast.FuncDecl) bool {
	params := map[string]bool{}
	addParams := func(ft *ast.FuncType) {
		for _, p := range ft.Params.List {
			if star, ok := p.Type.(*ast.StarExpr); ok && isSel(star.X, "testing", "T") {
				for _, n := range p.Names {
					params[n.Name] = true
				}
			}
		}
	}

	addParams(fd.Type)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			addParams(fl.Type)
		}

		return true
	})

	found := false

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return !found
		}

		if isSel(call.Fun, "rapid", "MakeCheck") {
			found = true
		}

		if isSel(call.Fun, "rapid", "Check") && len(call.Args) > 0 {
			if id, ok := call.Args[0].(*ast.Ident); ok && params[id.Name] {
				found = true
			}
		}

		return !found
	})

	return found
}

// isSel reports whether e is pkg.name.
func isSel(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}

	id, ok := sel.X.(*ast.Ident)

	return ok && id.Name == pkg
}
