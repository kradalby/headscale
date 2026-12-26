package statemodel

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/opt"
)

// Fields judges a struct field by field and knows which fields it judges.
// A field in no rule must hold its zero value, so a field that comes to
// carry something nobody predicts fails the case that first carries it;
// [Fields.Unjudged] names those fields for the guard tests, which hold
// every field to a rule that objects when it alone is wrong.
type Fields[H, W any] struct {
	// Rules are the judges, in the order failures name them.
	Rules []Rule[H, W]
	// Elsewhere names, for a field another judge holds, that judge.
	Elsewhere map[string]string
	// Empty names the fields headscale never sets: they must hold nothing.
	Empty []string
	// Open names, for a field nobody judges, why.
	Open map[string]string
	// Loose names, for a field whose judge lets another value stand, why. The
	// value must still be there, and not of the reader's own making.
	Loose map[string]string
	// Implied names, for a field that left empty says what another does, why.
	Implied map[string]string

	once     sync.Once
	unjudged []int
}

// Rule judges the fields it names of H: how have differs from want, or "".
type Rule[H, W any] struct {
	Fields []string
	Diff   func(have H, want W) string
}

// structOf is the struct type behind H.
func structOf[H any]() reflect.Type {
	t := reflect.TypeFor[H]()
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	return t
}

// Judged are the fields some rule of f reads.
func (f *Fields[H, W]) Judged() []string {
	var out []string

	for _, r := range f.Rules {
		out = append(out, r.Fields...)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// Unjudged are H's fields nothing of f names, and the names of f that are
// no field of H.
func (f *Fields[H, W]) Unjudged() ([]string, []string) {
	var unjudged []string

	t := structOf[H]()
	named := map[string]bool{}

	for _, n := range f.Judged() {
		named[n] = true
	}

	for _, n := range f.Empty {
		named[n] = true
	}

	for _, m := range []map[string]string{f.Elsewhere, f.Open} {
		for n := range m {
			named[n] = true
		}
	}

	for field := range t.Fields() {
		n := field.Name
		if !named[n] {
			unjudged = append(unjudged, n)
		}

		delete(named, n)
	}

	return unjudged, slices.Sorted(maps.Keys(named))
}

// Diff is how have differs from want, every rule's say, or "".
func (f *Fields[H, W]) Diff(have H, want W) string {
	var out []string

	for _, r := range f.Rules {
		if d := r.Diff(have, want); d != "" {
			out = append(out, d)
		}
	}

	f.once.Do(func() {
		t := structOf[H]()
		names, _ := f.Unjudged()

		for i := range t.NumField() {
			if n := t.Field(
				i,
			).Name; t.Field(i).IsExported() &&
				(slices.Contains(names, n) || slices.Contains(f.Empty, n)) {
				f.unjudged = append(f.unjudged, i)
			}
		}
	})

	v := reflect.Indirect(reflect.ValueOf(have))

	for _, i := range f.unjudged {
		if !v.Field(i).IsZero() {
			out = append(
				out,
				differs(
					v.Type().Field(i).Name,
					v.Field(i).Interface(),
					"none: no judge knows it",
				),
			)
		}
	}

	return strings.Join(out, "; ")
}

// Blind are the fields f says it judges, or holds empty, that can change
// under have, which want accepts, with no rule objecting: a judge that does
// not look. A time is changed to now too, unless that is zero: what a write or an
// answer that takes its own clock for the time it should tell leaves. A value
// is dropped as well, a loose field's too.
func (f *Fields[H, W]) Blind(have H, want W, now time.Time) []string {
	var out []string

	for _, n := range append(f.Judged(), f.Empty...) {
		for _, change := range []func(reflect.Value, time.Time) bool{
			f.unless(f.Loose, n, perturb), toNow, f.unless(f.Implied, n, toZero),
		} {
			v := reflect.New(structOf[H]())
			v.Elem().Set(reflect.Indirect(reflect.ValueOf(have)))

			if !change(v.Elem().FieldByName(n), now) {
				continue
			}

			h, _ := reflect.TypeAssert[H](v)
			if f.Diff(h, want) == "" {
				out = append(out, n)

				break
			}
		}
	}

	return out
}

// unless is change, or for a field in reasons no change.
func (f *Fields[H, W]) unless(
	reasons map[string]string,
	field string,
	change func(reflect.Value, time.Time) bool,
) func(reflect.Value, time.Time) bool {
	if _, ok := reasons[field]; ok {
		return func(reflect.Value, time.Time) bool { return false }
	}

	return change
}

// toZero drops what v holds; false when it holds nothing, or points at it.
func toZero(v reflect.Value, _ time.Time) bool {
	if v.IsZero() || v.Kind() == reflect.Pointer && v.Elem().IsZero() ||
		(v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0 {
		return false
	}

	v.SetZero()

	return true
}

func perturb(v reflect.Value, _ time.Time) bool {
	Perturb(v)

	return true
}

// toNow sets a time v holds to now; false when it holds none, or now already:
// what ended at this moment says so.
func toNow(v reflect.Value, now time.Time) bool {
	if now.IsZero() {
		return false
	}

	is := func(t time.Time) bool { return t.Sub(now).Abs() < time.Millisecond }

	switch x := v.Interface().(type) {
	case time.Time:
		if is(x) {
			return false
		}

		v.Set(reflect.ValueOf(now))
	case *time.Time:
		if x == nil || is(*x) {
			return false
		}

		v.Set(reflect.ValueOf(new(now)))
	default:
		return false
	}

	return true
}

// Perturb sets v to another value of its type, sharing nothing it changes
// with the value it held.
func Perturb(v reflect.Value) {
	switch x := v.Interface().(type) {
	case time.Time:
		v.Set(reflect.ValueOf(x.Add(-1000 * time.Hour)))

		return
	case netip.Addr:
		v.Set(reflect.ValueOf(netip.MustParseAddr("192.0.2.77")))

		return
	case netip.Prefix:
		v.Set(reflect.ValueOf(netip.MustParsePrefix("192.0.2.0/29")))

		return
	case netip.AddrPort:
		v.Set(reflect.ValueOf(netip.MustParseAddrPort("192.0.2.77:77")))

		return
	case key.NodePublic:
		v.Set(reflect.ValueOf(key.NewNode().Public()))

		return
	case key.MachinePublic:
		v.Set(reflect.ValueOf(key.NewMachine().Public()))

		return
	case key.DiscoPublic:
		v.Set(reflect.ValueOf(key.NewDisco().Public()))

		return
	case opt.Bool:
		v.Set(reflect.ValueOf(opt.NewBool(!x.EqualBool(true))))

		return
	case tailcfg.HostinfoView:
		v.Set(reflect.ValueOf((&tailcfg.Hostinfo{Hostname: "perturbed"}).View()))

		return
	}

	switch v.Kind() { //nolint:exhaustive // the kinds these structs hold
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(v.Float() + 1)
	case reflect.Pointer:
		n := reflect.New(v.Type().Elem())
		if !v.IsNil() {
			n.Elem().Set(v.Elem())
		}

		Perturb(n.Elem())
		v.Set(n)
	case reflect.Slice:
		// One more, unlike the rest.
		n := reflect.MakeSlice(v.Type(), v.Len()+1, v.Len()+1)
		reflect.Copy(n, v)
		Perturb(n.Index(v.Len()))
		v.Set(n)
	case reflect.Map:
		n := reflect.MakeMap(v.Type())
		for k, e := range v.Seq2() {
			n.SetMapIndex(k, e)
		}

		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		Perturb(k)
		n.SetMapIndex(k, e)
		v.Set(n)
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && f.Name != "_" {
				Perturb(v.Field(i))

				return
			}
		}

		panic("no field to change of " + v.Type().String())
	default:
		panic("cannot change a " + v.Type().String())
	}
}
