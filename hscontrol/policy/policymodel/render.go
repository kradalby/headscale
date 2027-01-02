package policymodel

import (
	"encoding/json"
	"fmt"
	"strings"

	"pgregory.net/rapid"
)

// renderExtras are the comments and whitespace a rendering puts before a
// value or a member name.
var renderExtras = []string{"", " ", "\n\t", "/* c */ ", "// c\n", "\n\n  "}

// jsonValue is a JSON value with its objects' member order kept: a scalar's
// text, or an object's members or an array's elements.
type jsonValue struct {
	scalar   string
	object   bool
	keys     []string
	children []jsonValue
}

// Renderings draws one of the documents that mean p: its canonical text, or
// that text with comments, whitespace and trailing commas drawn per value
// and, when drawn, every object's members permuted but within a grant's
// app, whose values headscale keeps as compact bytes, member order and
// all. A level writes a rendering where it writes a policy, so a write
// that means what is in force is drawn as often as the text it was
// before. It reads the canonical text with the standard library alone,
// sharing no parser with headscale.
func Renderings(p Policy) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		doc := string(p.HuJSON())

		// The switches come before the lists they guard, so a shrink can
		// turn a rendering off whole.
		if !rapid.Bool().Draw(t, "rendered") {
			return doc
		}

		reorder := rapid.Bool().Draw(t, "reorder")

		dec := json.NewDecoder(strings.NewReader(doc))
		dec.UseNumber()

		v, err := readJSON(dec)
		if err != nil {
			panic(fmt.Sprintf("the model's document is not JSON: %v\n%s", err, doc))
		}

		var (
			b strings.Builder
			n int
		)

		extra := func(label string) {
			b.WriteString(rapid.SampledFrom(renderExtras).Draw(t, label))
		}

		var write func(v jsonValue, opaque bool)

		write = func(v jsonValue, opaque bool) {
			n++
			at := n
			extra(fmt.Sprintf("before %d", at))

			switch {
			case v.scalar != "":
				b.WriteString(v.scalar)

				return
			case v.object:
				b.WriteByte('{')
			default:
				b.WriteByte('[')
			}

			order := make([]int, len(v.children))
			for i := range order {
				order[i] = i
			}

			if v.object && reorder && !opaque && len(order) > 1 {
				order = rapid.Permutation(order).Draw(t, fmt.Sprintf("order %d", at))
			}

			for j, i := range order {
				if j > 0 {
					b.WriteByte(',')
				}

				inner := opaque

				if v.object {
					extra(fmt.Sprintf("name %d.%d", at, i))

					//nolint:errchkjson // a string always marshals
					key, _ := json.Marshal(v.keys[i])
					b.Write(key)
					b.WriteByte(':')

					inner = inner || v.keys[i] == "app"
				}

				write(v.children[i], inner)
			}

			if len(order) > 0 && rapid.Bool().Draw(t, fmt.Sprintf("comma %d", at)) {
				b.WriteByte(',')
			}

			if v.object {
				b.WriteByte('}')
			} else {
				b.WriteByte(']')
			}
		}
		write(v, false)

		return b.String()
	})
}

// readJSON reads the next value from dec.
func readJSON(dec *json.Decoder) (jsonValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return jsonValue{}, err
	}

	d, ok := tok.(json.Delim)
	if !ok {
		text, err := json.Marshal(tok)

		return jsonValue{scalar: string(text)}, err
	}

	v := jsonValue{object: d == '{'}

	for dec.More() {
		if v.object {
			key, err := dec.Token()
			if err != nil {
				return jsonValue{}, err
			}

			name, _ := key.(string)
			v.keys = append(v.keys, name)
		}

		child, err := readJSON(dec)
		if err != nil {
			return jsonValue{}, err
		}

		v.children = append(v.children, child)
	}

	_, err = dec.Token()

	return v, err
}
