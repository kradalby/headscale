package config

import (
	"maps"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	koanfyaml "github.com/knadh/koanf/parsers/yaml"
	"go.yaml.in/yaml/v3"
)

// Marshal renders cfg in the file format of ext: ".yaml", ".yml", ".json"
// or ".hujson", keyed as a file is, with secrets redacted: a secret shows
// only a file: reference, a URL no userinfo, a DNS provider only its name
// and file: references.
func Marshal(cfg *types.Config, ext string) ([]byte, error) {
	parser, err := configParser(ext)
	if err != nil {
		return nil, err
	}

	return parser.Marshal(plainMap(cfg, true))
}

// yamlParser is koanf's YAML parser, writing through [yamlNode].
type yamlParser struct{ *koanfyaml.YAML }

func (yamlParser) Marshal(o map[string]any) ([]byte, error) {
	n, err := yamlNode(o)
	if err != nil {
		return nil, err
	}

	return yaml.Marshal(n)
}

// yamlNode is v, a value of [plainMap], as a YAML node with every string
// holding a tab double-quoted: yaml.v3 writes one that starts with a tab
// and has a line break as a block scalar it cannot read back
// (yaml/go-yaml#383, fixed in v4 only). Node.Encode reads its own output
// back, so the strings are never passed to it.
func yamlNode(v any) (*yaml.Node, error) {
	switch x := v.(type) {
	case string:
		n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: x}
		if strings.ContainsRune(x, '\t') {
			n.Style = yaml.DoubleQuotedStyle
		}

		return n, nil
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode}

		for _, e := range x {
			en, err := yamlNode(e)
			if err != nil {
				return nil, err
			}

			n.Content = append(n.Content, en)
		}

		return n, nil
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode}

		for _, k := range slices.Sorted(maps.Keys(x)) {
			kn, _ := yamlNode(k)

			vn, err := yamlNode(x[k])
			if err != nil {
				return nil, err
			}

			n.Content = append(n.Content, kn, vn)
		}

		return n, nil
	}

	var n yaml.Node

	err := n.Encode(v)

	return &n, err
}
