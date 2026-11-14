// Package netgate holds files embedded into the netgate binary.
package netgate

import _ "embed"

// ExampleConfig is config.example.yaml; the one-click launcher starts from it.
//
//go:embed config.example.yaml
var ExampleConfig []byte
