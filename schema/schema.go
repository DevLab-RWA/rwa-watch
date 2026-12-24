// Package schema embeds the JSON schema of an event
package schema

import (
	"bytes"
	_ "embed"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// EventV0 is event.v0.schema.json
//
//go:embed event.v0.schema.json
var EventV0 []byte

// ValidateEvent checks a JSON event against EventV0
func ValidateEvent(raw []byte) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(EventV0))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("event", doc); err != nil {
		return err
	}
	s, err := c.Compile("event")
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return s.Validate(value)
}
