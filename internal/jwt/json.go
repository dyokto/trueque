package jwt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// DepthMax bounds the nesting of arrays and objects in a JOSE header, a
// claims set or a JWK Set. Nested act claims (RFC 8693 §4.1) are the
// deepest thing expected, and a delegation chain longer than this is
// refused anyway.
const DepthMax = 32

// decodeObject decodes a JSON object into a map whose numbers are
// json.Number, after checkObject has refused what encoding/json would
// accept silently.
func decodeObject(document []byte) (map[string]any, error) {
	// RFC 7515 §5.2 step 3 and RFC 7519 §7.2 step 10 want UTF-8;
	// encoding/json would replace invalid bytes with U+FFFD instead.
	if !utf8.Valid(document) {
		return nil, fmt.Errorf("%w: JSON is not UTF-8", ErrMalformed)
	}
	if err := checkObject(document); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// checkObject has seen the closing brace of a top-level object, so
	// Decode cannot have produced a null map.
	if object == nil {
		return nil, fmt.Errorf("%w: internal: decoded a null object", ErrMalformed)
	}
	return object, nil
}

// checkJSONFrame is one open array or object in checkObject's walk.
type checkJSONFrame struct {
	object   bool
	names    map[string]struct{}
	wantName bool
}

// checkObject walks the token stream without recursion. It refuses a
// top-level value that is not an object, duplicate member names (which
// RFC 7515 §5.2 and RFC 7519 §4 let a parser refuse instead of keeping the
// last one), nesting over DepthMax and trailing data.
func checkObject(document []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(document))
	stack := make([]checkJSONFrame, 0, 4)
	first := true
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		if first {
			if token != json.Delim('{') {
				return fmt.Errorf("%w: not a JSON object", ErrMalformed)
			}
			first = false
		} else if len(stack) == 0 {
			return fmt.Errorf("%w: data after the JSON object", ErrMalformed)
		}
		stack, err = checkObjectToken(stack, token)
		if err != nil {
			return err
		}
	}
	if first {
		return fmt.Errorf("%w: empty JSON document", ErrMalformed)
	}
	if len(stack) != 0 {
		return fmt.Errorf("%w: JSON object is not closed", ErrMalformed)
	}
	return nil
}

// checkObjectToken applies one token to the stack. json.Decoder.Token has
// already checked the syntax, so a string in name position is a name.
func checkObjectToken(stack []checkJSONFrame, token json.Token) ([]checkJSONFrame, error) {
	if len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.object && top.wantName {
			if token == json.Delim('}') {
				return checkObjectValueDone(stack[:len(stack)-1]), nil
			}
			name, ok := token.(string)
			if !ok {
				return nil, fmt.Errorf("%w: object member name is not a string", ErrMalformed)
			}
			if _, duplicate := top.names[name]; duplicate {
				return nil, fmt.Errorf("%w: duplicate member name", ErrMalformed)
			}
			top.names[name] = struct{}{}
			top.wantName = false
			return stack, nil
		}
	}
	switch token {
	case json.Delim('{'), json.Delim('['):
		if len(stack) >= DepthMax {
			return nil, fmt.Errorf("%w: nested deeper than %d", ErrMalformed, DepthMax)
		}
		frame := checkJSONFrame{object: token == json.Delim('{'), wantName: true}
		if frame.object {
			frame.names = make(map[string]struct{}, 8)
		}
		return append(stack, frame), nil
	case json.Delim(']'):
		return checkObjectValueDone(stack[:len(stack)-1]), nil
	}
	return checkObjectValueDone(stack), nil
}

// checkObjectValueDone records that a value has ended: the enclosing
// object, if any, expects a member name next.
func checkObjectValueDone(stack []checkJSONFrame) []checkJSONFrame {
	if len(stack) > 0 && stack[len(stack)-1].object {
		stack[len(stack)-1].wantName = true
	}
	return stack
}

// CheckDocument refuses a JSON document encoding/json would read loosely:
// not UTF-8, not one object, or with a member name repeated.
func CheckDocument(document []byte) error {
	_, err := decodeObject(document)
	return err
}
