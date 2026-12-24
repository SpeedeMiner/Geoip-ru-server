package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrStateCorruption is returned when persistent state JSON is corrupted and
// cannot be safely recovered.
var ErrStateCorruption = errors.New("corrupted managed state JSON")

// IsManagedStateFile reports whether name is one of the canonical 7 managed state files.
func IsManagedStateFile(name string) bool {
	for _, allowed := range StateFiles {
		if name == allowed {
			return true
		}
	}
	return false
}

// DecodeStateJSONStrict parses a JSON object while rejecting duplicate object
// keys at any depth, trailing tokens, excessive nesting, and non-object values.
func DecodeStateJSONStrict(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: empty_file", ErrStateCorruption)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var visit func(depth int) error
	visit = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("%w: excessive JSON nesting", ErrStateCorruption)
		}
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStateCorruption, err)
		}
		if depth == 0 && tok != json.Delim('{') {
			return fmt.Errorf("%w: non_object_json", ErrStateCorruption)
		}
		switch tok {
		case json.Delim('{'):
			seen := make(map[string]bool)
			for dec.More() {
				k, err := dec.Token()
				ks, ok := k.(string)
				if err != nil || !ok || seen[ks] {
					return fmt.Errorf("%w: duplicate or invalid JSON key", ErrStateCorruption)
				}
				seen[ks] = true
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrStateCorruption, err)
			}
		case json.Delim('['):
			for dec.More() {
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrStateCorruption, err)
			}
		}
		return nil
	}
	if err := visit(0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing JSON token", ErrStateCorruption)
	}
	var out map[string]any
	dec2 := json.NewDecoder(bytes.NewReader(data))
	dec2.UseNumber()
	if err := dec2.Decode(&out); err != nil || out == nil {
		return nil, fmt.Errorf("%w: state must be a JSON object", ErrStateCorruption)
	}
	return out, nil
}

// CanonicalStateBytes encodes a state object as deterministic sorted-key
// 2-space indented UTF-8 JSON with LF line endings and a trailing newline.
func CanonicalStateBytes(state map[string]any) ([]byte, error) {
	if state == nil {
		return nil, fmt.Errorf("nil state object")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(state); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// StateFingerprint computes a deterministic SHA-256 hex digest over compact
// sorted-key UTF-8 JSON of the state object.
func StateFingerprint(state map[string]any) (string, error) {
	if state == nil {
		return "", fmt.Errorf("nil state object")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(state); err != nil {
		return "", err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SemanticStateFingerprint computes a deterministic SHA-256 hex digest
// ignoring top-level state_version so semantic equality can be checked cleanly.
func SemanticStateFingerprint(state map[string]any) (string, error) {
	if state == nil {
		return "", fmt.Errorf("nil state object")
	}
	copyMap := make(map[string]any, len(state))
	for k, v := range state {
		if k == "state_version" {
			continue
		}
		copyMap[k] = v
	}
	return StateFingerprint(copyMap)
}
