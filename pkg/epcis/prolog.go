package epcis

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxPayloadBytes bounds single-document EPCIS input size (16 MiB).
	MaxPayloadBytes = 16 << 20
	// MaxNestingDepth prevents billion-laughs / deeply nested XML & JSON bombs.
	MaxNestingDepth = 64
)

var (
	ErrOversized      = errors.New("EPCIS payload exceeds 16 MiB limit")
	ErrXXEForbidden   = errors.New("ERR_XXE_FORBIDDEN: <!DOCTYPE or <!ENTITY declarations are rejected at byte 0")
	ErrInvalidControl = errors.New("EPCIS payload contains invalid control byte")
	ErrDeepNesting    = errors.New("EPCIS payload exceeds maximum nesting depth (64)")
	ErrEmptyPayload   = errors.New("EPCIS payload is empty")
	ErrUnknownFormat  = errors.New("unable to detect EPCIS format (expected EPCIS 1.2/2.0 XML or 2.0 JSON-LD)")
)

// PrologInfo summarizes the detected wire format from pre-parse inspection.
type PrologInfo struct {
	Format  string `json:"format"` // epcis12_xml, epcis20_xml, epcis20_jsonld
	Version string `json:"version"`
}

// InspectProlog performs byte-0 security checks (size, control bytes, XXE/DTD/ENTITY, nesting depth)
// and detects the EPCIS wire format without allocating a full DOM.
func InspectProlog(raw []byte) (PrologInfo, error) {
	if len(raw) > MaxPayloadBytes {
		return PrologInfo{}, ErrOversized
	}
	trimmed := bytes.TrimSpace(raw)
	// Strip UTF-8 BOM if present.
	trimmed = bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return PrologInfo{}, ErrEmptyPayload
	}

	// Reject NUL or disallowed ASCII control chars (allow \t, \n, \r).
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return PrologInfo{}, fmt.Errorf("%w at offset %d", ErrInvalidControl, i)
		}
	}

	if trimmed[0] == '{' {
		if err := checkJSONDepth(trimmed); err != nil {
			return PrologInfo{}, err
		}
		if !bytes.Contains(trimmed, []byte("EPCISDocument")) && !bytes.Contains(trimmed, []byte("epcisBody")) {
			return PrologInfo{}, ErrUnknownFormat
		}
		return PrologInfo{Format: FormatEPCIS20JSONLD, Version: "2.0"}, nil
	}

	if trimmed[0] == '<' {
		lower := bytes.ToLower(trimmed)
		if bytes.Contains(lower, []byte("<!doctype")) || bytes.Contains(lower, []byte("<!entity")) {
			return PrologInfo{}, ErrXXEForbidden
		}
		// Reject unexpected processing instructions containing entity markers or excessive nesting.
		dec := xml.NewDecoder(bytes.NewReader(trimmed))
		dec.Strict = true
		depth := 0
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return PrologInfo{}, fmt.Errorf("XML syntax error: %w", err)
			}
			switch t := tok.(type) {
			case xml.Directive:
				dl := bytes.ToLower(t)
				if bytes.Contains(dl, []byte("doctype")) || bytes.Contains(dl, []byte("entity")) {
					return PrologInfo{}, ErrXXEForbidden
				}
			case xml.StartElement:
				depth++
				if depth > MaxNestingDepth {
					return PrologInfo{}, ErrDeepNesting
				}
			case xml.EndElement:
				if depth > 0 {
					depth--
				}
			}
		}
		if bytes.Contains(trimmed, []byte("urn:epcglobal:epcis:xsd:2")) ||
			bytes.Contains(trimmed, []byte(`schemaVersion="2`)) ||
			bytes.Contains(trimmed, []byte(`AssociationEvent`)) {
			return PrologInfo{Format: FormatEPCIS20XML, Version: "2.0"}, nil
		}
		if bytes.Contains(trimmed, []byte("EPCISDocument")) || bytes.Contains(trimmed, []byte("urn:epcglobal:epcis:xsd:1")) {
			return PrologInfo{Format: FormatEPCIS12XML, Version: "1.2"}, nil
		}
		return PrologInfo{}, ErrUnknownFormat
	}

	return PrologInfo{}, ErrUnknownFormat
}

func checkJSONDepth(data []byte) error {
	depth := 0
	inStr := false
	escaped := false
	for _, b := range data {
		if inStr {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inStr = false
			}
			continue
		}
		switch b {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > MaxNestingDepth {
				return ErrDeepNesting
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}
