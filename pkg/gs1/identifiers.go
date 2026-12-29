package gs1

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var reBarcodeParenPrefix = regexp.MustCompile(`^\(\d{2,4}\)`)

// DefaultDigitalLinkResolver is the standard GS1 resolver host.
const DefaultDigitalLinkResolver = "https://id.gs1.org"

var (
	ErrInvalidIdentifier = errors.New("invalid GS1 identifier")
	ErrCheckDigit        = errors.New("GS1 Mod-10 check digit mismatch")
	ErrUnsupportedScheme = errors.New("unsupported EPC URI or Digital Link scheme")
)

// ParsedID represents a normalized GS1 / EPC identifier with both Pure Identity URN and Digital Link forms.
type ParsedID struct {
	Type          string `json:"type"` // sgtin, sscc, sgln, grai, giai, lgtin, gtin, gln
	Original      string `json:"original"`
	URN           string `json:"urn,omitempty"`
	DigitalLink   string `json:"digital_link,omitempty"`
	CompanyPrefix string `json:"company_prefix,omitempty"`
	PrimaryKey    string `json:"primary_key"` // GTIN-14, SSCC-18, GLN-13, etc.
	PrimaryAI     string `json:"primary_ai"`  // 01, 00, 414, 8003, 8004
	QualifierAI   string `json:"qualifier_ai,omitempty"`
	QualifierVal  string `json:"qualifier_val,omitempty"`
	CheckDigitOK  bool   `json:"check_digit_ok"`
	CheckDigit    string `json:"check_digit,omitempty"`
}

// IsBarcodeInput reports whether raw looks like a parenthesized or FNC1/AIM-prefixed GS1 barcode string.
func IsBarcodeInput(raw string) bool {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "urn:") {
		return false
	}
	return strings.HasPrefix(s, "]C1") || strings.HasPrefix(s, "]d2") || strings.HasPrefix(s, "]Q3") ||
		strings.Contains(s, "\x1d") || reBarcodeParenPrefix.MatchString(s)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ComputeMod10 computes the GS1 Modulo-10 check digit for a numeric body (without the check digit).
func ComputeMod10(body string) (byte, error) {
	if !isDigits(body) {
		return 0, fmt.Errorf("%w: non-digit character in %q", ErrInvalidIdentifier, body)
	}
	sum := 0
	// From right to left, weights alternate 3, 1, 3, 1...
	for i := len(body) - 1; i >= 0; i-- {
		d := int(body[i] - '0')
		posFromRight := len(body) - 1 - i
		if posFromRight%2 == 0 {
			sum += d * 3
		} else {
			sum += d
		}
	}
	cd := (10 - (sum % 10)) % 10
	return byte('0' + cd), nil
}

// ValidateMod10 verifies a complete GS1 key string (GTIN-8/12/13/14, GLN-13, SSCC-18) against GS1 Mod-10.
func ValidateMod10(full string) (bool, byte, error) {
	if len(full) < 2 || !isDigits(full) {
		return false, 0, fmt.Errorf("%w: expected numeric GS1 key, got %q", ErrInvalidIdentifier, full)
	}
	exp, err := ComputeMod10(full[:len(full)-1])
	if err != nil {
		return false, 0, err
	}
	return full[len(full)-1] == exp, exp, nil
}

// PadGTIN14 left-pads a valid GTIN-8/12/13/14 to 14 digits.
func PadGTIN14(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	switch len(raw) {
	case 8, 12, 13, 14:
	default:
		return "", fmt.Errorf("%w: GTIN length must be 8, 12, 13, or 14 (got %d)", ErrInvalidIdentifier, len(raw))
	}
	ok, exp, err := ValidateMod10(raw)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: expected check digit %c for GTIN %s", ErrCheckDigit, exp, raw)
	}
	return strings.Repeat("0", 14-len(raw)) + raw, nil
}

func gs1PercentDecode(s string) (string, error) {
	return url.PathUnescape(s)
}

func gs1PercentEncode(s string) string {
	// GS1 Digital Link path component encoding (RFC 3986 unreserved + minimal safe subset)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if isUnreserved {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SplitPrefix returns companyPrefix and rest for a numeric body given gcpLen (default 7 if out of bounds).
func SplitPrefix(body string, gcpLen int) (string, string) {
	if gcpLen < 6 || gcpLen > 12 || gcpLen >= len(body) {
		gcpLen = 7
		if gcpLen >= len(body) {
			gcpLen = len(body) - 1
		}
	}
	if gcpLen <= 0 {
		return "", body
	}
	return body[:gcpLen], body[gcpLen:]
}

// ParseIdentifier parses an EPC Pure Identity URN, GS1 Digital Link URI, or bare GS1 key (GTIN/GLN/SSCC)
// and computes its alternate representations. gcpLen is used when converting bare/Digital Link keys to URNs (0 defaults to 7).
func ParseIdentifier(raw string, gcpLen int) (ParsedID, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedID{}, fmt.Errorf("%w: empty identifier", ErrInvalidIdentifier)
	}
	if strings.HasPrefix(s, "urn:epc:") {
		return parseEPCURN(s)
	}
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		return parseDigitalLink(s, gcpLen)
	}
	if isDigits(s) {
		return parseBareNumericKey(s, gcpLen)
	}
	return ParsedID{}, fmt.Errorf("%w: unrecognized format %q", ErrUnsupportedScheme, s)
}

func parseBareNumericKey(digits string, gcpLen int) (ParsedID, error) {
	ok, exp, err := ValidateMod10(digits)
	if err != nil {
		return ParsedID{}, err
	}
	out := ParsedID{
		Original:     digits,
		PrimaryKey:   digits,
		CheckDigitOK: ok,
		CheckDigit:   string(exp),
	}
	switch len(digits) {
	case 18:
		out.Type = "sscc"
		out.PrimaryAI = "00"
		ext := digits[:1]
		body := digits[1:17]
		gcp, ser := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		out.URN = fmt.Sprintf("urn:epc:id:sscc:%s.%s%s", gcp, ext, ser)
		out.DigitalLink = fmt.Sprintf("%s/00/%s", DefaultDigitalLinkResolver, digits)
	case 13:
		out.Type = "gln"
		out.PrimaryAI = "414"
		body := digits[:12]
		gcp, loc := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		out.URN = fmt.Sprintf("urn:epc:id:sgln:%s.%s.0", gcp, loc)
		out.DigitalLink = fmt.Sprintf("%s/414/%s", DefaultDigitalLinkResolver, digits)
	case 8, 12, 14:
		gtin14 := strings.Repeat("0", 14-len(digits)) + digits
		out.Type = "gtin"
		out.PrimaryKey = gtin14
		out.PrimaryAI = "01"
		ind := gtin14[:1]
		body := gtin14[1:13]
		gcp, item := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		out.URN = fmt.Sprintf("urn:epc:idpat:sgtin:%s.%s%s.*", gcp, ind, item)
		out.DigitalLink = fmt.Sprintf("%s/01/%s", DefaultDigitalLinkResolver, gtin14)
	default:
		return ParsedID{}, fmt.Errorf("%w: unsupported numeric key length %d", ErrInvalidIdentifier, len(digits))
	}
	return out, nil
}

func parseEPCURN(raw string) (ParsedID, error) {
	parts := strings.SplitN(raw, ":", 5)
	if len(parts) < 5 {
		return ParsedID{}, fmt.Errorf("%w: malformed EPC URN %q", ErrInvalidIdentifier, raw)
	}
	kind := parts[2]   // id, class, idpat
	scheme := parts[3] // sgtin, sscc, sgln, grai, giai, lgtin
	rest := parts[4]

	out := ParsedID{
		Type:         scheme,
		Original:     raw,
		URN:          raw,
		CheckDigitOK: true,
	}

	switch scheme {
	case "sgtin":
		if kind != "id" && kind != "idpat" {
			return ParsedID{}, fmt.Errorf("%w: sgtin requires URN kind 'id' or 'idpat' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.Split(rest, ".")
		if len(fields) != 3 {
			return ParsedID{}, fmt.Errorf("%w: sgtin requires 3 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, itemRef, serEnc := fields[0], fields[1], fields[2]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 || !isDigits(itemRef) || len(gcp)+len(itemRef) != 13 || len(itemRef) < 1 {
			return ParsedID{}, fmt.Errorf("%w: sgtin prefix (6-12 digits)+itemRef must total 13 digits", ErrInvalidIdentifier)
		}
		ind := itemRef[:1]
		item := itemRef[1:]
		body := ind + gcp + item
		cd, err := ComputeMod10(body)
		if err != nil {
			return ParsedID{}, err
		}
		gtin14 := body + string(cd)
		ser, err := gs1PercentDecode(serEnc)
		if err != nil {
			return ParsedID{}, fmt.Errorf("%w: invalid sgtin serial encoding", ErrInvalidIdentifier)
		}
		if kind == "id" && ser == "" {
			return ParsedID{}, fmt.Errorf("%w: sgtin serial cannot be empty", ErrInvalidIdentifier)
		}
		out.CompanyPrefix = gcp
		out.PrimaryKey = gtin14
		out.PrimaryAI = "01"
		out.CheckDigit = string(cd)
		if kind == "idpat" || ser == "*" {
			out.DigitalLink = fmt.Sprintf("%s/01/%s", DefaultDigitalLinkResolver, gtin14)
		} else {
			out.QualifierAI = "21"
			out.QualifierVal = ser
			out.DigitalLink = fmt.Sprintf("%s/01/%s/21/%s", DefaultDigitalLinkResolver, gtin14, gs1PercentEncode(ser))
		}
		return out, nil

	case "lgtin":
		if kind != "class" {
			return ParsedID{}, fmt.Errorf("%w: lgtin requires URN kind 'class' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.Split(rest, ".")
		if len(fields) != 3 {
			return ParsedID{}, fmt.Errorf("%w: lgtin requires 3 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, itemRef, lotEnc := fields[0], fields[1], fields[2]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 || !isDigits(itemRef) || len(gcp)+len(itemRef) != 13 || len(itemRef) < 1 {
			return ParsedID{}, fmt.Errorf("%w: lgtin prefix (6-12 digits)+itemRef must total 13 digits", ErrInvalidIdentifier)
		}
		ind := itemRef[:1]
		item := itemRef[1:]
		body := ind + gcp + item
		cd, err := ComputeMod10(body)
		if err != nil {
			return ParsedID{}, err
		}
		gtin14 := body + string(cd)
		lot, err := gs1PercentDecode(lotEnc)
		if err != nil {
			return ParsedID{}, fmt.Errorf("%w: invalid lgtin lot encoding", ErrInvalidIdentifier)
		}
		if lot == "" {
			return ParsedID{}, fmt.Errorf("%w: lgtin lot cannot be empty", ErrInvalidIdentifier)
		}
		out.CompanyPrefix = gcp
		out.PrimaryKey = gtin14
		out.PrimaryAI = "01"
		out.QualifierAI = "10"
		out.QualifierVal = lot
		out.CheckDigit = string(cd)
		out.DigitalLink = fmt.Sprintf("%s/01/%s/10/%s", DefaultDigitalLinkResolver, gtin14, gs1PercentEncode(lot))
		return out, nil

	case "sscc":
		if kind != "id" && kind != "idpat" {
			return ParsedID{}, fmt.Errorf("%w: sscc requires URN kind 'id' or 'idpat' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.Split(rest, ".")
		if len(fields) != 2 {
			return ParsedID{}, fmt.Errorf("%w: sscc requires 2 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, serRef := fields[0], fields[1]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 || !isDigits(serRef) || len(gcp)+len(serRef) != 17 || len(serRef) < 1 {
			return ParsedID{}, fmt.Errorf("%w: sscc prefix (6-12 digits)+serialRef must total 17 digits", ErrInvalidIdentifier)
		}
		ext := serRef[:1]
		ser := serRef[1:]
		body := ext + gcp + ser
		cd, err := ComputeMod10(body)
		if err != nil {
			return ParsedID{}, err
		}
		sscc18 := body + string(cd)
		out.CompanyPrefix = gcp
		out.PrimaryKey = sscc18
		out.PrimaryAI = "00"
		out.CheckDigit = string(cd)
		out.DigitalLink = fmt.Sprintf("%s/00/%s", DefaultDigitalLinkResolver, sscc18)
		return out, nil

	case "sgln":
		if kind != "id" && kind != "idpat" {
			return ParsedID{}, fmt.Errorf("%w: sgln requires URN kind 'id' or 'idpat' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.Split(rest, ".")
		if len(fields) != 3 {
			return ParsedID{}, fmt.Errorf("%w: sgln requires 3 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, locRef, extEnc := fields[0], fields[1], fields[2]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 || !isDigits(locRef) || len(gcp)+len(locRef) != 12 {
			return ParsedID{}, fmt.Errorf("%w: sgln prefix (6-12 digits)+locRef must total 12 digits", ErrInvalidIdentifier)
		}
		body := gcp + locRef
		cd, err := ComputeMod10(body)
		if err != nil {
			return ParsedID{}, err
		}
		gln13 := body + string(cd)
		ext, err := gs1PercentDecode(extEnc)
		if err != nil {
			return ParsedID{}, fmt.Errorf("%w: invalid sgln extension encoding", ErrInvalidIdentifier)
		}
		out.CompanyPrefix = gcp
		out.PrimaryKey = gln13
		out.PrimaryAI = "414"
		out.CheckDigit = string(cd)
		if ext != "" && ext != "0" {
			out.QualifierAI = "254"
			out.QualifierVal = ext
			out.DigitalLink = fmt.Sprintf("%s/414/%s/254/%s", DefaultDigitalLinkResolver, gln13, gs1PercentEncode(ext))
		} else {
			out.DigitalLink = fmt.Sprintf("%s/414/%s", DefaultDigitalLinkResolver, gln13)
		}
		return out, nil

	case "grai":
		if kind != "id" && kind != "idpat" {
			return ParsedID{}, fmt.Errorf("%w: grai requires URN kind 'id' or 'idpat' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.Split(rest, ".")
		if len(fields) != 3 {
			return ParsedID{}, fmt.Errorf("%w: grai requires 3 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, assetType, serEnc := fields[0], fields[1], fields[2]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 || !isDigits(assetType) || len(gcp)+len(assetType) != 12 {
			return ParsedID{}, fmt.Errorf("%w: grai prefix (6-12 digits)+assetType must total 12 digits", ErrInvalidIdentifier)
		}
		body := gcp + assetType
		cd, err := ComputeMod10(body)
		if err != nil {
			return ParsedID{}, err
		}
		grai14 := "0" + body + string(cd)
		ser, err := gs1PercentDecode(serEnc)
		if err != nil {
			return ParsedID{}, fmt.Errorf("%w: invalid grai serial encoding", ErrInvalidIdentifier)
		}
		if kind == "id" && ser == "" {
			return ParsedID{}, fmt.Errorf("%w: grai serial cannot be empty", ErrInvalidIdentifier)
		}
		out.CompanyPrefix = gcp
		out.PrimaryKey = grai14
		out.PrimaryAI = "8003"
		out.QualifierVal = ser
		out.CheckDigit = string(cd)
		out.DigitalLink = fmt.Sprintf("%s/8003/%s%s", DefaultDigitalLinkResolver, grai14, gs1PercentEncode(ser))
		return out, nil

	case "giai":
		if kind != "id" && kind != "idpat" {
			return ParsedID{}, fmt.Errorf("%w: giai requires URN kind 'id' or 'idpat' (got %q)", ErrInvalidIdentifier, kind)
		}
		fields := strings.SplitN(rest, ".", 2)
		if len(fields) != 2 {
			return ParsedID{}, fmt.Errorf("%w: giai requires 2 dot-separated parts", ErrInvalidIdentifier)
		}
		gcp, assetEnc := fields[0], fields[1]
		if !isDigits(gcp) || len(gcp) < 6 || len(gcp) > 12 {
			return ParsedID{}, fmt.Errorf("%w: giai prefix must be 6-12 digits", ErrInvalidIdentifier)
		}
		asset, err := gs1PercentDecode(assetEnc)
		if err != nil {
			return ParsedID{}, fmt.Errorf("%w: invalid giai encoding", ErrInvalidIdentifier)
		}
		if asset == "" {
			return ParsedID{}, fmt.Errorf("%w: giai individual asset reference cannot be empty", ErrInvalidIdentifier)
		}
		out.CompanyPrefix = gcp
		out.PrimaryKey = gcp + asset
		out.PrimaryAI = "8004"
		out.DigitalLink = fmt.Sprintf("%s/8004/%s%s", DefaultDigitalLinkResolver, gcp, gs1PercentEncode(asset))
		return out, nil

	default:
		return ParsedID{}, fmt.Errorf("%w: unsupported EPC scheme %q", ErrUnsupportedScheme, scheme)
	}
}

func parseDigitalLink(raw string, gcpLen int) (ParsedID, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ParsedID{}, fmt.Errorf("%w: invalid Digital Link URL %q", ErrInvalidIdentifier, raw)
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	if len(segs) < 2 {
		return ParsedID{}, fmt.Errorf("%w: Digital Link path missing AI/value pairs", ErrInvalidIdentifier)
	}
	// Locate the first valid primary AI at any path segment index (supporting Digital Link 1.2 custom prefixes).
	primIdx := -1
	for i := 0; i+1 < len(segs); i++ {
		if segs[i] == "00" || segs[i] == "01" || segs[i] == "414" || segs[i] == "8003" || segs[i] == "8004" {
			primIdx = i
			break
		}
	}
	if primIdx < 0 {
		return ParsedID{}, fmt.Errorf("%w: unsupported primary AI %q in Digital Link", ErrUnsupportedScheme, segs[0])
	}
	pairs := make([]struct{ ai, val string }, 0, (len(segs)-primIdx)/2)
	for i := primIdx; i+1 < len(segs); i += 2 {
		val, decErr := url.PathUnescape(segs[i+1])
		if decErr != nil {
			return ParsedID{}, fmt.Errorf("%w: bad percent encoding in Digital Link", ErrInvalidIdentifier)
		}
		pairs = append(pairs, struct{ ai, val string }{segs[i], val})
	}
	// Merge query-string qualifiers (10, 21, 254) if not already provided in the path.
	if u.RawQuery != "" {
		q := u.Query()
		for _, qai := range []string{"10", "21", "254"} {
			if qv := q.Get(qai); qv != "" {
				found := false
				for _, p := range pairs {
					if p.ai == qai {
						found = true
						break
					}
				}
				if !found {
					pairs = append(pairs, struct{ ai, val string }{qai, qv})
				}
			}
		}
	}
	prim := pairs[0]

	out := ParsedID{
		Original:    raw,
		DigitalLink: raw,
		PrimaryAI:   prim.ai,
		PrimaryKey:  prim.val,
	}

	switch prim.ai {
	case "00":
		if len(prim.val) != 18 || !isDigits(prim.val) {
			return ParsedID{}, fmt.Errorf("%w: SSCC (AI 00) must be 18 digits", ErrInvalidIdentifier)
		}
		ok, exp, err := ValidateMod10(prim.val)
		if err != nil {
			return ParsedID{}, err
		}
		out.Type = "sscc"
		out.CheckDigitOK = ok
		out.CheckDigit = string(exp)
		ext := prim.val[:1]
		body := prim.val[1:17]
		gcp, ser := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		out.URN = fmt.Sprintf("urn:epc:id:sscc:%s.%s%s", gcp, ext, ser)
		return out, nil

	case "01":
		if !isDigits(prim.val) || (len(prim.val) != 8 && len(prim.val) != 12 && len(prim.val) != 13 && len(prim.val) != 14) {
			return ParsedID{}, fmt.Errorf("%w: GTIN (AI 01) must be 8/12/13/14 digits", ErrInvalidIdentifier)
		}
		ok, exp, err := ValidateMod10(prim.val)
		if err != nil {
			return ParsedID{}, err
		}
		gtin14 := strings.Repeat("0", 14-len(prim.val)) + prim.val
		out.PrimaryKey = gtin14
		out.CheckDigitOK = ok
		out.CheckDigit = string(exp)
		ind := gtin14[:1]
		body := gtin14[1:13]
		gcp, item := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		var serial, lot string
		for _, p := range pairs {
			if p.ai == "21" {
				serial = p.val
				out.QualifierAI = "21"
				out.QualifierVal = p.val
			} else if p.ai == "10" && serial == "" {
				lot = p.val
				out.QualifierAI = "10"
				out.QualifierVal = p.val
			}
		}
		if serial != "" {
			out.Type = "sgtin"
			out.URN = fmt.Sprintf("urn:epc:id:sgtin:%s.%s%s.%s", gcp, ind, item, gs1PercentEncode(serial))
		} else if lot != "" {
			out.Type = "lgtin"
			out.URN = fmt.Sprintf("urn:epc:class:lgtin:%s.%s%s.%s", gcp, ind, item, gs1PercentEncode(lot))
		} else {
			out.Type = "gtin"
			out.URN = fmt.Sprintf("urn:epc:idpat:sgtin:%s.%s%s.*", gcp, ind, item)
		}
		return out, nil

	case "414":
		if len(prim.val) != 13 || !isDigits(prim.val) {
			return ParsedID{}, fmt.Errorf("%w: GLN (AI 414) must be 13 digits", ErrInvalidIdentifier)
		}
		ok, exp, err := ValidateMod10(prim.val)
		if err != nil {
			return ParsedID{}, err
		}
		out.Type = "sgln"
		out.CheckDigitOK = ok
		out.CheckDigit = string(exp)
		body := prim.val[:12]
		gcp, loc := SplitPrefix(body, gcpLen)
		out.CompanyPrefix = gcp
		ext := "0"
		for _, p := range pairs {
			if p.ai == "254" && p.val != "" {
				ext = p.val
				out.QualifierAI = "254"
				out.QualifierVal = p.val
			}
		}
		out.URN = fmt.Sprintf("urn:epc:id:sgln:%s.%s.%s", gcp, loc, gs1PercentEncode(ext))
		return out, nil

	case "8003":
		if len(prim.val) < 14 || !isDigits(prim.val[:14]) {
			return ParsedID{}, fmt.Errorf("%w: GRAI (AI 8003) must start with 14 digits", ErrInvalidIdentifier)
		}
		ok, exp, err := ValidateMod10(prim.val[1:14])
		if err != nil {
			return ParsedID{}, err
		}
		out.Type = "grai"
		out.CheckDigitOK = ok
		out.CheckDigit = string(exp)
		gcp, assetType := SplitPrefix(prim.val[1:13], gcpLen)
		out.CompanyPrefix = gcp
		ser := prim.val[14:]
		out.QualifierVal = ser
		out.URN = fmt.Sprintf("urn:epc:id:grai:%s.%s.%s", gcp, assetType, gs1PercentEncode(ser))
		return out, nil

	case "8004":
		if len(prim.val) < 6 || !isDigits(prim.val[:6]) {
			return ParsedID{}, fmt.Errorf("%w: GIAI (AI 8004) must begin with at least 6 numeric digits", ErrInvalidIdentifier)
		}
		out.Type = "giai"
		out.CheckDigitOK = true
		gcp, asset := SplitPrefix(prim.val, gcpLen)
		out.CompanyPrefix = gcp
		out.URN = fmt.Sprintf("urn:epc:id:giai:%s.%s", gcp, gs1PercentEncode(asset))
		return out, nil

	default:
		return ParsedID{}, fmt.Errorf("%w: unsupported primary AI %q in Digital Link", ErrUnsupportedScheme, prim.ai)
	}
}

// ExtractGTIN14FromEPC extracts a 14-digit GTIN from an SGTIN/LGTIN URN or Digital Link, returning "" if not applicable.
func ExtractGTIN14FromEPC(raw string) string {
	id, err := ParseIdentifier(raw, 7)
	if err != nil {
		return ""
	}
	if id.PrimaryAI == "01" {
		return id.PrimaryKey
	}
	return ""
}

// ParseGS1Date validates a 6-digit YYMMDD GS1 date (supporting DD=00 for last day of month)
// using the GS1 General Specifications §7.12 sliding 50-year window relative to the current UTC year.
func ParseGS1Date(yymmdd string) (string, error) {
	return parseGS1DateAt(yymmdd, time.Now().UTC().Year())
}

func parseGS1DateAt(yymmdd string, refYear int) (string, error) {
	if len(yymmdd) != 6 || !isDigits(yymmdd) {
		return "", fmt.Errorf("invalid GS1 date %q: expected 6 digits YYMMDD", yymmdd)
	}
	yy, _ := strconv.Atoi(yymmdd[0:2])
	mm, _ := strconv.Atoi(yymmdd[2:4])
	dd, _ := strconv.Atoi(yymmdd[4:6])
	if mm < 1 || mm > 12 {
		return "", fmt.Errorf("invalid GS1 date month %02d in %q", mm, yymmdd)
	}
	curCentury := (refYear / 100) * 100
	year := curCentury + yy
	diff := year - refYear
	if diff >= 51 {
		year -= 100
	} else if diff < -49 {
		year += 100
	}
	lastDay := daysInMonth(year, mm)
	if dd == 0 {
		dd = lastDay
	} else if dd < 1 || dd > lastDay {
		return "", fmt.Errorf("invalid GS1 date day %02d for %04d-%02d", dd, year, mm)
	}
	return fmt.Sprintf("%04d-%02d-%02d", year, mm, dd), nil
}

func daysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || year%400 == 0 {
			return 29
		}
		return 28
	default:
		return 31
	}
}
