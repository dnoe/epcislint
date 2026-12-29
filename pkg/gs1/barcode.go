package gs1

import (
	"fmt"
	"strconv"
	"strings"
)

// AIElement is a single decoded GS1 Application Identifier element from a GS1-128 or DataMatrix barcode.
type AIElement struct {
	AI           string `json:"ai"`
	Label        string `json:"label"`
	RawValue     string `json:"raw_value"`
	DisplayValue string `json:"display_value"`
	CheckDigitOK *bool  `json:"check_digit_ok,omitempty"`
	ScaledInt    *int64 `json:"scaled_int,omitempty"`
	Scale        int    `json:"scale,omitempty"`
	Unit         string `json:"unit,omitempty"`
}

// BarcodeResult holds all parsed AI elements, synthesized Digital Link URI, and validation findings.
type BarcodeResult struct {
	Original    string      `json:"original"`
	Symbology   string      `json:"symbology,omitempty"`
	Elements    []AIElement `json:"elements"`
	DigitalLink string      `json:"digital_link,omitempty"`
	Valid       bool        `json:"valid"`
	Errors      []string    `json:"errors,omitempty"`
}

type aiSpec struct {
	label string
	fixed int // 0 means variable-length terminated by FNC1 (\x1d) or end-of-string
}

var knownAIs = map[string]aiSpec{
	"00":  {"SSCC (Serial Shipping Container Code)", 18},
	"01":  {"GTIN (Global Trade Item Number)", 14},
	"02":  {"CONTENT (Contained GTIN)", 14},
	"10":  {"BATCH/LOT", 0},
	"11":  {"PROD DATE (YYMMDD)", 6},
	"13":  {"PACK DATE (YYMMDD)", 6},
	"15":  {"BEST BEFORE (YYMMDD)", 6},
	"17":  {"USE BY / EXPIRY (YYMMDD)", 6},
	"20":  {"VARIANT", 2},
	"21":  {"SERIAL", 0},
	"30":  {"VAR. COUNT", 0},
	"37":  {"COUNT", 0},
	"240": {"ADDITIONAL ID", 0},
	"241": {"CUST. PART NO.", 0},
	"254": {"GLN EXTENSION", 0},
	"400": {"ORDER NUMBER", 0},
	"410": {"SHIP TO LOC (GLN)", 13},
	"411": {"BILL TO (GLN)", 13},
	"412": {"PURCHASE FROM (GLN)", 13},
	"414": {"LOC No (GLN)", 13},
	"415": {"PAY TO (GLN)", 13},
	"416": {"PROD/SERV LOC (GLN)", 13},
	"417": {"PARTY GLN", 13},
	"420": {"SHIP TO POST", 0},
	"421": {"SHIP TO POST (ISO)", 0},
	"422": {"ORIGIN (ISO)", 3},
}

func lookupAI(code string) (aiSpec, bool) {
	if s, ok := knownAIs[code]; ok {
		return s, true
	}
	if len(code) == 4 && (strings.HasPrefix(code, "310") || strings.HasPrefix(code, "320")) && code[3] >= '0' && code[3] <= '5' {
		lbl := "NET WEIGHT (kg)"
		if strings.HasPrefix(code, "320") {
			lbl = "NET WEIGHT (lb)"
		}
		return aiSpec{label: lbl, fixed: 6}, true
	}
	return aiSpec{}, false
}

// ParseBarcode decodes either human-readable parenthesized GS1 strings like
// "(01)00300012345675(21)SN123(17)280630(10)LOT1" or raw FNC1-delimited strings
// (with optional AIM symbology prefix "]C1" or "]d2" and ASCII GS 0x1D separators).
func ParseBarcode(raw string) BarcodeResult {
	res := BarcodeResult{Original: raw, Valid: true}
	s := strings.TrimSpace(raw)
	if s == "" {
		res.Valid = false
		res.Errors = append(res.Errors, "barcode string is empty")
		return res
	}
	if strings.HasPrefix(s, "]C1") {
		res.Symbology = "GS1-128"
		s = s[3:]
	} else if strings.HasPrefix(s, "]d2") {
		res.Symbology = "GS1 DataMatrix"
		s = s[3:]
	} else if strings.HasPrefix(s, "]Q3") {
		res.Symbology = "GS1 QR Code"
		s = s[3:]
	}

	if strings.HasPrefix(s, "(") {
		parseParenthesizedBarcode(s, &res)
	} else {
		parseFNC1Barcode(s, &res)
	}

	// Build Digital Link URI if primary key is present and passed Mod-10 check digit validation.
	var primaryAI, primaryVal, lot, serial, exp, glnExt string
	primaryValid := false
	for _, el := range res.Elements {
		switch el.AI {
		case "00", "01", "414":
			if primaryAI == "" {
				primaryAI = el.AI
				primaryVal = el.RawValue
				primaryValid = el.CheckDigitOK != nil && *el.CheckDigitOK
			}
		case "10":
			lot = el.RawValue
		case "21":
			serial = el.RawValue
		case "17":
			exp = el.RawValue
		case "254":
			glnExt = el.RawValue
		}
	}
	if primaryAI != "" && primaryValid {
		var b strings.Builder
		b.WriteString(DefaultDigitalLinkResolver)
		b.WriteByte('/')
		b.WriteString(primaryAI)
		b.WriteByte('/')
		b.WriteString(gs1PercentEncode(primaryVal))
		if primaryAI == "01" {
			if lot != "" {
				b.WriteString("/10/")
				b.WriteString(gs1PercentEncode(lot))
			}
			if serial != "" {
				b.WriteString("/21/")
				b.WriteString(gs1PercentEncode(serial))
			}
		} else if primaryAI == "414" && glnExt != "" {
			b.WriteString("/254/")
			b.WriteString(gs1PercentEncode(glnExt))
		}
		if exp != "" {
			b.WriteString("?17=")
			b.WriteString(urlEscapeQuery(exp))
		}
		res.DigitalLink = b.String()
	}
	return res
}

func urlEscapeQuery(s string) string {
	return gs1PercentEncode(s)
}

func parseParenthesizedBarcode(s string, res *BarcodeResult) {
	i := 0
	for i < len(s) {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\x1d' {
			i++
			continue
		}
		if s[i] != '(' {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("expected '(' at byte %d", i))
			return
		}
		end := strings.IndexByte(s[i+1:], ')')
		if end < 0 {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("unterminated AI '(' at byte %d", i))
			return
		}
		ai := s[i+1 : i+1+end]
		i = i + 1 + end + 1
		nextOpen := strings.IndexByte(s[i:], '(')
		var val string
		if nextOpen < 0 {
			val = s[i:]
			i = len(s)
		} else {
			val = s[i : i+nextOpen]
			i += nextOpen
		}
		val = strings.TrimRight(val, " \t\x1d")
		appendAIElement(ai, val, res)
	}
}

func parseFNC1Barcode(s string, res *BarcodeResult) {
	i := 0
	for i < len(s) {
		if s[i] == '\x1d' {
			i++
			continue
		}
		var ai string
		var spec aiSpec
		matched := false
		for _, n := range []int{2, 3, 4} {
			if i+n <= len(s) {
				cand := s[i : i+n]
				if sp, ok := lookupAI(cand); ok {
					ai = cand
					spec = sp
					i += n
					matched = true
					break
				}
			}
		}
		if !matched {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("unknown GS1 AI at offset %d (%q)", i, s[i:min(len(s), i+4)]))
			return
		}
		var val string
		if spec.fixed > 0 {
			if i+spec.fixed > len(s) {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("AI (%s) requires %d chars, got %d", ai, spec.fixed, len(s)-i))
				return
			}
			val = s[i : i+spec.fixed]
			i += spec.fixed
		} else {
			gsIdx := strings.IndexByte(s[i:], '\x1d')
			if gsIdx < 0 {
				val = s[i:]
				i = len(s)
			} else {
				val = s[i : i+gsIdx]
				i += gsIdx + 1
			}
		}
		appendAIElement(ai, val, res)
	}
}

func appendAIElement(ai, val string, res *BarcodeResult) {
	spec, ok := lookupAI(ai)
	label := "UNKNOWN AI"
	if ok {
		label = spec.label
	}
	el := AIElement{
		AI:           ai,
		Label:        label,
		RawValue:     val,
		DisplayValue: val,
	}
	if ok && spec.fixed > 0 && len(val) != spec.fixed {
		res.Valid = false
		res.Errors = append(res.Errors, fmt.Sprintf("AI (%s) %s must be %d characters (got %d)", ai, spec.label, spec.fixed, len(val)))
	}

	switch ai {
	case "00", "01", "02", "410", "411", "412", "414", "415", "416", "417":
		cdOK, exp, err := ValidateMod10(val)
		if err != nil {
			f := false
			el.CheckDigitOK = &f
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("AI (%s): %v", ai, err))
		} else {
			el.CheckDigitOK = &cdOK
			if !cdOK {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("AI (%s) check digit mismatch: expected %c, got %c", ai, exp, val[len(val)-1]))
			}
		}
	case "11", "13", "15", "17":
		iso, err := ParseGS1Date(val)
		if err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("AI (%s): %v", ai, err))
		} else {
			el.DisplayValue = iso
		}
	case "10", "21":
		if len(val) < 1 || len(val) > 20 {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("AI (%s) %s length must be 1-20 characters (got %d)", ai, spec.label, len(val)))
		}
	default:
		if len(ai) == 4 && (strings.HasPrefix(ai, "310") || strings.HasPrefix(ai, "320")) {
			if len(val) != 6 || !isDigits(val) {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("AI (%s) %s must be 6 numeric digits (got %q)", ai, spec.label, val))
			} else {
				scale := int(ai[3] - '0')
				n, err := strconv.ParseInt(val, 10, 64)
				if err == nil {
					el.ScaledInt = &n
					el.Scale = scale
					if strings.HasPrefix(ai, "310") {
						el.Unit = "kg"
					} else {
						el.Unit = "lb"
					}
					el.DisplayValue = formatScaledInt(n, scale) + " " + el.Unit
				}
			}
		}
	}
	res.Elements = append(res.Elements, el)
}

func formatScaledInt(n int64, scale int) string {
	if scale <= 0 {
		return strconv.FormatInt(n, 10)
	}
	div := int64(1)
	for i := 0; i < scale; i++ {
		div *= 10
	}
	whole := n / div
	frac := n % div
	if frac < 0 {
		frac = -frac
	}
	return fmt.Sprintf("%d.%0*d", whole, scale, frac)
}
