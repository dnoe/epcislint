package epcis

import (
	"fmt"
	"strconv"
	"strings"
)

// ExactDecimal represents a base-10 number as scaled int64 (value = Value * 10^(-Scale)) with zero floats.
type ExactDecimal struct {
	Value int64  `json:"value"`
	Scale int    `json:"scale"`
	Raw   string `json:"raw"`
}

// ParseExactDecimal parses a decimal string (e.g. "12.500", "24", "-3.25", "1e3", "1.5e2") into exact int64 scaled form.
func ParseExactDecimal(s string) (ExactDecimal, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return ExactDecimal{}, fmt.Errorf("empty decimal")
	}
	neg := false
	body := raw
	if body[0] == '-' {
		neg = true
		body = body[1:]
	} else if body[0] == '+' {
		body = body[1:]
	}
	if body == "" {
		return ExactDecimal{}, fmt.Errorf("invalid decimal %q", raw)
	}

	exp := 0
	if eIdx := strings.IndexAny(body, "eE"); eIdx >= 0 {
		expStr := body[eIdx+1:]
		body = body[:eIdx]
		if expStr == "" || body == "" {
			return ExactDecimal{}, fmt.Errorf("invalid decimal exponent in %q", raw)
		}
		eVal, err := strconv.Atoi(expStr)
		if err != nil || eVal < -100 || eVal > 100 {
			return ExactDecimal{}, fmt.Errorf("invalid decimal exponent in %q", raw)
		}
		exp = eVal
	}

	parts := strings.Split(body, ".")
	if len(parts) > 2 {
		return ExactDecimal{}, fmt.Errorf("invalid decimal %q", raw)
	}
	intPart := parts[0]
	fracPart := ""
	if len(parts) == 2 {
		fracPart = parts[1]
	}
	if intPart == "" && fracPart == "" {
		return ExactDecimal{}, fmt.Errorf("invalid decimal %q", raw)
	}
	for _, p := range []string{intPart, fracPart} {
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return ExactDecimal{}, fmt.Errorf("non-digit in decimal %q", raw)
			}
		}
	}

	scale := len(fracPart) - exp
	combined := strings.TrimLeft(intPart+fracPart, "0")
	if combined == "" {
		return ExactDecimal{Value: 0, Scale: 0, Raw: raw}, nil
	}
	for scale > 0 && strings.HasSuffix(combined, "0") {
		combined = combined[:len(combined)-1]
		scale--
	}
	if scale < 0 {
		zeros := -scale
		if len(combined)+zeros > 19 {
			return ExactDecimal{}, fmt.Errorf("decimal overflow in %q", raw)
		}
		combined += strings.Repeat("0", zeros)
		scale = 0
	}
	if scale > 9 {
		return ExactDecimal{}, fmt.Errorf("decimal scale exceeds 9 digits in %q", raw)
	}
	val, err := strconv.ParseInt(combined, 10, 64)
	if err != nil {
		return ExactDecimal{}, fmt.Errorf("decimal overflow in %q: %w", raw, err)
	}
	if neg {
		val = -val
	}
	return ExactDecimal{Value: val, Scale: scale, Raw: raw}, nil
}

// String renders ExactDecimal deterministically without floating-point formatting.
func (d ExactDecimal) String() string {
	if d.Raw != "" {
		return d.Raw
	}
	if d.Scale <= 0 {
		return strconv.FormatInt(d.Value, 10)
	}
	neg := d.Value < 0
	v := d.Value
	if neg {
		v = -v
	}
	div := int64(1)
	for i := 0; i < d.Scale; i++ {
		div *= 10
	}
	whole := v / div
	frac := v % div
	if neg {
		return fmt.Sprintf("-%d.%0*d", whole, d.Scale, frac)
	}
	return fmt.Sprintf("%d.%0*d", whole, d.Scale, frac)
}
