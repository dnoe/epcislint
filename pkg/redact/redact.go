package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/dnoe/epcislint/pkg/gs1"
)

// Result summarizes deterministic checksum-preserving redaction.
type Result struct {
	Redacted string `json:"redacted"`
	Count    int    `json:"count"`
}

var (
	reSGTIN    = regexp.MustCompile(`urn:epc:id:sgtin:(\d{6,12})\.(\d{1,7})\.([A-Za-z0-9%._-]+)`)
	reSSCC     = regexp.MustCompile(`urn:epc:id:sscc:(\d{6,12})\.(\d{5,11})`)
	reSGLN     = regexp.MustCompile(`urn:epc:id:sgln:(\d{6,12})\.(\d{1,6})\.([A-Za-z0-9%._-]+)`)
	reLGTIN    = regexp.MustCompile(`urn:epc:class:lgtin:(\d{6,12})\.(\d{1,7})\.([A-Za-z0-9%._-]+)`)
	reDL       = regexp.MustCompile(`https?://[^\s"'<>]+/(?:01/\d{14}|00/\d{18}|414/\d{13})[^\s"'<>]*`)
	reSBDHId   = regexp.MustCompile(`(<(?:sbdh:)?Identifier\b[^>]*>)([^<]+)(</(?:sbdh:)?Identifier>)`)
	rePartyJ   = regexp.MustCompile(`("(?:sender|receiver)"\s*:\s*")(\d{13})(")`)
	reLot      = regexp.MustCompile(`(<(?:cbvmda:)?lotNumber>)([^<]+)(</(?:cbvmda:)?lotNumber>)`)
	reLotJ     = regexp.MustCompile(`("(?:cbvmda:)?lotNumber"\s*:\s*")([^"]+)(")`)
	reTx       = regexp.MustCompile(`(<bizTransaction[^>]*>)([^<]+)(</bizTransaction>)`)
	reTxJ      = regexp.MustCompile(`("bizTransaction"\s*:\s*")([^"]+)(")`)
	reAttrXML  = regexp.MustCompile(`(<attribute\b[^>]*>)([^<]+)(</attribute>)`)
	reAttrJSON = regexp.MustCompile(`("attribute"\s*:\s*")([^"]+)(")`)
)

func redactGLN13(val string) string {
	body := detDigits("gln:"+val[:12], 12)
	cd, _ := gs1.ComputeMod10(body)
	return body + string(cd)
}

func redactDigitalLink(raw string, count *int) string {
	pathPart := raw
	queryPart := ""
	if qIdx := strings.IndexByte(raw, '?'); qIdx >= 0 {
		pathPart = raw[:qIdx]
		queryPart = raw[qIdx+1:]
	}
	schemeEnd := strings.Index(pathPart, "://")
	if schemeEnd < 0 {
		return raw
	}
	restStart := strings.IndexByte(pathPart[schemeEnd+3:], '/')
	if restStart < 0 {
		return raw
	}
	split := schemeEnd + 3 + restStart
	prefix := pathPart[:split]
	segs := strings.Split(strings.TrimPrefix(pathPart[split:], "/"), "/")
	changed := false
	for i := 0; i+1 < len(segs); i += 2 {
		ai := segs[i]
		val := segs[i+1]
		switch ai {
		case "01":
			if len(val) == 14 {
				body := val[:1] + detDigits("gtin:"+val[1:13], 12)
				cd, _ := gs1.ComputeMod10(body)
				segs[i+1] = body + string(cd)
				changed = true
			}
		case "00":
			if len(val) == 18 {
				body := val[:1] + detDigits("sscc:"+val[1:17], 16)
				cd, _ := gs1.ComputeMod10(body)
				segs[i+1] = body + string(cd)
				changed = true
			}
		case "414":
			if len(val) == 13 {
				segs[i+1] = redactGLN13(val)
				changed = true
			}
		case "10":
			segs[i+1] = detTag("lot:"+val, "LOT")
			changed = true
		case "21":
			segs[i+1] = detTag("ser:"+val, "SN")
			changed = true
		case "254":
			if val != "" && val != "0" {
				segs[i+1] = detTag("ext:"+val, "EXT")
				changed = true
			}
		}
	}
	out := prefix + "/" + strings.Join(segs, "/")
	if queryPart != "" {
		frag := ""
		if fIdx := strings.IndexByte(queryPart, '#'); fIdx >= 0 {
			frag = queryPart[fIdx:]
			queryPart = queryPart[:fIdx]
		}
		pairs := strings.Split(queryPart, "&")
		for i, kv := range pairs {
			prefixAmp := ""
			bodyKV := kv
			if strings.HasPrefix(bodyKV, "amp;") {
				prefixAmp = "amp;"
				bodyKV = strings.TrimPrefix(bodyKV, "amp;")
			}
			k, v, ok := strings.Cut(bodyKV, "=")
			if !ok {
				continue
			}
			switch k {
			case "10":
				pairs[i] = prefixAmp + k + "=" + detTag("lot:"+v, "LOT")
				changed = true
			case "21":
				pairs[i] = prefixAmp + k + "=" + detTag("ser:"+v, "SN")
				changed = true
			case "254":
				if v != "" && v != "0" {
					pairs[i] = prefixAmp + k + "=" + detTag("ext:"+v, "EXT")
					changed = true
				}
			}
		}
		out += "?" + strings.Join(pairs, "&") + frag
	}
	if changed {
		*count++
	}
	return out
}

func detDigits(seed string, n int) string {
	sum := sha256.Sum256([]byte("epcislint-redact-v1:" + seed))
	var b strings.Builder
	b.Grow(n)
	for i := 0; i < n; i++ {
		b.WriteByte('0' + (sum[i%len(sum)] % 10))
	}
	return b.String()
}

func detTag(seed, prefix string) string {
	sum := sha256.Sum256([]byte("epcislint-redact-v1:" + seed))
	return prefix + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

// Redact deterministically replaces SGTIN/SSCC/SGLN/LGTIN identifiers, GS1 Digital Links, lot numbers,
// PO/invoice transaction IDs, and party names while preserving GS1 digit lengths and Mod-10 check digits.
func Redact(raw string) Result {
	count := 0
	s := reSGTIN.ReplaceAllStringFunc(raw, func(m string) string {
		count++
		sub := reSGTIN.FindStringSubmatch(m)
		gcp := detDigits("gcp:"+sub[1], len(sub[1]))
		item := sub[2][:1] + detDigits("item:"+sub[2][1:], len(sub[2])-1)
		return "urn:epc:id:sgtin:" + gcp + "." + item + "." + detTag("ser:"+sub[3], "SN")
	})
	s = reSSCC.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSSCC.FindStringSubmatch(m)
		gcp := detDigits("gcp:"+sub[1], len(sub[1]))
		ser := sub[2][:1] + detDigits("sscc:"+sub[2][1:], len(sub[2])-1)
		return "urn:epc:id:sscc:" + gcp + "." + ser
	})
	s = reSGLN.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSGLN.FindStringSubmatch(m)
		gcp := detDigits("gcp:"+sub[1], len(sub[1]))
		loc := detDigits("loc:"+sub[2], len(sub[2]))
		ext := sub[3]
		if ext != "0" {
			ext = detTag("ext:"+ext, "EXT")
		}
		return "urn:epc:id:sgln:" + gcp + "." + loc + "." + ext
	})
	s = reLGTIN.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLGTIN.FindStringSubmatch(m)
		gcp := detDigits("gcp:"+sub[1], len(sub[1]))
		item := sub[2][:1] + detDigits("item:"+sub[2][1:], len(sub[2])-1)
		return "urn:epc:class:lgtin:" + gcp + "." + item + "." + detTag("lot:"+sub[3], "LOT")
	})
	s = reDL.ReplaceAllStringFunc(s, func(m string) string {
		return redactDigitalLink(m, &count)
	})
	s = reSBDHId.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSBDHId.FindStringSubmatch(m)
		val := strings.TrimSpace(sub[2])
		if len(val) == 13 && isAllDigits(val) {
			return sub[1] + redactGLN13(val) + sub[3]
		}
		return sub[1] + detTag("partyid:"+val, "ID-") + sub[3]
	})
	s = rePartyJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := rePartyJ.FindStringSubmatch(m)
		return sub[1] + redactGLN13(sub[2]) + sub[3]
	})
	s = reLot.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLot.FindStringSubmatch(m)
		return sub[1] + detTag("lot:"+sub[2], "LOT") + sub[3]
	})
	s = reLotJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLotJ.FindStringSubmatch(m)
		return sub[1] + detTag("lot:"+sub[2], "LOT") + sub[3]
	})
	s = reTx.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTx.FindStringSubmatch(m)
		return sub[1] + detTag("tx:"+sub[2], "TX") + sub[3]
	})
	s = reTxJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTxJ.FindStringSubmatch(m)
		return sub[1] + detTag("tx:"+sub[2], "TX") + sub[3]
	})
	s = reAttrXML.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reAttrXML.FindStringSubmatch(m)
		return sub[1] + detTag("party:"+sub[2], "PARTY-") + sub[3]
	})
	s = reAttrJSON.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reAttrJSON.FindStringSubmatch(m)
		return sub[1] + detTag("party:"+sub[2], "PARTY-") + sub[3]
	})
	return Result{Redacted: s, Count: count}
}

func isAllDigits(s string) bool {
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
