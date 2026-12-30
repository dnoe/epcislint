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
	reSGTIN     = regexp.MustCompile(`urn:epc:(id|idpat):sgtin:(\d{6,12})\.(\d{1,7})\.(\*|[A-Za-z0-9%._-]+)`)
	reSSCC      = regexp.MustCompile(`urn:epc:(id|idpat):sscc:(\d{6,12})\.(\d{5,11})`)
	reSGLN      = regexp.MustCompile(`urn:epc:(id|idpat):sgln:(\d{6,12})\.(\d{1,6})\.([A-Za-z0-9%._-]+)`)
	reLGTIN     = regexp.MustCompile(`urn:epc:class:lgtin:(\d{6,12})\.(\d{1,7})\.([A-Za-z0-9%._-]+)`)
	reGRAI      = regexp.MustCompile(`urn:epc:(id|idpat):grai:(\d{6,12})\.(\d{1,6})\.([A-Za-z0-9%._-]+)`)
	reGIAI      = regexp.MustCompile(`urn:epc:(id|idpat):giai:(\d{6,12})\.([A-Za-z0-9%._-]+)`)
	reDL        = regexp.MustCompile(`https?://[^\s"'<>]+/(?:01/\d{8,14}|00/\d{18}|414/\d{13}|8003/\d{14}[^\s"'<>]*|8004/[A-Za-z0-9%._-]{6,})[^\s"'<>]*`)
	reSBDHId    = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?Identifier\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?Identifier>)`)
	rePartyJ    = regexp.MustCompile(`("(?:sender|receiver)"\s*:\s*")(\d{13})(")`)
	reLot       = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?lotNumber\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?lotNumber>)`)
	reLotJ      = regexp.MustCompile(`("(?:[A-Za-z_][\w.-]*:)?lotNumber"\s*:\s*")([^"]+)(")`)
	reExp       = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?(?:itemExpirationDate|expirationDate)\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?(?:itemExpirationDate|expirationDate)>)`)
	reExpJ      = regexp.MustCompile(`("(?:[A-Za-z_][\w.-]*:)?(?:itemExpirationDate|expirationDate)"\s*:\s*")([^"]+)(")`)
	reTx        = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?bizTransaction\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?bizTransaction>)`)
	reTxJ       = regexp.MustCompile(`("bizTransaction"\s*:\s*")([^"]+)(")`)
	reInstID    = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?InstanceIdentifier\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?InstanceIdentifier>)`)
	reInstIDJ   = regexp.MustCompile(`("instanceIdentifier"\s*:\s*")([^"]+)(")`)
	reEventID   = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?eventID\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?eventID>)`)
	reEventIDJ  = regexp.MustCompile(`("eventID"\s*:\s*")([^"]+)(")`)
	reTransID   = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?transformationID\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?transformationID>)`)
	reTransIDJ  = regexp.MustCompile(`("transformationID"\s*:\s*")([^"]+)(")`)
	reAttrXML   = regexp.MustCompile(`(<(?:[A-Za-z_][\w.-]*:)?attribute\b[^>]*>)([^<]+)(</(?:[A-Za-z_][\w.-]*:)?attribute>)`)
	reAttrJSON  = regexp.MustCompile(`("attribute"\s*:\s*")([^"]+)(")`)
	reBareGLN13 = regexp.MustCompile(`\b(\d{13})\b`)
)

func saltPrefix(salt string) string {
	if salt == "" {
		return "epcislint-redact-v1:"
	}
	return "epcislint-redact-v1:" + salt + ":"
}

func detDigits(salt, seed string, n int) string {
	sum := sha256.Sum256([]byte(saltPrefix(salt) + seed))
	var b strings.Builder
	b.Grow(n)
	for i := 0; i < n; i++ {
		b.WriteByte('0' + (sum[i%len(sum)] % 10))
	}
	return b.String()
}

func detTag(salt, seed, prefix string) string {
	sum := sha256.Sum256([]byte(saltPrefix(salt) + seed))
	return prefix + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

func redactGTIN14(salt, gtin14 string) string {
	if len(gtin14) < 13 {
		return detDigits(salt, "gtin:"+gtin14, len(gtin14))
	}
	body := gtin14[:1] + detDigits(salt, "gtin:"+gtin14[1:13], 12)
	cd, _ := gs1.ComputeMod10(body)
	return body + string(cd)
}

func redactSSCC18(salt, sscc18 string) string {
	if len(sscc18) < 17 {
		return detDigits(salt, "sscc:"+sscc18, len(sscc18))
	}
	body := sscc18[:1] + detDigits(salt, "sscc:"+sscc18[1:17], 16)
	cd, _ := gs1.ComputeMod10(body)
	return body + string(cd)
}

func redactGLN13(salt, val string) string {
	if len(val) < 12 {
		return detDigits(salt, "gln:"+val, len(val))
	}
	body := detDigits(salt, "gln:"+val[:12], 12)
	cd, _ := gs1.ComputeMod10(body)
	return body + string(cd)
}

func redactDigitalLink(raw, salt string, count *int, emittedGLNs map[string]bool) string {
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
	hostPart := strings.ToLower(pathPart[:split])
	origSegs := strings.Split(strings.TrimPrefix(pathPart[split:], "/"), "/")

	// Locate the first valid primary AI at any segment index (supports custom path prefixes).
	primIdx := -1
	for i := 0; i+1 < len(origSegs); i++ {
		ai := origSegs[i]
		val := origSegs[i+1]
		if (ai == "01" && (len(val) == 8 || len(val) == 12 || len(val) == 13 || len(val) == 14) && isAllDigits(val)) ||
			(ai == "00" && len(val) == 18 && isAllDigits(val)) ||
			(ai == "414" && len(val) == 13 && isAllDigits(val)) ||
			(ai == "8003" && len(val) >= 14 && isAllDigits(val[:14])) ||
			(ai == "8004" && len(val) >= 6 && isAllDigits(val[:6])) {
			primIdx = i
			break
		}
	}
	if primIdx < 0 {
		return raw
	}

	segs := origSegs[primIdx:]
	localChanges := 0
	for i := 0; i+1 < len(segs); i += 2 {
		ai := segs[i]
		val := segs[i+1]
		switch ai {
		case "01":
			if isAllDigits(val) && (len(val) == 8 || len(val) == 12 || len(val) == 13 || len(val) == 14) {
				gtin14 := strings.Repeat("0", 14-len(val)) + val
				segs[i+1] = redactGTIN14(salt, gtin14)
				localChanges++
			}
		case "00":
			if len(val) == 18 && isAllDigits(val) {
				segs[i+1] = redactSSCC18(salt, val)
				localChanges++
			}
		case "414":
			if len(val) == 13 && isAllDigits(val) {
				r := redactGLN13(salt, val)
				segs[i+1] = r
				emittedGLNs[r] = true
				localChanges++
			}
		case "8003":
			if len(val) >= 14 && isAllDigits(val[:14]) {
				body := detDigits(salt, "grai:"+val[1:13], 12)
				cd, _ := gs1.ComputeMod10(body)
				ser := val[14:]
				if ser != "" {
					ser = detTag(salt, "ser:"+ser, "SN")
				}
				segs[i+1] = "0" + body + string(cd) + ser
				localChanges++
			}
		case "8004":
			if len(val) >= 6 && isAllDigits(val[:6]) {
				segs[i+1] = detDigits(salt, "giai:"+val[:6], 6) + detTag(salt, "asset:"+val[6:], "AST")
				localChanges++
			}
		case "10":
			segs[i+1] = detTag(salt, "lot:"+val, "LOT")
			localChanges++
		case "21":
			segs[i+1] = detTag(salt, "ser:"+val, "SN")
			localChanges++
		case "254":
			if val != "" && val != "0" {
				segs[i+1] = detTag(salt, "ext:"+val, "EXT")
				localChanges++
			}
		}
	}

	// Rewrite custom resolver hostnames (and drop custom path prefix) to canonical https://id.gs1.org.
	prefix := hostPart
	if hostPart != gs1.DefaultDigitalLinkResolver || primIdx > 0 {
		prefix = gs1.DefaultDigitalLinkResolver
		localChanges++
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
				pairs[i] = prefixAmp + k + "=" + detTag(salt, "lot:"+v, "LOT")
				localChanges++
			case "21":
				pairs[i] = prefixAmp + k + "=" + detTag(salt, "ser:"+v, "SN")
				localChanges++
			case "254":
				if v != "" && v != "0" {
					pairs[i] = prefixAmp + k + "=" + detTag(salt, "ext:"+v, "EXT")
					localChanges++
				}
			}
		}
		out += "?" + strings.Join(pairs, "&") + frag
	}
	if localChanges > 0 {
		*count += localChanges
	}
	return out
}

// Redact deterministically replaces EPC URNs, GS1 Digital Links, GLNs, lot/expiry/serial values,
// event/transformation/document IDs, and party attributes while preserving GS1 digit lengths and Mod-10 check digits.
func Redact(raw string) Result {
	return RedactWithSalt(raw, "")
}

// RedactWithSalt behaves like Redact but mixes salt into the SHA-256 pseudonymization seed
// so callers can perform irreversible per-run anonymization instead of globally deterministic pseudonymization.
func RedactWithSalt(raw, salt string) Result {
	count := 0
	emittedGLNs := map[string]bool{}
	s := reSGTIN.ReplaceAllStringFunc(raw, func(m string) string {
		count++
		sub := reSGTIN.FindStringSubmatch(m)
		kind, gcp, itemRef, ser := sub[1], sub[2], sub[3], sub[4]
		ind := itemRef[:1]
		var redGCP, redItem string
		if len(gcp)+len(itemRef) == 13 {
			body12 := gcp + itemRef[1:]
			redGTIN14 := redactGTIN14(salt, ind+body12+"0")
			redGCP = redGTIN14[1 : 1+len(gcp)]
			redItem = redGTIN14[:1] + redGTIN14[1+len(gcp):13]
		} else {
			redGCP = detDigits(salt, "sgtin-gcp:"+gcp, len(gcp))
			redItem = ind + detDigits(salt, "sgtin-item:"+gcp+"."+itemRef, len(itemRef)-1)
		}
		if kind == "idpat" || ser == "*" {
			return "urn:epc:" + kind + ":sgtin:" + redGCP + "." + redItem + "." + ser
		}
		return "urn:epc:" + kind + ":sgtin:" + redGCP + "." + redItem + "." + detTag(salt, "ser:"+ser, "SN")
	})
	s = reSSCC.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSSCC.FindStringSubmatch(m)
		kind, gcp, serRef := sub[1], sub[2], sub[3]
		ext := serRef[:1]
		var redGCP, redSer string
		if len(gcp)+len(serRef) == 17 {
			body16 := gcp + serRef[1:]
			redSSCC := redactSSCC18(salt, ext+body16+"0")
			redGCP = redSSCC[1 : 1+len(gcp)]
			redSer = redSSCC[:1] + redSSCC[1+len(gcp):17]
		} else {
			redGCP = detDigits(salt, "sscc-gcp:"+gcp, len(gcp))
			redSer = ext + detDigits(salt, "sscc-ser:"+gcp+"."+serRef, len(serRef)-1)
		}
		return "urn:epc:" + kind + ":sscc:" + redGCP + "." + redSer
	})
	s = reSGLN.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSGLN.FindStringSubmatch(m)
		kind, gcp, loc, ext := sub[1], sub[2], sub[3], sub[4]
		var redGCP, redLoc string
		if len(gcp)+len(loc) == 12 {
			redGLN := redactGLN13(salt, gcp+loc+"0")
			emittedGLNs[redGLN] = true
			redGCP = redGLN[:len(gcp)]
			redLoc = redGLN[len(gcp):12]
		} else {
			redGCP = detDigits(salt, "sgln-gcp:"+gcp, len(gcp))
			redLoc = detDigits(salt, "sgln-loc:"+gcp+"."+loc, len(loc))
		}
		if ext != "0" {
			ext = detTag(salt, "ext:"+ext, "EXT")
		}
		return "urn:epc:" + kind + ":sgln:" + redGCP + "." + redLoc + "." + ext
	})
	s = reLGTIN.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLGTIN.FindStringSubmatch(m)
		gcp, itemRef, lot := sub[1], sub[2], sub[3]
		ind := itemRef[:1]
		var redGCP, redItem string
		if len(gcp)+len(itemRef) == 13 {
			body12 := gcp + itemRef[1:]
			redGTIN14 := redactGTIN14(salt, ind+body12+"0")
			redGCP = redGTIN14[1 : 1+len(gcp)]
			redItem = redGTIN14[:1] + redGTIN14[1+len(gcp):13]
		} else {
			redGCP = detDigits(salt, "lgtin-gcp:"+gcp, len(gcp))
			redItem = ind + detDigits(salt, "lgtin-item:"+gcp+"."+itemRef, len(itemRef)-1)
		}
		return "urn:epc:class:lgtin:" + redGCP + "." + redItem + "." + detTag(salt, "lot:"+lot, "LOT")
	})
	s = reGRAI.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reGRAI.FindStringSubmatch(m)
		kind, gcp, assetType, ser := sub[1], sub[2], sub[3], sub[4]
		var redGCP, redAssetType string
		if len(gcp)+len(assetType) == 12 {
			body := detDigits(salt, "grai:"+gcp+assetType, 12)
			redGCP = body[:len(gcp)]
			redAssetType = body[len(gcp):]
		} else {
			redGCP = detDigits(salt, "grai-gcp:"+gcp, len(gcp))
			redAssetType = detDigits(salt, "grai-type:"+gcp+"."+assetType, len(assetType))
		}
		return "urn:epc:" + kind + ":grai:" + redGCP + "." + redAssetType + "." + detTag(salt, "ser:"+ser, "SN")
	})
	s = reGIAI.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reGIAI.FindStringSubmatch(m)
		kind, gcp, asset := sub[1], sub[2], sub[3]
		return "urn:epc:" + kind + ":giai:" + detDigits(salt, "giai:"+gcp, len(gcp)) + "." + detTag(salt, "asset:"+asset, "AST")
	})
	s = reDL.ReplaceAllStringFunc(s, func(m string) string {
		return redactDigitalLink(m, salt, &count, emittedGLNs)
	})
	s = reSBDHId.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reSBDHId.FindStringSubmatch(m)
		val := strings.TrimSpace(sub[2])
		if len(val) == 13 && isAllDigits(val) {
			r := redactGLN13(salt, val)
			emittedGLNs[r] = true
			return sub[1] + r + sub[3]
		}
		return sub[1] + detTag(salt, "partyid:"+val, "ID-") + sub[3]
	})
	s = rePartyJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := rePartyJ.FindStringSubmatch(m)
		r := redactGLN13(salt, sub[2])
		emittedGLNs[r] = true
		return sub[1] + r + sub[3]
	})
	s = reLot.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLot.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "lot:"+sub[2], "LOT") + sub[3]
	})
	s = reLotJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLotJ.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "lot:"+sub[2], "LOT") + sub[3]
	})
	s = reExp.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reExp.FindStringSubmatch(m)
		return sub[1] + "2099-12-31" + sub[3]
	})
	s = reExpJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reExpJ.FindStringSubmatch(m)
		return sub[1] + "2099-12-31" + sub[3]
	})
	s = reTx.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTx.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "tx:"+sub[2], "TX") + sub[3]
	})
	s = reTxJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTxJ.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "tx:"+sub[2], "TX") + sub[3]
	})
	s = reInstID.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reInstID.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "doc:"+sub[2], "DOC-") + sub[3]
	})
	s = reInstIDJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reInstIDJ.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "doc:"+sub[2], "DOC-") + sub[3]
	})
	s = reEventID.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reEventID.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "ev:"+sub[2], "urn:uuid:redacted-") + sub[3]
	})
	s = reEventIDJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reEventIDJ.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "ev:"+sub[2], "urn:uuid:redacted-") + sub[3]
	})
	s = reTransID.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTransID.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "tr:"+sub[2], "TR-") + sub[3]
	})
	s = reTransIDJ.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reTransIDJ.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "tr:"+sub[2], "TR-") + sub[3]
	})
	s = reAttrXML.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reAttrXML.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "party:"+sub[2], "PARTY-") + sub[3]
	})
	s = reAttrJSON.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reAttrJSON.FindStringSubmatch(m)
		return sub[1] + detTag(salt, "party:"+sub[2], "PARTY-") + sub[3]
	})
	// Redact standalone bare 13-digit GLNs (valid Mod-10) that were not already emitted by earlier passes.
	s = reBareGLN13.ReplaceAllStringFunc(s, func(m string) string {
		if emittedGLNs[m] {
			return m
		}
		if ok, _, _ := gs1.ValidateMod10(m); !ok {
			return m
		}
		count++
		r := redactGLN13(salt, m)
		emittedGLNs[r] = true
		return r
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
