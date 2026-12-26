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
	reSGTIN = regexp.MustCompile(`urn:epc:id:sgtin:(\d{6,12})\.(\d{1,7})\.([A-Za-z0-9%._-]+)`)
	reSSCC  = regexp.MustCompile(`urn:epc:id:sscc:(\d{6,12})\.(\d{5,11})`)
	reSGLN  = regexp.MustCompile(`urn:epc:id:sgln:(\d{6,12})\.(\d{1,6})\.([A-Za-z0-9%._-]+)`)
	reLGTIN = regexp.MustCompile(`urn:epc:class:lgtin:(\d{6,12})\.(\d{1,7})\.([A-Za-z0-9%._-]+)`)
	reDL01  = regexp.MustCompile(`https://[^\s"<]+/01/(\d{14})(?:/10/([A-Za-z0-9%._-]+))?(?:/21/([A-Za-z0-9%._-]+))?`)
	reLot   = regexp.MustCompile(`(<(?:cbvmda:)?lotNumber>)([^<]+)(</(?:cbvmda:)?lotNumber>)`)
	reLotJ  = regexp.MustCompile(`("(?:cbvmda:)?lotNumber"\s*:\s*")([^"]+)(")`)
	reTx    = regexp.MustCompile(`(<bizTransaction[^>]*>)([^<]+)(</bizTransaction>)`)
	reTxJ   = regexp.MustCompile(`("bizTransaction"\s*:\s*")([^"]+)(")`)
	reName  = regexp.MustCompile(`(<attribute[^>]*#name"[^>]*>)([^<]+)(</attribute>)`)
)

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
		return "urn:epc:id:sgln:" + gcp + "." + loc + "." + sub[3]
	})
	s = reLGTIN.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reLGTIN.FindStringSubmatch(m)
		gcp := detDigits("gcp:"+sub[1], len(sub[1]))
		item := sub[2][:1] + detDigits("item:"+sub[2][1:], len(sub[2])-1)
		return "urn:epc:class:lgtin:" + gcp + "." + item + "." + detTag("lot:"+sub[3], "LOT")
	})
	s = reDL01.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reDL01.FindStringSubmatch(m)
		body := sub[1][:1] + detDigits("gtin:"+sub[1][1:13], 12)
		cd, _ := gs1.ComputeMod10(body)
		out := "https://id.gs1.org/01/" + body + string(cd)
		if sub[2] != "" {
			out += "/10/" + detTag("lot:"+sub[2], "LOT")
		}
		if sub[3] != "" {
			out += "/21/" + detTag("ser:"+sub[3], "SN")
		}
		return out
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
	s = reName.ReplaceAllStringFunc(s, func(m string) string {
		count++
		sub := reName.FindStringSubmatch(m)
		return sub[1] + detTag("party:"+sub[2], "PARTY-") + sub[3]
	})
	return Result{Redacted: s, Count: count}
}
