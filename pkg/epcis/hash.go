package epcis

import (
	"crypto/sha256"
	"encoding/base64"
	"sort"
	"strings"

	"github.com/dnoe/epcislint/pkg/dict"
)

// ComputeEventHash generates a deterministic CBV 2.0-style event hash URI:
// ni:///sha-256;<base64url-no-pad>?ver=CBV2.0
func ComputeEventHash(ev Event) string {
	var b strings.Builder
	b.WriteString("eventType=")
	b.WriteString(ev.Type)
	b.WriteString(";eventTime=")
	b.WriteString(ev.EventTime)
	b.WriteString(";eventTimeZoneOffset=")
	b.WriteString(ev.EventTimeZoneOffset)
	if ev.Action != "" {
		b.WriteString(";action=")
		b.WriteString(ev.Action)
	}
	if ev.BizStep != "" {
		b.WriteString(";bizStep=")
		b.WriteString(dict.NormalizeBizStep(ev.BizStep))
	}
	if ev.Disposition != "" {
		b.WriteString(";disposition=")
		b.WriteString(dict.NormalizeDisposition(ev.Disposition))
	}
	if ev.ParentID != "" {
		b.WriteString(";parentID=")
		b.WriteString(ev.ParentID)
	}
	writeSorted(&b, "epcList", ev.EPCList)
	writeSorted(&b, "childEPCs", ev.ChildEPCs)
	writeSorted(&b, "inputEPCList", ev.InputEPCList)
	writeSorted(&b, "outputEPCList", ev.OutputEPCList)
	if ev.ReadPoint != "" {
		b.WriteString(";readPoint=")
		b.WriteString(ev.ReadPoint)
	}
	if ev.BizLocation != "" {
		b.WriteString(";bizLocation=")
		b.WriteString(ev.BizLocation)
	}
	if ev.ILMD != nil {
		if ev.ILMD.LotNumber != "" {
			b.WriteString(";ilmd.lotNumber=")
			b.WriteString(ev.ILMD.LotNumber)
		}
		if ev.ILMD.ExpirationDate != "" {
			b.WriteString(";ilmd.itemExpirationDate=")
			b.WriteString(ev.ILMD.ExpirationDate)
		}
	}
	if len(ev.BizTransactionList) > 0 {
		items := make([]string, 0, len(ev.BizTransactionList))
		for _, bt := range ev.BizTransactionList {
			items = append(items, dict.NormalizeBizTransType(bt.Type)+":"+bt.Value)
		}
		writeSorted(&b, "bizTransactionList", items)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "ni:///sha-256;" + base64.RawURLEncoding.EncodeToString(sum[:]) + "?ver=CBV2.0"
}

func writeSorted(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	cp := append([]string(nil), items...)
	sort.Strings(cp)
	b.WriteByte(';')
	b.WriteString(label)
	b.WriteByte('=')
	b.WriteString(strings.Join(cp, ","))
}
