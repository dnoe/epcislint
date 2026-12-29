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
	if len(ev.PersistentDisposition) > 0 {
		keys := make([]string, 0, len(ev.PersistentDisposition))
		for k, vals := range ev.PersistentDisposition {
			if len(vals) > 0 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			norm := make([]string, len(ev.PersistentDisposition[k]))
			for i, v := range ev.PersistentDisposition[k] {
				norm[i] = dict.NormalizeDisposition(v)
			}
			writeSorted(&b, "persistentDisposition."+k, norm)
		}
	}
	if ev.ParentID != "" {
		b.WriteString(";parentID=")
		b.WriteString(canonEPC(ev.ParentID))
	}
	writeSortedCanon(&b, "epcList", ev.EPCList)
	writeSortedCanon(&b, "childEPCs", ev.ChildEPCs)
	writeSortedCanon(&b, "inputEPCList", ev.InputEPCList)
	writeSortedCanon(&b, "outputEPCList", ev.OutputEPCList)
	writeSortedQty(&b, "quantityList", ev.QuantityList)
	writeSortedQty(&b, "childQuantityList", ev.ChildQuantityList)
	writeSortedQty(&b, "inputQuantityList", ev.InputQuantityList)
	writeSortedQty(&b, "outputQuantityList", ev.OutputQuantityList)
	if ev.TransformationID != "" {
		b.WriteString(";transformationID=")
		b.WriteString(ev.TransformationID)
	}
	if ev.ReadPoint != "" {
		b.WriteString(";readPoint=")
		b.WriteString(canonEPC(ev.ReadPoint))
	}
	if ev.BizLocation != "" {
		b.WriteString(";bizLocation=")
		b.WriteString(canonEPC(ev.BizLocation))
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
	if len(ev.SourceList) > 0 {
		items := make([]string, 0, len(ev.SourceList))
		for _, s := range ev.SourceList {
			items = append(items, dict.NormalizeSourceDestType(s.Type)+":"+canonEPC(s.Value))
		}
		writeSorted(&b, "sourceList", items)
	}
	if len(ev.DestinationList) > 0 {
		items := make([]string, 0, len(ev.DestinationList))
		for _, d := range ev.DestinationList {
			items = append(items, dict.NormalizeSourceDestType(d.Type)+":"+canonEPC(d.Value))
		}
		writeSorted(&b, "destinationList", items)
	}
	if ev.ErrorDeclaration != nil {
		if ev.ErrorDeclaration.DeclarationTime != "" {
			b.WriteString(";errorDeclaration.declarationTime=")
			b.WriteString(ev.ErrorDeclaration.DeclarationTime)
		}
		if ev.ErrorDeclaration.Reason != "" {
			b.WriteString(";errorDeclaration.reason=")
			b.WriteString(ev.ErrorDeclaration.Reason)
		}
		writeSorted(&b, "errorDeclaration.correctiveEventIDs", ev.ErrorDeclaration.CorrectiveIDs)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "ni:///sha-256;" + base64.RawURLEncoding.EncodeToString(sum[:]) + "?ver=CBV2.0"
}

func writeSortedCanon(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	canon := make([]string, len(items))
	for i, s := range items {
		canon[i] = canonEPC(s)
	}
	writeSorted(b, label, canon)
}

func writeSortedQty(b *strings.Builder, label string, list []QuantityElement) {
	if len(list) == 0 {
		return
	}
	items := make([]string, len(list))
	for i, q := range list {
		items[i] = canonEPC(q.EPCClass) + "|" + q.Quantity.String() + "|" + q.UOM
	}
	writeSorted(b, label, items)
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
