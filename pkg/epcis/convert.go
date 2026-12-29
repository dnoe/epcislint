package epcis

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	"github.com/dnoe/epcislint/pkg/dict"
	"github.com/dnoe/epcislint/pkg/gs1"
)

const (
	EPCIS20JSONLDContext = "https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"
	EPCIS12XMLNS         = "urn:epcglobal:epcis:xsd:1"
	EPCIS20XMLNS         = "urn:epcglobal:epcis:xsd:2"
)

func isValidEventType(t string) bool {
	switch t {
	case "ObjectEvent", "AggregationEvent", "TransactionEvent", "TransformationEvent", "AssociationEvent", "QuantityEvent":
		return true
	default:
		return false
	}
}

func isValidXMLName(s string) bool {
	if s == "" {
		return false
	}
	colonSeen := false
	partStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ':' {
			if colonSeen || partStart || i == len(s)-1 {
				return false
			}
			colonSeen = true
			partStart = true
			continue
		}
		isStart := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isChar := isStart || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if partStart {
			if !isStart {
				return false
			}
			partStart = false
		} else if !isChar {
			return false
		}
	}
	return true
}

func prefixCBV(prefix, norm string) string {
	if strings.Contains(norm, ":") {
		return norm
	}
	return prefix + norm
}

func transformID(raw, mode string, gcpLen int) string {
	if raw == "" || mode == "" || mode == IDModePreserve {
		return raw
	}
	if gcpLen <= 0 {
		gcpLen = 7
	}
	parsed, err := gs1.ParseIdentifier(raw, gcpLen)
	if err != nil || !parsed.CheckDigitOK {
		return raw
	}
	switch mode {
	case IDModeDigitalLink:
		if parsed.DigitalLink != "" {
			return parsed.DigitalLink
		}
	case IDModeURN:
		if parsed.URN != "" {
			return parsed.URN
		}
	}
	return raw
}

func transformIDs(list []string, mode string, gcpLen int) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = transformID(s, mode, gcpLen)
	}
	return out
}

// Convert renders a parsed Document into epcis20_jsonld, epcis20_xml, or epcis12_xml using default GCP length 7.
func Convert(doc *Document, targetFormat, idMode string) ([]byte, error) {
	return ConvertWithOptions(doc, targetFormat, idMode, 7)
}

// ConvertWithOptions renders a parsed Document into epcis20_jsonld, epcis20_xml, or epcis12_xml with an explicit GS1 Company Prefix length.
func ConvertWithOptions(doc *Document, targetFormat, idMode string, gcpLen int) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("nil document")
	}
	if idMode == "" {
		idMode = IDModePreserve
	}
	if gcpLen <= 0 {
		gcpLen = 7
	}
	switch strings.ToLower(strings.TrimSpace(targetFormat)) {
	case FormatEPCIS20JSONLD, "epcis2-jsonld", "jsonld", "json", "2.0":
		return renderJSONLD(doc, idMode, gcpLen)
	case FormatEPCIS20XML, "epcis2-xml", "2.0-xml":
		return renderXML(doc, true, idMode, gcpLen)
	case FormatEPCIS12XML, "epcis12-xml", "1.2", "1.2-xml":
		return renderXML(doc, false, idMode, gcpLen)
	default:
		return nil, fmt.Errorf("unsupported target format %q (expected epcis2-jsonld, epcis2-xml, or epcis12-xml)", targetFormat)
	}
}

func renderJSONLD(doc *Document, idMode string, gcpLen int) ([]byte, error) {
	events := make([]map[string]any, 0, len(doc.Events))
	for _, ev := range doc.Events {
		evType := ev.Type
		if evType == "" {
			evType = "ObjectEvent"
		} else if !isValidEventType(evType) {
			return nil, fmt.Errorf("invalid EPCIS event type %q", evType)
		}
		em := map[string]any{
			"type":                evType,
			"eventTime":           ev.EventTime,
			"eventTimeZoneOffset": ev.EventTimeZoneOffset,
		}
		if ev.EventID != "" {
			em["eventID"] = ev.EventID
		} else if ev.EventHash != "" {
			em["eventID"] = ev.EventHash
		}
		if ev.RecordTime != "" {
			em["recordTime"] = ev.RecordTime
		}
		if ev.Action != "" {
			em["action"] = ev.Action
		}
		if ev.BizStep != "" {
			em["bizStep"] = dict.NormalizeBizStep(ev.BizStep)
		}
		if ev.Disposition != "" {
			em["disposition"] = dict.NormalizeDisposition(ev.Disposition)
		}
		if len(ev.PersistentDisposition) > 0 {
			pd := map[string][]string{}
			for k, vals := range ev.PersistentDisposition {
				if len(vals) == 0 {
					continue
				}
				norm := make([]string, len(vals))
				for i, v := range vals {
					norm[i] = dict.NormalizeDisposition(v)
				}
				pd[k] = norm
			}
			if len(pd) > 0 {
				em["persistentDisposition"] = pd
			}
		}
		if ev.ParentID != "" {
			em["parentID"] = transformID(ev.ParentID, idMode, gcpLen)
		}
		if len(ev.EPCList) > 0 {
			em["epcList"] = transformIDs(ev.EPCList, idMode, gcpLen)
		}
		if len(ev.ChildEPCs) > 0 {
			em["childEPCs"] = transformIDs(ev.ChildEPCs, idMode, gcpLen)
		}
		if len(ev.InputEPCList) > 0 {
			em["inputEPCList"] = transformIDs(ev.InputEPCList, idMode, gcpLen)
		}
		if len(ev.OutputEPCList) > 0 {
			em["outputEPCList"] = transformIDs(ev.OutputEPCList, idMode, gcpLen)
		}
		if len(ev.QuantityList) > 0 {
			em["quantityList"] = renderQtyJSON(ev.QuantityList, idMode, gcpLen)
		}
		if len(ev.ChildQuantityList) > 0 {
			em["childQuantityList"] = renderQtyJSON(ev.ChildQuantityList, idMode, gcpLen)
		}
		if len(ev.InputQuantityList) > 0 {
			em["inputQuantityList"] = renderQtyJSON(ev.InputQuantityList, idMode, gcpLen)
		}
		if len(ev.OutputQuantityList) > 0 {
			em["outputQuantityList"] = renderQtyJSON(ev.OutputQuantityList, idMode, gcpLen)
		}
		if ev.ReadPoint != "" {
			em["readPoint"] = map[string]any{"id": transformID(ev.ReadPoint, idMode, gcpLen)}
		}
		if ev.BizLocation != "" {
			em["bizLocation"] = map[string]any{"id": transformID(ev.BizLocation, idMode, gcpLen)}
		}
		if len(ev.BizTransactionList) > 0 {
			btl := make([]map[string]string, 0, len(ev.BizTransactionList))
			for _, b := range ev.BizTransactionList {
				btl = append(btl, map[string]string{
					"type":           dict.NormalizeBizTransType(b.Type),
					"bizTransaction": b.Value,
				})
			}
			em["bizTransactionList"] = btl
		}
		if len(ev.SourceList) > 0 {
			sl := make([]map[string]string, 0, len(ev.SourceList))
			for _, s := range ev.SourceList {
				sl = append(sl, map[string]string{
					"type":   dict.NormalizeSourceDestType(s.Type),
					"source": transformID(s.Value, idMode, gcpLen),
				})
			}
			em["sourceList"] = sl
		}
		if len(ev.DestinationList) > 0 {
			dl := make([]map[string]string, 0, len(ev.DestinationList))
			for _, d := range ev.DestinationList {
				dl = append(dl, map[string]string{
					"type":        dict.NormalizeSourceDestType(d.Type),
					"destination": transformID(d.Value, idMode, gcpLen),
				})
			}
			em["destinationList"] = dl
		}
		if ev.ILMD != nil && (ev.ILMD.LotNumber != "" || ev.ILMD.ExpirationDate != "" || len(ev.ILMD.Extra) > 0) {
			il := map[string]any{}
			if ev.ILMD.LotNumber != "" {
				il["cbvmda:lotNumber"] = ev.ILMD.LotNumber
			}
			if ev.ILMD.ExpirationDate != "" {
				il["cbvmda:itemExpirationDate"] = ev.ILMD.ExpirationDate
			}
			for k, v := range ev.ILMD.Extra {
				il[k] = v
			}
			em["ilmd"] = il
		}
		if ev.TransformationID != "" {
			em["transformationID"] = ev.TransformationID
		}
		if ev.ErrorDeclaration != nil {
			ed := map[string]any{}
			if ev.ErrorDeclaration.DeclarationTime != "" {
				ed["declarationTime"] = ev.ErrorDeclaration.DeclarationTime
			}
			if ev.ErrorDeclaration.Reason != "" {
				ed["reason"] = ev.ErrorDeclaration.Reason
			}
			if len(ev.ErrorDeclaration.CorrectiveIDs) > 0 {
				ed["correctiveEventIDs"] = ev.ErrorDeclaration.CorrectiveIDs
			}
			em["errorDeclaration"] = ed
		}
		events = append(events, em)
	}

	out := map[string]any{
		"@context":      []string{EPCIS20JSONLDContext},
		"type":          "EPCISDocument",
		"schemaVersion": "2.0",
		"creationDate":  doc.CreationDate,
		"epcisBody": map[string]any{
			"eventList": events,
		},
	}
	if doc.Sender != "" {
		out["sender"] = transformID(doc.Sender, idMode, gcpLen)
	}
	if doc.Receiver != "" {
		out["receiver"] = transformID(doc.Receiver, idMode, gcpLen)
	}
	if doc.DocumentID != "" {
		out["instanceIdentifier"] = doc.DocumentID
	}
	if doc.HasDSCSAStmt {
		out["transactionStatement"] = "DSCSA Transaction Statement Attested"
	}
	if len(doc.MasterData) > 0 {
		byType := map[string][]map[string]any{}
		for _, v := range doc.MasterData {
			attrKeys := make([]string, 0, len(v.Attributes))
			for k := range v.Attributes {
				attrKeys = append(attrKeys, k)
			}
			sort.Strings(attrKeys)
			attrs := make([]map[string]string, 0, len(attrKeys))
			for _, k := range attrKeys {
				attrs = append(attrs, map[string]string{"id": k, "attribute": v.Attributes[k]})
			}
			byType[v.Type] = append(byType[v.Type], map[string]any{
				"id":         transformID(v.ID, idMode, gcpLen),
				"attributes": attrs,
			})
		}
		typeKeys := make([]string, 0, len(byType))
		for t := range byType {
			typeKeys = append(typeKeys, t)
		}
		sort.Strings(typeKeys)
		vlist := make([]map[string]any, 0, len(typeKeys))
		for _, t := range typeKeys {
			vlist = append(vlist, map[string]any{"type": t, "vocabularyElementList": byType[t]})
		}
		out["epcisHeader"] = map[string]any{
			"epcisMasterData": map[string]any{
				"vocabularyList": vlist,
			},
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderQtyJSON(list []QuantityElement, idMode string, gcpLen int) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, q := range list {
		m := map[string]any{
			"epcClass": transformID(q.EPCClass, idMode, gcpLen),
			"quantity": json.Number(q.Quantity.String()),
		}
		if q.UOM != "" {
			m["uom"] = q.UOM
		}
		out = append(out, m)
	}
	return out
}

func renderXML(doc *Document, v2 bool, idMode string, gcpLen int) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	ns := EPCIS12XMLNS
	ver := "1.2"
	if v2 {
		ns = EPCIS20XMLNS
		ver = "2.0"
	}
	if doc.CreationDate != "" {
		fmt.Fprintf(&buf, `<epcis:EPCISDocument xmlns:epcis="%s" xmlns:cbvmda="urn:epcglobal:cbv:mda" schemaVersion="%s" creationDate="%s">`,
			ns, ver, escXML(doc.CreationDate))
	} else {
		fmt.Fprintf(&buf, `<epcis:EPCISDocument xmlns:epcis="%s" xmlns:cbvmda="urn:epcglobal:cbv:mda" schemaVersion="%s">`,
			ns, ver)
	}
	buf.WriteByte('\n')

	if doc.HasSBDH || doc.Sender != "" || doc.Receiver != "" || len(doc.MasterData) > 0 || doc.HasDSCSAStmt {
		buf.WriteString("  <EPCISHeader>\n")
		if doc.Sender != "" || doc.Receiver != "" {
			buf.WriteString("    <sbdh:StandardBusinessDocumentHeader xmlns:sbdh=\"http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader\">\n")
			buf.WriteString("      <sbdh:HeaderVersion>1.0</sbdh:HeaderVersion>\n")
			if doc.Sender != "" {
				fmt.Fprintf(&buf, "      <sbdh:Sender><sbdh:Identifier Authority=\"GS1\">%s</sbdh:Identifier></sbdh:Sender>\n", escXML(transformID(doc.Sender, idMode, gcpLen)))
			}
			if doc.Receiver != "" {
				fmt.Fprintf(&buf, "      <sbdh:Receiver><sbdh:Identifier Authority=\"GS1\">%s</sbdh:Identifier></sbdh:Receiver>\n", escXML(transformID(doc.Receiver, idMode, gcpLen)))
			}
			if doc.DocumentID != "" {
				fmt.Fprintf(&buf, "      <sbdh:DocumentIdentification><sbdh:InstanceIdentifier>%s</sbdh:InstanceIdentifier></sbdh:DocumentIdentification>\n", escXML(doc.DocumentID))
			}
			buf.WriteString("    </sbdh:StandardBusinessDocumentHeader>\n")
		}
		if len(doc.MasterData) > 0 {
			buf.WriteString("    <extension><EPCISMasterData><VocabularyList>\n")
			byType := map[string][]VocabElement{}
			for _, v := range doc.MasterData {
				byType[v.Type] = append(byType[v.Type], v)
			}
			typeKeys := make([]string, 0, len(byType))
			for vt := range byType {
				typeKeys = append(typeKeys, vt)
			}
			sort.Strings(typeKeys)
			for _, vt := range typeKeys {
				els := byType[vt]
				fmt.Fprintf(&buf, "      <Vocabulary type=\"%s\"><VocabularyElementList>\n", escXML(vt))
				for _, ve := range els {
					fmt.Fprintf(&buf, "        <VocabularyElement id=\"%s\">\n", escXML(transformID(ve.ID, idMode, gcpLen)))
					attrKeys := make([]string, 0, len(ve.Attributes))
					for ak := range ve.Attributes {
						attrKeys = append(attrKeys, ak)
					}
					sort.Strings(attrKeys)
					for _, ak := range attrKeys {
						fmt.Fprintf(&buf, "          <attribute id=\"%s\">%s</attribute>\n", escXML(ak), escXML(ve.Attributes[ak]))
					}
					buf.WriteString("        </VocabularyElement>\n")
				}
				buf.WriteString("      </VocabularyElementList></Vocabulary>\n")
			}
			buf.WriteString("    </VocabularyList></EPCISMasterData></extension>\n")
		}
		if doc.HasDSCSAStmt {
			buf.WriteString("    <cbvmda:transactionStatement>DSCSA Transaction Statement Attested</cbvmda:transactionStatement>\n")
		}
		buf.WriteString("  </EPCISHeader>\n")
	}

	buf.WriteString("  <EPCISBody><EventList>\n")
	for _, ev := range doc.Events {
		evTag := ev.Type
		if evTag == "" {
			evTag = "ObjectEvent"
		} else if !isValidEventType(evTag) {
			return nil, fmt.Errorf("invalid EPCIS event type %q", evTag)
		}
		if !v2 && evTag == "AssociationEvent" {
			return nil, fmt.Errorf("AssociationEvent is EPCIS 2.0-only and cannot be converted to EPCIS 1.2 XML")
		}
		hasPD := false
		for k, vals := range ev.PersistentDisposition {
			if len(vals) > 0 && (k == "add" || k == "set" || k == "unset") {
				hasPD = true
				break
			}
		}
		if !v2 && hasPD {
			return nil, fmt.Errorf("persistentDisposition is EPCIS 2.0-only and cannot be converted to EPCIS 1.2 XML")
		}

		fmt.Fprintf(&buf, "    <%s>\n", evTag)
		fmt.Fprintf(&buf, "      <eventTime>%s</eventTime>\n", escXML(ev.EventTime))
		if ev.RecordTime != "" {
			fmt.Fprintf(&buf, "      <recordTime>%s</recordTime>\n", escXML(ev.RecordTime))
		}
		fmt.Fprintf(&buf, "      <eventTimeZoneOffset>%s</eventTimeZoneOffset>\n", escXML(ev.EventTimeZoneOffset))
		hasID := ev.EventID != "" || ev.EventHash != ""
		writeErrorDecl := func(indent string) {
			fmt.Fprintf(&buf, "%s<errorDeclaration>\n", indent)
			if ev.ErrorDeclaration.DeclarationTime != "" {
				fmt.Fprintf(&buf, "%s  <declarationTime>%s</declarationTime>\n", indent, escXML(ev.ErrorDeclaration.DeclarationTime))
			}
			if ev.ErrorDeclaration.Reason != "" {
				fmt.Fprintf(&buf, "%s  <reason>%s</reason>\n", indent, escXML(ev.ErrorDeclaration.Reason))
			}
			if len(ev.ErrorDeclaration.CorrectiveIDs) > 0 {
				fmt.Fprintf(&buf, "%s  <correctiveEventIDs>\n", indent)
				for _, cid := range ev.ErrorDeclaration.CorrectiveIDs {
					fmt.Fprintf(&buf, "%s    <correctiveEventID>%s</correctiveEventID>\n", indent, escXML(cid))
				}
				fmt.Fprintf(&buf, "%s  </correctiveEventIDs>\n", indent)
			}
			fmt.Fprintf(&buf, "%s</errorDeclaration>\n", indent)
		}
		if !v2 {
			if hasID || ev.ErrorDeclaration != nil {
				buf.WriteString("      <baseExtension>\n")
				if hasID {
					id := ev.EventID
					if id == "" {
						id = ev.EventHash
					}
					fmt.Fprintf(&buf, "        <eventID>%s</eventID>\n", escXML(id))
				}
				if ev.ErrorDeclaration != nil {
					writeErrorDecl("        ")
				}
				buf.WriteString("      </baseExtension>\n")
			}
		} else {
			if hasID {
				id := ev.EventID
				if id == "" {
					id = ev.EventHash
				}
				fmt.Fprintf(&buf, "      <baseExtension><eventID>%s</eventID></baseExtension>\n", escXML(id))
			}
			if ev.ErrorDeclaration != nil {
				writeErrorDecl("      ")
			}
		}
		if ev.ParentID != "" {
			fmt.Fprintf(&buf, "      <parentID>%s</parentID>\n", escXML(transformID(ev.ParentID, idMode, gcpLen)))
		}
		writeXMLEPCList(&buf, "epcList", transformIDs(ev.EPCList, idMode, gcpLen))
		writeXMLEPCList(&buf, "childEPCs", transformIDs(ev.ChildEPCs, idMode, gcpLen))
		writeXMLEPCList(&buf, "inputEPCList", transformIDs(ev.InputEPCList, idMode, gcpLen))
		writeXMLEPCList(&buf, "outputEPCList", transformIDs(ev.OutputEPCList, idMode, gcpLen))
		writeXMLQuantityList(&buf, "quantityList", ev.QuantityList, idMode, gcpLen)
		writeXMLQuantityList(&buf, "childQuantityList", ev.ChildQuantityList, idMode, gcpLen)
		writeXMLQuantityList(&buf, "inputQuantityList", ev.InputQuantityList, idMode, gcpLen)
		writeXMLQuantityList(&buf, "outputQuantityList", ev.OutputQuantityList, idMode, gcpLen)
		if ev.TransformationID != "" {
			fmt.Fprintf(&buf, "      <transformationID>%s</transformationID>\n", escXML(ev.TransformationID))
		}
		if ev.Action != "" {
			fmt.Fprintf(&buf, "      <action>%s</action>\n", escXML(ev.Action))
		}
		if ev.BizStep != "" {
			bs := dict.NormalizeBizStep(ev.BizStep)
			if !v2 {
				bs = prefixCBV(dict.CBVBizStepPrefix, bs)
			}
			fmt.Fprintf(&buf, "      <bizStep>%s</bizStep>\n", escXML(bs))
		}
		if ev.Disposition != "" {
			dp := dict.NormalizeDisposition(ev.Disposition)
			if !v2 {
				dp = prefixCBV(dict.CBVDispositionPrefix, dp)
			}
			fmt.Fprintf(&buf, "      <disposition>%s</disposition>\n", escXML(dp))
		}
		if hasPD {
			pdKeys := make([]string, 0, len(ev.PersistentDisposition))
			for k, vals := range ev.PersistentDisposition {
				if len(vals) > 0 && (k == "add" || k == "set" || k == "unset") {
					pdKeys = append(pdKeys, k)
				}
			}
			sort.Strings(pdKeys)
			buf.WriteString("      <persistentDisposition>\n")
			for _, k := range pdKeys {
				for _, rawD := range ev.PersistentDisposition[k] {
					dp := dict.NormalizeDisposition(rawD)
					fmt.Fprintf(&buf, "        <%s>%s</%s>\n", k, escXML(dp), k)
				}
			}
			buf.WriteString("      </persistentDisposition>\n")
		}
		if ev.ReadPoint != "" {
			fmt.Fprintf(&buf, "      <readPoint><id>%s</id></readPoint>\n", escXML(transformID(ev.ReadPoint, idMode, gcpLen)))
		}
		if ev.BizLocation != "" {
			fmt.Fprintf(&buf, "      <bizLocation><id>%s</id></bizLocation>\n", escXML(transformID(ev.BizLocation, idMode, gcpLen)))
		}
		if len(ev.BizTransactionList) > 0 {
			buf.WriteString("      <bizTransactionList>\n")
			for _, b := range ev.BizTransactionList {
				bt := dict.NormalizeBizTransType(b.Type)
				if !v2 {
					bt = prefixCBV(dict.CBVBizTransTypePrefix, bt)
				}
				fmt.Fprintf(&buf, "        <bizTransaction type=\"%s\">%s</bizTransaction>\n", escXML(bt), escXML(b.Value))
			}
			buf.WriteString("      </bizTransactionList>\n")
		}
		if len(ev.SourceList) > 0 {
			buf.WriteString("      <sourceList>\n")
			for _, s := range ev.SourceList {
				st := dict.NormalizeSourceDestType(s.Type)
				if !v2 {
					st = prefixCBV(dict.CBVSrcDestPrefix, st)
				}
				fmt.Fprintf(&buf, "        <source type=\"%s\">%s</source>\n", escXML(st), escXML(transformID(s.Value, idMode, gcpLen)))
			}
			buf.WriteString("      </sourceList>\n")
		}
		if len(ev.DestinationList) > 0 {
			buf.WriteString("      <destinationList>\n")
			for _, d := range ev.DestinationList {
				dt := dict.NormalizeSourceDestType(d.Type)
				if !v2 {
					dt = prefixCBV(dict.CBVSrcDestPrefix, dt)
				}
				fmt.Fprintf(&buf, "        <destination type=\"%s\">%s</destination>\n", escXML(dt), escXML(transformID(d.Value, idMode, gcpLen)))
			}
			buf.WriteString("      </destinationList>\n")
		}
		if ev.ILMD != nil && (ev.ILMD.LotNumber != "" || ev.ILMD.ExpirationDate != "" || len(ev.ILMD.Extra) > 0) {
			if v2 {
				buf.WriteString("      <ilmd>\n")
			} else {
				buf.WriteString("      <extension><ilmd>\n")
			}
			if ev.ILMD.LotNumber != "" {
				fmt.Fprintf(&buf, "        <cbvmda:lotNumber>%s</cbvmda:lotNumber>\n", escXML(ev.ILMD.LotNumber))
			}
			if ev.ILMD.ExpirationDate != "" {
				fmt.Fprintf(&buf, "        <cbvmda:itemExpirationDate>%s</cbvmda:itemExpirationDate>\n", escXML(ev.ILMD.ExpirationDate))
			}
			if len(ev.ILMD.Extra) > 0 {
				ekeys := make([]string, 0, len(ev.ILMD.Extra))
				for k := range ev.ILMD.Extra {
					if !isValidXMLName(k) {
						return nil, fmt.Errorf("invalid ILMD XML element name %q", k)
					}
					ekeys = append(ekeys, k)
				}
				sort.Strings(ekeys)
				for _, k := range ekeys {
					fmt.Fprintf(&buf, "        <%s>%s</%s>\n", k, escXML(ev.ILMD.Extra[k]), k)
				}
			}
			if v2 {
				buf.WriteString("      </ilmd>\n")
			} else {
				buf.WriteString("      </ilmd></extension>\n")
			}
		}
		fmt.Fprintf(&buf, "    </%s>\n", evTag)
	}
	buf.WriteString("  </EventList></EPCISBody>\n</epcis:EPCISDocument>\n")
	return buf.Bytes(), nil
}

func writeXMLEPCList(buf *bytes.Buffer, tag string, ids []string) {
	if len(ids) == 0 {
		return
	}
	fmt.Fprintf(buf, "      <%s>\n", tag)
	for _, id := range ids {
		fmt.Fprintf(buf, "        <epc>%s</epc>\n", escXML(id))
	}
	fmt.Fprintf(buf, "      </%s>\n", tag)
}

func writeXMLQuantityList(buf *bytes.Buffer, tag string, list []QuantityElement, idMode string, gcpLen int) {
	if len(list) == 0 {
		return
	}
	fmt.Fprintf(buf, "      <%s>\n", tag)
	for _, q := range list {
		buf.WriteString("        <quantityElement>\n")
		fmt.Fprintf(buf, "          <epcClass>%s</epcClass>\n", escXML(transformID(q.EPCClass, idMode, gcpLen)))
		fmt.Fprintf(buf, "          <quantity>%s</quantity>\n", escXML(q.Quantity.String()))
		if q.UOM != "" {
			fmt.Fprintf(buf, "          <uom>%s</uom>\n", escXML(q.UOM))
		}
		buf.WriteString("        </quantityElement>\n")
	}
	fmt.Fprintf(buf, "      </%s>\n", tag)
}

func escXML(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
