package epcis

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dnoe/epcislint/pkg/dict"
)

// Parse validates byte-0 firewalls (size/encoding/control, XXE/DTD, and PHI/HIPAA) and parses EPCIS 1.2 XML, 2.0 XML, or 2.0 JSON-LD.
func Parse(raw []byte) (*Document, error) {
	trimmed, err := stripBOMAndCheckBytes(raw)
	if err != nil {
		return nil, err
	}
	if containsXXE(trimmed) {
		return nil, ErrXXEForbidden
	}
	if err := EnforceNonPHI(trimmed); err != nil {
		return nil, err
	}
	prolog, err := inspectPrologTrimmed(trimmed)
	if err != nil {
		return nil, err
	}

	var doc *Document
	switch prolog.Format {
	case FormatEPCIS20JSONLD:
		doc, err = parseJSONLD(trimmed)
	case FormatEPCIS12XML, FormatEPCIS20XML:
		doc, err = parseXML(trimmed, prolog)
	default:
		return nil, ErrUnknownFormat
	}
	if err != nil {
		return nil, err
	}
	for i := range doc.Events {
		doc.Events[i].Index = i
		doc.Events[i].EventHash = ComputeEventHash(doc.Events[i])
	}
	doc.TotalEventUnits = len(doc.Events)
	return doc, nil
}

func parseXML(raw []byte, prolog PrologInfo) (*Document, error) {
	doc := &Document{
		SourceFormat:  prolog.Format,
		SchemaVersion: prolog.Version,
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true

	var stack []string
	var curVocabType string
	var curVocab *VocabElement
	var curAttrID string
	var curEvent *Event
	var curQty *QuantityElement
	var curBTT string
	var curSDT string
	var curTxStmt bool
	var curText strings.Builder
	var inSBDHSender, inSBDHReceiver bool
	var sectionStack []string
	curSection := func() string {
		if len(sectionStack) == 0 {
			return ""
		}
		return sectionStack[len(sectionStack)-1]
	}
	pushSection := func(sec string) {
		sectionStack = append(sectionStack, sec)
	}
	popSection := func(sec string) {
		if len(sectionStack) > 0 && sectionStack[len(sectionStack)-1] == sec {
			sectionStack = sectionStack[:len(sectionStack)-1]
		}
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("XML decode error: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			dl := bytes.ToLower(t)
			if bytes.Contains(dl, []byte("doctype")) || bytes.Contains(dl, []byte("entity")) {
				return nil, ErrXXEForbidden
			}
		case xml.StartElement:
			name := t.Name.Local
			stack = append(stack, name)
			if len(stack) > MaxNestingDepth {
				return nil, ErrDeepNesting
			}
			curText.Reset()

			if name == "EPCISDocument" {
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "schemaVersion":
						if a.Value != "" {
							doc.SchemaVersion = a.Value
						}
					case "creationDate":
						doc.CreationDate = a.Value
					}
				}
			}
			if name == "Sender" && hasAncestor(stack, "StandardBusinessDocumentHeader") {
				inSBDHSender = true
			} else if name == "Receiver" && hasAncestor(stack, "StandardBusinessDocumentHeader") {
				inSBDHReceiver = true
			} else if strings.EqualFold(name, "transactionStatement") {
				curTxStmt = true
				doc.HasDSCSAStmt = true
			} else if name == "Vocabulary" {
				for _, a := range t.Attr {
					if a.Name.Local == "type" {
						curVocabType = a.Value
					}
				}
			} else if name == "VocabularyElement" {
				ve := &VocabElement{Type: curVocabType, Attributes: map[string]string{}}
				for _, a := range t.Attr {
					if a.Name.Local == "id" {
						ve.ID = a.Value
					}
				}
				curVocab = ve
			} else if name == "attribute" && curVocab != nil {
				curAttrID = ""
				for _, a := range t.Attr {
					if a.Name.Local == "id" {
						curAttrID = a.Value
					}
				}
			}

			if curEvent == nil {
				switch name {
				case "ObjectEvent", "AggregationEvent", "TransactionEvent", "TransformationEvent", "AssociationEvent", "QuantityEvent":
					curEvent = &Event{Type: name}
					sectionStack = sectionStack[:0]
				}
				continue
			}

			switch name {
			case "epcList", "childEPCs", "inputEPCList", "outputEPCList",
				"quantityList", "childQuantityList", "inputQuantityList", "outputQuantityList",
				"sourceList", "destinationList", "bizTransactionList", "ilmd", "readPoint", "bizLocation", "errorDeclaration", "correctiveEventIDs":
				pushSection(name)
				if name == "ilmd" && curEvent.ILMD == nil {
					curEvent.ILMD = &ILMD{}
				}
				if name == "errorDeclaration" && curEvent.ErrorDeclaration == nil {
					curEvent.ErrorDeclaration = &ErrorDeclaration{}
				}
			case "quantityElement":
				curQty = &QuantityElement{}
			case "bizTransaction":
				curBTT = ""
				for _, a := range t.Attr {
					if a.Name.Local == "type" {
						curBTT = a.Value
					}
				}
			case "source", "destination":
				curSDT = ""
				for _, a := range t.Attr {
					if a.Name.Local == "type" {
						curSDT = a.Value
					}
				}
			case "add":
				if hasAncestor(stack, "persistentDisposition") {
					pushSection("addDisp")
				}
			case "set":
				if hasAncestor(stack, "persistentDisposition") {
					pushSection("setDisp")
				}
			case "unset":
				if hasAncestor(stack, "persistentDisposition") {
					pushSection("unsetDisp")
				}
			}

		case xml.CharData:
			curText.Write(t)

		case xml.EndElement:
			name := t.Name.Local
			val := strings.TrimSpace(curText.String())

			if name == "Identifier" && hasAncestor(stack, "StandardBusinessDocumentHeader") {
				if inSBDHSender && doc.Sender == "" && val != "" {
					doc.Sender = val
				} else if inSBDHReceiver && doc.Receiver == "" && val != "" {
					doc.Receiver = val
				}
			} else if name == "InstanceIdentifier" && doc.DocumentID == "" && val != "" {
				doc.DocumentID = val
			} else if name == "Sender" {
				inSBDHSender = false
			} else if name == "Receiver" {
				inSBDHReceiver = false
			} else if name == "attribute" && curVocab != nil && curAttrID != "" {
				curVocab.Attributes[curAttrID] = val
				curAttrID = ""
			} else if name == "VocabularyElement" && curVocab != nil {
				doc.MasterData = append(doc.MasterData, *curVocab)
				curVocab = nil
			} else if name == "Vocabulary" {
				curVocabType = ""
			}

			if curEvent != nil {
				switch name {
				case "eventTime":
					curEvent.EventTime = val
				case "eventTimeZoneOffset":
					curEvent.EventTimeZoneOffset = val
				case "recordTime":
					curEvent.RecordTime = val
				case "eventID":
					curEvent.EventID = val
				case "action":
					curEvent.Action = strings.ToUpper(val)
				case "bizStep":
					curEvent.BizStep = dict.NormalizeBizStep(val)
				case "disposition":
					curEvent.Disposition = dict.NormalizeDisposition(val)
				case "parentID":
					curEvent.ParentID = val
				case "transformationID":
					curEvent.TransformationID = val
				case "declarationTime":
					if curEvent.ErrorDeclaration != nil {
						curEvent.ErrorDeclaration.DeclarationTime = val
					}
				case "reason":
					if curEvent.ErrorDeclaration != nil {
						curEvent.ErrorDeclaration.Reason = val
					}
				case "id":
					if curSection() == "readPoint" {
						curEvent.ReadPoint = val
					} else if curSection() == "bizLocation" {
						curEvent.BizLocation = val
					}
				case "epc":
					if val != "" {
						switch curSection() {
						case "epcList":
							curEvent.EPCList = append(curEvent.EPCList, val)
						case "childEPCs":
							curEvent.ChildEPCs = append(curEvent.ChildEPCs, val)
						case "inputEPCList":
							curEvent.InputEPCList = append(curEvent.InputEPCList, val)
						case "outputEPCList":
							curEvent.OutputEPCList = append(curEvent.OutputEPCList, val)
						}
					}
				case "epcClass":
					if curQty != nil {
						curQty.EPCClass = val
					}
				case "quantity":
					if curQty != nil && val != "" {
						d, dErr := ParseExactDecimal(val)
						if dErr != nil {
							return nil, fmt.Errorf("invalid quantity %q: %w", val, dErr)
						}
						curQty.Quantity = d
					}
				case "uom":
					if curQty != nil {
						curQty.UOM = val
					}
				case "quantityElement":
					if curQty != nil {
						switch curSection() {
						case "quantityList":
							curEvent.QuantityList = append(curEvent.QuantityList, *curQty)
						case "childQuantityList":
							curEvent.ChildQuantityList = append(curEvent.ChildQuantityList, *curQty)
						case "inputQuantityList":
							curEvent.InputQuantityList = append(curEvent.InputQuantityList, *curQty)
						case "outputQuantityList":
							curEvent.OutputQuantityList = append(curEvent.OutputQuantityList, *curQty)
						}
						curQty = nil
					}
				case "bizTransaction":
					if val != "" {
						curEvent.BizTransactionList = append(curEvent.BizTransactionList, BizTransaction{
							Type:  dict.NormalizeBizTransType(curBTT),
							Value: val,
						})
					}
				case "source":
					if val != "" {
						curEvent.SourceList = append(curEvent.SourceList, PartyRef{
							Type:  dict.NormalizeSourceDestType(curSDT),
							Value: val,
						})
					}
				case "destination":
					if val != "" {
						curEvent.DestinationList = append(curEvent.DestinationList, PartyRef{
							Type:  dict.NormalizeSourceDestType(curSDT),
							Value: val,
						})
					}
				case "correctiveEventID":
					if curEvent.ErrorDeclaration != nil && val != "" {
						curEvent.ErrorDeclaration.CorrectiveIDs = append(curEvent.ErrorDeclaration.CorrectiveIDs, val)
					}
				case "lotNumber":
					if curSection() == "ilmd" && curEvent.ILMD != nil {
						curEvent.ILMD.LotNumber = val
					}
				case "itemExpirationDate", "expirationDate":
					if curSection() == "ilmd" && curEvent.ILMD != nil {
						curEvent.ILMD.ExpirationDate = val
					}
				case "add":
					if curSection() == "addDisp" {
						if val != "" {
							if curEvent.PersistentDisposition == nil {
								curEvent.PersistentDisposition = map[string][]string{}
							}
							curEvent.PersistentDisposition["add"] = append(curEvent.PersistentDisposition["add"], dict.NormalizeDisposition(val))
						}
						popSection("addDisp")
					}
				case "set":
					if curSection() == "setDisp" {
						if val != "" {
							if curEvent.PersistentDisposition == nil {
								curEvent.PersistentDisposition = map[string][]string{}
							}
							curEvent.PersistentDisposition["set"] = append(curEvent.PersistentDisposition["set"], dict.NormalizeDisposition(val))
						}
						popSection("setDisp")
					}
				case "unset":
					if curSection() == "unsetDisp" {
						if val != "" {
							if curEvent.PersistentDisposition == nil {
								curEvent.PersistentDisposition = map[string][]string{}
							}
							curEvent.PersistentDisposition["unset"] = append(curEvent.PersistentDisposition["unset"], dict.NormalizeDisposition(val))
						}
						popSection("unsetDisp")
					}
				case "transactionStatement", "certification":
					if curTxStmt || strings.Contains(strings.ToLower(val), "dscsa") {
						doc.HasDSCSAStmt = true
					}
				case "epcList", "childEPCs", "inputEPCList", "outputEPCList",
					"quantityList", "childQuantityList", "inputQuantityList", "outputQuantityList",
					"sourceList", "destinationList", "bizTransactionList", "ilmd", "readPoint", "bizLocation", "errorDeclaration", "correctiveEventIDs":
					popSection(name)
				case "ObjectEvent", "AggregationEvent", "TransactionEvent", "TransformationEvent", "AssociationEvent", "QuantityEvent":
					doc.Events = append(doc.Events, *curEvent)
					curEvent = nil
					sectionStack = sectionStack[:0]
				default:
					if curSection() == "ilmd" && curEvent.ILMD != nil && val != "" {
						if curEvent.ILMD.Extra == nil {
							curEvent.ILMD.Extra = map[string]string{}
						}
						curEvent.ILMD.Extra[name] = val
					}
				}
			}

			curText.Reset()
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	doc.HasSBDH = doc.Sender != "" && doc.Receiver != ""
	return doc, nil
}

func hasAncestor(stack []string, target string) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == target {
			return true
		}
	}
	return false
}

func parseJSONLD(raw []byte) (*Document, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("JSON-LD decode error: %w", err)
	}
	doc := &Document{
		SourceFormat:  FormatEPCIS20JSONLD,
		SchemaVersion: strField(root, "schemaVersion"),
		CreationDate:  strField(root, "creationDate"),
		Sender:        strField(root, "sender"),
		Receiver:      strField(root, "receiver"),
		DocumentID:    strField(root, "instanceIdentifier"),
	}
	if doc.SchemaVersion == "" {
		doc.SchemaVersion = "2.0"
	}
	if doc.Sender != "" && doc.Receiver != "" {
		doc.HasSBDH = true
	}

	if hdr, ok := root["epcisHeader"].(map[string]any); ok {
		if md, ok := hdr["epcisMasterData"].(map[string]any); ok {
			if vlist, ok := md["vocabularyList"].([]any); ok {
				for _, vAny := range vlist {
					vm, ok := vAny.(map[string]any)
					if !ok {
						continue
					}
					vt := strField(vm, "type")
					if els, ok := vm["vocabularyElementList"].([]any); ok {
						for _, elAny := range els {
							em, ok := elAny.(map[string]any)
							if !ok {
								continue
							}
							ve := VocabElement{
								Type:       vt,
								ID:         strField(em, "id"),
								Attributes: map[string]string{},
							}
							if attrs, ok := em["attributes"].([]any); ok {
								for _, aAny := range attrs {
									am, ok := aAny.(map[string]any)
									if !ok {
										continue
									}
									id := strField(am, "id")
									val := strField(am, "attribute")
									if id != "" {
										ve.Attributes[id] = val
									}
								}
							}
							doc.MasterData = append(doc.MasterData, ve)
						}
					}
				}
			}
		}
		if _, ok := hdr["dscsaStatement"]; ok {
			doc.HasDSCSAStmt = true
		}
	}
	if stmt := strField(root, "transactionStatement"); stmt != "" {
		doc.HasDSCSAStmt = true
	}
	if stmt := strField(root, "cbvmda:transactionStatement"); stmt != "" {
		doc.HasDSCSAStmt = true
	}

	body, ok := root["epcisBody"].(map[string]any)
	if !ok {
		return doc, nil
	}
	evList, ok := body["eventList"].([]any)
	if !ok {
		return doc, nil
	}
	for _, evAny := range evList {
		em, ok := evAny.(map[string]any)
		if !ok {
			continue
		}
		evType := strField(em, "type")
		if evType != "" && !isValidEventType(evType) {
			return nil, fmt.Errorf("invalid EPCIS event type %q", evType)
		}
		ev := Event{
			Type:                evType,
			EventID:             strField(em, "eventID"),
			EventTime:           strField(em, "eventTime"),
			EventTimeZoneOffset: strField(em, "eventTimeZoneOffset"),
			RecordTime:          strField(em, "recordTime"),
			Action:              strings.ToUpper(strField(em, "action")),
			BizStep:             dict.NormalizeBizStep(strField(em, "bizStep")),
			Disposition:         dict.NormalizeDisposition(strField(em, "disposition")),
			ParentID:            strField(em, "parentID"),
			TransformationID:    strField(em, "transformationID"),
			EPCList:             strSliceField(em, "epcList"),
			ChildEPCs:           strSliceField(em, "childEPCs"),
			InputEPCList:        strSliceField(em, "inputEPCList"),
			OutputEPCList:       strSliceField(em, "outputEPCList"),
		}
		if rp, ok := em["readPoint"].(map[string]any); ok {
			ev.ReadPoint = strField(rp, "id")
		}
		if bl, ok := em["bizLocation"].(map[string]any); ok {
			ev.BizLocation = strField(bl, "id")
		}
		var qErr error
		if ev.QuantityList, qErr = parseQtySlice(em["quantityList"]); qErr != nil {
			return nil, fmt.Errorf("invalid quantityList: %w", qErr)
		}
		if ev.ChildQuantityList, qErr = parseQtySlice(em["childQuantityList"]); qErr != nil {
			return nil, fmt.Errorf("invalid childQuantityList: %w", qErr)
		}
		if ev.InputQuantityList, qErr = parseQtySlice(em["inputQuantityList"]); qErr != nil {
			return nil, fmt.Errorf("invalid inputQuantityList: %w", qErr)
		}
		if ev.OutputQuantityList, qErr = parseQtySlice(em["outputQuantityList"]); qErr != nil {
			return nil, fmt.Errorf("invalid outputQuantityList: %w", qErr)
		}

		if btl, ok := em["bizTransactionList"].([]any); ok {
			for _, x := range btl {
				if m, ok := x.(map[string]any); ok {
					ev.BizTransactionList = append(ev.BizTransactionList, BizTransaction{
						Type:  dict.NormalizeBizTransType(strField(m, "type")),
						Value: strField(m, "bizTransaction"),
					})
				}
			}
		}
		if sl, ok := em["sourceList"].([]any); ok {
			for _, x := range sl {
				if m, ok := x.(map[string]any); ok {
					ev.SourceList = append(ev.SourceList, PartyRef{
						Type:  dict.NormalizeSourceDestType(strField(m, "type")),
						Value: strField(m, "source"),
					})
				}
			}
		}
		if dl, ok := em["destinationList"].([]any); ok {
			for _, x := range dl {
				if m, ok := x.(map[string]any); ok {
					ev.DestinationList = append(ev.DestinationList, PartyRef{
						Type:  dict.NormalizeSourceDestType(strField(m, "type")),
						Value: strField(m, "destination"),
					})
				}
			}
		}
		if pd, ok := em["persistentDisposition"].(map[string]any); ok {
			ev.PersistentDisposition = map[string][]string{}
			for _, op := range []string{"add", "set", "unset"} {
				if list := strSliceField(pd, op); len(list) > 0 {
					for i := range list {
						list[i] = dict.NormalizeDisposition(list[i])
					}
					ev.PersistentDisposition[op] = list
				}
			}
		}
		if ilmd, ok := em["ilmd"].(map[string]any); ok {
			ev.ILMD = &ILMD{Extra: map[string]string{}}
			for k, v := range ilmd {
				s := anyToString(v)
				switch {
				case strings.HasSuffix(k, "lotNumber"):
					ev.ILMD.LotNumber = s
				case strings.HasSuffix(k, "itemExpirationDate") || strings.HasSuffix(k, "expirationDate"):
					ev.ILMD.ExpirationDate = s
				default:
					ev.ILMD.Extra[k] = s
				}
			}
			if len(ev.ILMD.Extra) == 0 {
				ev.ILMD.Extra = nil
			}
		}
		if ed, ok := em["errorDeclaration"].(map[string]any); ok {
			ev.ErrorDeclaration = &ErrorDeclaration{
				DeclarationTime: strField(ed, "declarationTime"),
				Reason:          strField(ed, "reason"),
				CorrectiveIDs:   strSliceField(ed, "correctiveEventIDs"),
			}
		}
		if _, hasStmt := em["cbvmda:transactionStatement"]; hasStmt {
			doc.HasDSCSAStmt = true
		}
		doc.Events = append(doc.Events, ev)
	}
	return doc, nil
}

func parseQtySlice(raw any) ([]QuantityElement, error) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, nil
	}
	out := make([]QuantityElement, 0, len(arr))
	for _, x := range arr {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		qe := QuantityElement{
			EPCClass: strField(m, "epcClass"),
			UOM:      strField(m, "uom"),
		}
		if qs := anyToString(m["quantity"]); qs != "" {
			d, err := ParseExactDecimal(qs)
			if err != nil {
				return nil, fmt.Errorf("invalid quantity %q: %w", qs, err)
			}
			qe.Quantity = d
		}
		out = append(out, qe)
	}
	return out, nil
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return anyToString(v)
}

func anyToString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func strSliceField(m map[string]any, key string) []string {
	arr, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s := anyToString(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}
