package epcis

import (
	"errors"
	"strings"
	"testing"
)

const sampleValidDSCSA12XML = `<?xml version="1.0" encoding="UTF-8"?>
<epcis:EPCISDocument xmlns:epcis="urn:epcglobal:epcis:xsd:1" xmlns:sbdh="http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader" xmlns:cbvmda="urn:epcglobal:cbv:mda" schemaVersion="1.2" creationDate="2026-12-01T10:00:00Z">
  <EPCISHeader>
    <sbdh:StandardBusinessDocumentHeader>
      <sbdh:HeaderVersion>1.0</sbdh:HeaderVersion>
      <sbdh:Sender><sbdh:Identifier Authority="GS1">0614141000012</sbdh:Identifier></sbdh:Sender>
      <sbdh:Receiver><sbdh:Identifier Authority="GS1">0614141000029</sbdh:Identifier></sbdh:Receiver>
      <sbdh:DocumentIdentification><sbdh:InstanceIdentifier>DOC-2026-0001</sbdh:InstanceIdentifier></sbdh:DocumentIdentification>
    </sbdh:StandardBusinessDocumentHeader>
    <extension><EPCISMasterData><VocabularyList>
      <Vocabulary type="urn:epcglobal:epcis:vtype:Location"><VocabularyElementList>
        <VocabularyElement id="urn:epc:id:sgln:0614141.00001.0">
          <attribute id="urn:epcglobal:cbv:mda#name">Acme Pharma Plant 1</attribute>
        </VocabularyElement>
        <VocabularyElement id="urn:epc:id:sgln:0614141.00002.0">
          <attribute id="urn:epcglobal:cbv:mda#name">Apex Wholesale DC</attribute>
        </VocabularyElement>
      </VocabularyElementList></Vocabulary>
    </VocabularyList></EPCISMasterData></extension>
  </EPCISHeader>
  <EPCISBody><EventList>
    <ObjectEvent>
      <eventTime>2026-12-01T08:00:00Z</eventTime>
      <eventTimeZoneOffset>-05:00</eventTimeZoneOffset>
      <epcList>
        <epc>urn:epc:id:sgtin:0300012.034567.SN1001</epc>
        <epc>urn:epc:id:sgtin:0300012.034567.SN1002</epc>
      </epcList>
      <action>ADD</action>
      <bizStep>urn:epcglobal:cbv:bizstep:commissioning</bizStep>
      <disposition>urn:epcglobal:cbv:disp:active</disposition>
      <bizLocation><id>urn:epc:id:sgln:0614141.00001.0</id></bizLocation>
      <extension><ilmd>
        <cbvmda:lotNumber>LOT2026A</cbvmda:lotNumber>
        <cbvmda:itemExpirationDate>2028-06-30</cbvmda:itemExpirationDate>
      </ilmd></extension>
    </ObjectEvent>
    <AggregationEvent>
      <eventTime>2026-12-01T09:00:00Z</eventTime>
      <eventTimeZoneOffset>-05:00</eventTimeZoneOffset>
      <parentID>urn:epc:id:sscc:0614141.1234567890</parentID>
      <childEPCs>
        <epc>urn:epc:id:sgtin:0300012.034567.SN1001</epc>
        <epc>urn:epc:id:sgtin:0300012.034567.SN1002</epc>
      </childEPCs>
      <action>ADD</action>
      <bizStep>urn:epcglobal:cbv:bizstep:packing</bizStep>
      <disposition>urn:epcglobal:cbv:disp:in_progress</disposition>
      <bizLocation><id>urn:epc:id:sgln:0614141.00001.0</id></bizLocation>
    </AggregationEvent>
    <ObjectEvent>
      <eventTime>2026-12-01T10:00:00Z</eventTime>
      <eventTimeZoneOffset>-05:00</eventTimeZoneOffset>
      <epcList>
        <epc>urn:epc:id:sscc:0614141.1234567890</epc>
      </epcList>
      <action>OBSERVE</action>
      <bizStep>urn:epcglobal:cbv:bizstep:shipping</bizStep>
      <disposition>urn:epcglobal:cbv:disp:in_transit</disposition>
      <bizLocation><id>urn:epc:id:sgln:0614141.00001.0</id></bizLocation>
      <bizTransactionList>
        <bizTransaction type="urn:epcglobal:cbv:btt:po">PO-90042</bizTransaction>
      </bizTransactionList>
      <sourceList><source type="urn:epcglobal:cbv:sdt:owning_party">urn:epc:id:sgln:0614141.00001.0</source></sourceList>
      <destinationList><destination type="urn:epcglobal:cbv:sdt:owning_party">urn:epc:id:sgln:0614141.00002.0</destination></destinationList>
      <cbvmda:transactionStatement>DSCSA ATP Confirmed</cbvmda:transactionStatement>
    </ObjectEvent>
  </EventList></EPCISBody>
</epcis:EPCISDocument>`

func TestParseConvertRoundTripAndAudit(t *testing.T) {
	doc, err := Parse([]byte(sampleValidDSCSA12XML))
	if err != nil {
		t.Fatalf("Parse valid 1.2 XML failed: %v", err)
	}
	if doc.SourceFormat != FormatEPCIS12XML || len(doc.Events) != 3 || !doc.HasSBDH || !doc.HasDSCSAStmt {
		t.Fatalf("unexpected doc metadata: %+v", doc)
	}
	for _, prof := range []string{"dscsa", "tracelink", "mckesson", "cencora", "cardinal"} {
		rep := Audit(doc, prof)
		if !rep.OK || rep.ErrorCount != 0 {
			t.Errorf("profile %s failed valid doc: %+v", prof, rep)
		}
	}

	// Convert to EPCIS 2.0 JSON-LD with Digital Link IDs
	jsonld, err := Convert(doc, FormatEPCIS20JSONLD, IDModeDigitalLink)
	if err != nil {
		t.Fatalf("Convert JSON-LD failed: %v", err)
	}
	if !strings.Contains(string(jsonld), "https://id.gs1.org/01/") || !strings.Contains(string(jsonld), "https://id.gs1.org/00/") {
		t.Fatalf("expected Digital Link URIs in converted JSON-LD:\n%s", string(jsonld))
	}
	// Re-parse converted JSON-LD and convert back to 2.0 XML
	doc2, err := Parse(jsonld)
	if err != nil {
		t.Fatalf("re-parse JSON-LD failed: %v", err)
	}
	if doc2.SourceFormat != FormatEPCIS20JSONLD || len(doc2.Events) != 3 {
		t.Fatalf("re-parse metadata mismatch: %+v", doc2)
	}
	xml2, err := Convert(doc2, FormatEPCIS20XML, IDModeURN)
	if err != nil {
		t.Fatalf("Convert 2.0 XML failed: %v", err)
	}
	if !strings.Contains(string(xml2), "urn:epcglobal:epcis:xsd:2") || !strings.Contains(string(xml2), "urn:epc:id:sgtin:") {
		t.Fatalf("unexpected 2.0 XML:\n%s", string(xml2))
	}

	tree := VerifyAggregation(doc)
	if !tree.OK || tree.TotalPallets != 1 || tree.TotalItems != 2 || len(tree.Roots) != 1 {
		t.Fatalf("unexpected tree: %+v", tree)
	}
	if !strings.HasPrefix(doc.Events[0].EventHash, "ni:///sha-256;") {
		t.Fatalf("unexpected event hash: %s", doc.Events[0].EventHash)
	}
	if m := ReconcileASN(tree, map[string]int{"00300012345671": 2}); len(m) != 0 {
		t.Fatalf("unexpected ASN mismatch: %+v", m)
	}
	if m := ReconcileASN(tree, map[string]int{"00300012345671": 5}); len(m) != 1 || m[0].Code != "ERR_AGG_COUNT_MISMATCH" {
		t.Fatalf("expected ASN count mismatch, got %+v", m)
	}
}

func TestFirewallsXXEAndPHI(t *testing.T) {
	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><epcis:EPCISDocument/>`
	if _, err := Parse([]byte(xxe)); !errors.Is(err, ErrXXEForbidden) {
		t.Fatalf("expected ErrXXEForbidden, got %v", err)
	}
	fhir := `{"resourceType":"Patient","name":[{"family":"Doe"}]}`
	if _, err := Parse([]byte(fhir)); !errors.Is(err, ErrPHIProhibited) {
		// Note: InspectProlog rejects unknown format before PHI if no EPCISDocument marker; call EnforceNonPHI too
		if pErr := EnforceNonPHI([]byte(fhir)); !errors.Is(pErr, ErrPHIProhibited) {
			t.Fatalf("expected ErrPHIProhibited from EnforceNonPHI, got %v", pErr)
		}
	}
	epcisWithPHI := strings.Replace(sampleValidDSCSA12XML, "LOT2026A", "LOT</cbvmda:lotNumber><patientName>Jane Doe</patientName><cbvmda:lotNumber>X", 1)
	if _, err := Parse([]byte(epcisWithPHI)); !errors.Is(err, ErrPHIProhibited) {
		t.Fatalf("expected ErrPHIProhibited on EPCIS w/ patientName, got %v", err)
	}
	// Verify raw HL7, X12 837, FHIR JSON, FHIR XML, and namespaced PHI return ErrPHIProhibited directly from Parse.
	for name, payload := range map[string]string{
		"raw_hl7":         "MSH|^~\\&|PHARM|CLINIC|EHR|HOSP|20261201||OMP^O09|1|P|2.5\rPID|1||12345||Doe^Jane",
		"raw_x12_837":     "ISA*00* *00* *ZZ*A*ZZ*B*261201*1000*^*00501*1*0*P*:~ST*837*0001*005010X222A1~",
		"raw_fhir_json":   `{"resourceType":"Patient","name":[{"family":"Doe"}]}`,
		"raw_fhir_xml":    `<Patient xmlns="http://hl7.org/fhir"/>`,
		"ns_fhir_xml":     `<fhir:Patient><fhir:name>Doe</fhir:name></fhir:Patient>`,
		"ns_patient_name": `<?xml version="1.0"?><epcis:EPCISDocument xmlns:epcis="urn:epcglobal:epcis:xsd:1" schemaVersion="1.2"><hl7:patientName>Jane</hl7:patientName></epcis:EPCISDocument>`,
		"bom_fhir_json":   "\xEF\xBB\xBF" + `{"resourceType":"Patient"}`,
	} {
		if _, err := Parse([]byte(payload)); !errors.Is(err, ErrPHIProhibited) {
			t.Errorf("Parse(%s): expected ErrPHIProhibited, got %v", name, err)
		}
	}
	// UTF-16 BOM rejected with ErrInvalidEncoding.
	if _, err := Parse([]byte{0xFF, 0xFE, '<', 0, '?', 0}); !errors.Is(err, ErrInvalidEncoding) {
		t.Errorf("expected ErrInvalidEncoding on UTF-16 LE BOM, got %v", err)
	}
	// Deeply nested XML caught in single-pass parseXML.
	deep := strings.Repeat("<a>", MaxNestingDepth+2) + "x" + strings.Repeat("</a>", MaxNestingDepth+2)
	if _, err := Parse([]byte("<EPCISDocument>" + deep + "</EPCISDocument>")); !errors.Is(err, ErrDeepNesting) {
		t.Errorf("expected ErrDeepNesting on deep XML, got %v", err)
	}
}

func TestConvertSecurityAndSpecFixes(t *testing.T) {
	// 1. XML element injection via event type must fail.
	badType := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[{"type":"ObjectEvent x=\"1\"","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","action":"ADD"}]}}`
	if _, err := Parse([]byte(badType)); err == nil {
		t.Fatalf("expected error on injected event type in parseJSONLD")
	}
	if _, err := Convert(&Document{Events: []Event{{Type: `ObjectEvent x="1"`, EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00"}}}, FormatEPCIS20XML, IDModePreserve); err == nil {
		t.Fatalf("expected error on injected event type in renderXML")
	}

	// 2. XML tag injection via ILMD.Extra key must fail.
	if _, err := Convert(&Document{Events: []Event{{Type: "ObjectEvent", EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00", ILMD: &ILMD{Extra: map[string]string{"a><script": "x"}}}}}, FormatEPCIS20XML, IDModePreserve); err == nil {
		t.Fatalf("expected error on invalid ILMD XML tag name")
	}

	// 3. EPCIS 1.2 XML puts errorDeclaration inside baseExtension, preserves custom URIs, omits empty creationDate.
	doc := &Document{
		Events: []Event{{
			Type:                "ObjectEvent",
			EventTime:           "2026-12-01T08:00:00Z",
			EventTimeZoneOffset: "-05:00",
			EventID:             "ev-1",
			Action:              "ADD",
			BizStep:             "https://example.com/custom/step",
			BizTransactionList:  []BizTransaction{{Type: "https://example.com/btt/custom", Value: "X1"}},
			ErrorDeclaration:    &ErrorDeclaration{DeclarationTime: "2026-12-02T00:00:00Z", Reason: "did_not_occur"},
		}},
	}
	xml12, err := Convert(doc, FormatEPCIS12XML, IDModePreserve)
	if err != nil {
		t.Fatalf("Convert 1.2 XML failed: %v", err)
	}
	s := string(xml12)
	if strings.Contains(s, `creationDate=""`) {
		t.Errorf("empty creationDate emitted in 1.2 XML:\n%s", s)
	}
	if strings.Contains(s, "urn:epcglobal:cbv:bizstep:https://") || strings.Contains(s, "urn:epcglobal:cbv:btt:https://") {
		t.Errorf("custom URI double-prefixed in 1.2 XML:\n%s", s)
	}
	beStart := strings.Index(s, "<baseExtension>")
	beEnd := strings.Index(s, "</baseExtension>")
	edStart := strings.Index(s, "<errorDeclaration>")
	if beStart < 0 || beEnd < 0 || edStart < beStart || edStart > beEnd {
		t.Errorf("expected <errorDeclaration> inside <baseExtension> in 1.2 XML:\n%s", s)
	}

	// 4. 2.0-only AssociationEvent and persistentDisposition rejected for 1.2 XML.
	if _, err := Convert(&Document{Events: []Event{{Type: "AssociationEvent", EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00", Action: "ADD"}}}, FormatEPCIS12XML, IDModePreserve); err == nil {
		t.Errorf("expected error converting AssociationEvent to 1.2 XML")
	}
	if _, err := Convert(&Document{Events: []Event{{Type: "ObjectEvent", EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00", Action: "ADD", PersistentDisposition: map[string][]string{"set": {"active"}}}}}, FormatEPCIS12XML, IDModePreserve); err == nil {
		t.Errorf("expected error converting persistentDisposition to 1.2 XML")
	}

	// 5. ConvertWithOptions respects gcpLen.
	dlDoc := &Document{
		Sender: "0614141000012",
		Events: []Event{{
			Type:                "ObjectEvent",
			EventTime:           "2026-12-01T08:00:00Z",
			EventTimeZoneOffset: "-05:00",
			Action:              "ADD",
			EPCList:             []string{"https://id.gs1.org/01/00300012345671/21/SN1"},
		}},
	}
	out6, err := ConvertWithOptions(dlDoc, FormatEPCIS20XML, IDModeURN, 6)
	if err != nil {
		t.Fatalf("ConvertWithOptions gcpLen=6 failed: %v", err)
	}
	if !strings.Contains(string(out6), "urn:epc:id:sgtin:030001.0234567.SN1") {
		t.Errorf("expected 6-digit GCP split in URN, got:\n%s", string(out6))
	}
	if !strings.Contains(string(out6), "urn:epc:id:sgln:061414.100001.0") {
		t.Errorf("expected Sender transformed with gcpLen=6 in XML, got:\n%s", string(out6))
	}

	// 6. Scientific notation decimal parsing (zero floats).
	for _, tc := range []struct {
		in    string
		val   int64
		scale int
	}{
		{"1e3", 1000, 0},
		{"1.5e2", 150, 0},
		{"2.50E-2", 25, 3},
		{"0e10", 0, 0},
	} {
		d, err := ParseExactDecimal(tc.in)
		if err != nil || d.Value != tc.val || d.Scale != tc.scale {
			t.Errorf("ParseExactDecimal(%q) = (%+v, %v), want (%d, %d)", tc.in, d, err, tc.val, tc.scale)
		}
	}
}

func TestHashAuditAndTreeFixes(t *testing.T) {
	// Distinct quantity lists must produce distinct EventHash values.
	ev1 := Event{Type: "TransformationEvent", EventTime: "2026-12-01T09:00:00Z", EventTimeZoneOffset: "-05:00", InputQuantityList: []QuantityElement{{EPCClass: "urn:epc:class:lgtin:0614141.012345.L1", Quantity: ExactDecimal{Value: 10, Scale: 0, Raw: "10"}, UOM: "EA"}}}
	ev2 := Event{Type: "TransformationEvent", EventTime: "2026-12-01T09:00:00Z", EventTimeZoneOffset: "-05:00", InputQuantityList: []QuantityElement{{EPCClass: "urn:epc:class:lgtin:0614141.012345.L2", Quantity: ExactDecimal{Value: 10, Scale: 0, Raw: "10"}, UOM: "EA"}}}
	if ComputeEventHash(ev1) == ComputeEventHash(ev2) {
		t.Fatalf("expected distinct EventHash for distinct inputQuantityList")
	}
	// Canonical URN vs Digital Link must produce identical EventHash.
	hURN := ComputeEventHash(Event{Type: "ObjectEvent", EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00", Action: "ADD", EPCList: []string{"urn:epc:id:sgtin:0300012.034567.SN1"}})
	hDL := ComputeEventHash(Event{Type: "ObjectEvent", EventTime: "2026-12-01T08:00:00Z", EventTimeZoneOffset: "-05:00", Action: "ADD", EPCList: []string{"https://id.gs1.org/01/00300012345671/21/SN1"}})
	if hURN != hDL {
		t.Fatalf("expected identical EventHash for canonical URN vs DL: %s vs %s", hURN, hDL)
	}

	// TraceLink audit flags missing MasterData even when len(MasterData) == 0.
	noMD := &Document{
		Events: []Event{{
			Type:                "ObjectEvent",
			EventTime:           "2026-12-01T10:00:00Z",
			EventTimeZoneOffset: "-05:00",
			Action:              "OBSERVE",
			BizStep:             "shipping",
			BizLocation:         "urn:epc:id:sgln:0614141.00001.0",
			BizTransactionList:  []BizTransaction{{Type: "po", Value: "PO1"}},
			SourceList:          []PartyRef{{Type: "owning_party", Value: "urn:epc:id:sgln:0614141.00001.0"}},
			DestinationList:     []PartyRef{{Type: "owning_party", Value: "urn:epc:id:sgln:0614141.00002.0"}},
		}},
	}
	rep := Audit(noMD, "tracelink")
	foundMissingMD := false
	for _, f := range rep.Findings {
		if f.Code == "ERR_GLN_VOCAB_MISSING" {
			foundMissingMD = true
		}
	}
	if !foundMissingMD {
		t.Fatalf("expected ERR_GLN_VOCAB_MISSING when MasterData is empty under tracelink, got %+v", rep.Findings)
	}

	// SGTIN whose serial contains "/00/" must NOT be misclassified as SSCC.
	doc := &Document{
		Events: []Event{{
			Type:                "ObjectEvent",
			EventTime:           "2026-12-01T08:00:00",
			EventTimeZoneOffset: "-05:00",
			Action:              "ADD",
			BizStep:             "commissioning",
			EPCList:             []string{"https://id.gs1.org/01/00300012345671/21/ABC/00/XYZ"},
		}, {
			Type:                "ObjectEvent",
			EventTime:           "2026-12-01T12:00:00",
			EventTimeZoneOffset: "+00:00",
			Action:              "OBSERVE",
			BizStep:             "shipping",
			EPCList:             []string{"https://id.gs1.org/01/00300012345671/21/ABC/00/XYZ"},
		}},
	}
	tree := VerifyAggregation(doc)
	if tree.TotalPallets != 0 || tree.TotalItems != 1 {
		t.Fatalf("expected SGTIN with /00/ serial classified as item, got %+v", tree)
	}
	// 08:00-05:00 = 13:00Z, 12:00+00:00 = 12:00Z -> shipping precedes commissioning!
	foundChron := false
	for _, f := range tree.Findings {
		if f.Code == "ERR_AGG_CHRONOLOGY_VIOLATION" {
			foundChron = true
		}
	}
	if !foundChron {
		t.Fatalf("expected ERR_AGG_CHRONOLOGY_VIOLATION using eventTimeZoneOffset, got %+v", tree.Findings)
	}
}

func TestAggregationFaults(t *testing.T) {
	badAgg := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[
		{"type":"AggregationEvent","eventTime":"2026-12-01T09:00:00Z","eventTimeZoneOffset":"-05:00","parentID":"urn:epc:id:sscc:0614141.1234567890","childEPCs":["urn:epc:id:sgtin:0300012.034567.SN999"],"action":"ADD","bizStep":"packing","disposition":"in_progress"},
		{"type":"ObjectEvent","eventTime":"2026-12-01T10:00:00Z","eventTimeZoneOffset":"-05:00","epcList":["urn:epc:id:sgtin:0300012.034567.SN999"],"action":"ADD","bizStep":"commissioning","ilmd":{"cbvmda:lotNumber":"L1","cbvmda:itemExpirationDate":"2028-01-01"}}
	]}}`
	doc, err := Parse([]byte(badAgg))
	if err != nil {
		t.Fatalf("Parse badAgg failed: %v", err)
	}
	tree := VerifyAggregation(doc)
	if tree.OK {
		t.Fatalf("expected tree error for uncommissioned child")
	}
	foundUncomm := false
	for _, f := range tree.Findings {
		if f.Code == "ERR_AGG_UNCOMMISSIONED_CHILD" {
			foundUncomm = true
		}
	}
	if !foundUncomm {
		t.Fatalf("expected ERR_AGG_UNCOMMISSIONED_CHILD, got %+v", tree.Findings)
	}
}

func TestRoundTripDSCSAAndFSMA204AndAllFields(t *testing.T) {
	// 1. DSCSA 1.2 XML -> 2.0 JSON-LD -> 2.0 XML -> Audit with 0 errors
	d1, err := Parse([]byte(sampleValidDSCSA12XML))
	if err != nil {
		t.Fatalf("parse DSCSA 1.2: %v", err)
	}
	j2, err := Convert(d1, FormatEPCIS20JSONLD, IDModeDigitalLink)
	if err != nil {
		t.Fatalf("convert DSCSA 2.0 JSON-LD: %v", err)
	}
	d2, err := Parse(j2)
	if err != nil {
		t.Fatalf("re-parse DSCSA 2.0 JSON-LD: %v", err)
	}
	if !d2.HasDSCSAStmt {
		t.Fatalf("DSCSA transactionStatement lost in JSON-LD round-trip")
	}
	x2, err := Convert(d2, FormatEPCIS20XML, IDModeURN)
	if err != nil {
		t.Fatalf("convert DSCSA 2.0 XML: %v", err)
	}
	d3, err := Parse(x2)
	if err != nil {
		t.Fatalf("re-parse DSCSA 2.0 XML: %v", err)
	}
	if !d3.HasDSCSAStmt {
		t.Fatalf("DSCSA transactionStatement lost in 2.0 XML round-trip")
	}
	if rep := Audit(d3, "dscsa"); !rep.OK || rep.ErrorCount != 0 {
		t.Fatalf("DSCSA round-trip audit failed: %+v", rep)
	}

	// 2. FSMA 204 Transform + RecordTime + PersistentDisposition + ErrorDeclaration + ILMD.Extra
	fsma := `{
		"@context": ["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],
		"type": "EPCISDocument",
		"schemaVersion": "2.0",
		"epcisBody": {"eventList": [{
			"type": "TransformationEvent",
			"eventTime": "2026-12-01T09:00:00Z",
			"recordTime": "2026-12-01T09:01:00Z",
			"eventTimeZoneOffset": "-05:00",
			"bizStep": "transforming",
			"transformationID": "urn:uuid:11111111-2222-3333-4444-555555555555",
			"persistentDisposition": {"add": ["active"], "set": ["in_progress"], "unset": ["reserved"]},
			"errorDeclaration": {"declarationTime": "2026-12-02T00:00:00Z", "reason": "did_not_occur", "correctiveEventIDs": ["ev-fix-1"]},
			"inputQuantityList": [{"epcClass": "urn:epc:class:lgtin:0614141.012345.FARM-LOT-7", "quantity": 100.5, "uom": "KGM"}],
			"outputQuantityList": [{"epcClass": "urn:epc:class:lgtin:0614141.099999.BAG-LOT-9", "quantity": 200, "uom": "EA"}],
			"ilmd": {"cbvmda:lotNumber": "TLOT1", "farmCode": "FC-42"}
		}]}
	}`
	fd1, err := Parse([]byte(fsma))
	if err != nil {
		t.Fatalf("parse fsma: %v", err)
	}
	fxml, err := Convert(fd1, FormatEPCIS20XML, IDModeURN)
	if err != nil {
		t.Fatalf("convert fsma xml: %v", err)
	}
	fd2, err := Parse(fxml)
	if err != nil {
		t.Fatalf("re-parse fsma xml: %v", err)
	}
	if rep := Audit(fd2, "fsma204"); !rep.OK || rep.ErrorCount != 0 {
		t.Fatalf("FSMA 204 XML round-trip audit failed: %+v\nxml:\n%s", rep, string(fxml))
	}
	ev := fd2.Events[0]
	if ev.RecordTime != "2026-12-01T09:01:00Z" || ev.TransformationID == "" ||
		len(ev.PersistentDisposition["unset"]) != 1 || ev.ErrorDeclaration == nil ||
		len(ev.ErrorDeclaration.CorrectiveIDs) != 1 || ev.ILMD == nil || ev.ILMD.Extra["farmCode"] != "FC-42" {
		t.Fatalf("lost fields in XML round-trip: %+v", ev)
	}

	// 3. Bad Mod-10 check digit must NOT be laundered by Convert(..., IDModeURN)
	badCD := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[{"type":"ObjectEvent","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","epcList":["https://id.gs1.org/01/00300012345670/21/BAD"],"action":"ADD","bizStep":"commissioning"}]}}`
	bd, err := Parse([]byte(badCD))
	if err != nil {
		t.Fatalf("parse badCD: %v", err)
	}
	convBad, err := Convert(bd, FormatEPCIS20JSONLD, IDModeURN)
	if err != nil {
		t.Fatalf("convert badCD: %v", err)
	}
	if !strings.Contains(string(convBad), "https://id.gs1.org/01/00300012345670/21/BAD") {
		t.Fatalf("bad check digit was laundered during Convert: %s", string(convBad))
	}
}

func TestEmptySBDHAuditListsAndBadQtyDecimal(t *testing.T) {
	emptySBDH := `<?xml version="1.0"?><epcis:EPCISDocument xmlns:epcis="urn:epcglobal:epcis:xsd:1" xmlns:sbdh="http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader" schemaVersion="1.2"><EPCISHeader><sbdh:StandardBusinessDocumentHeader/></EPCISHeader><EPCISBody><EventList/></EPCISBody></epcis:EPCISDocument>`
	doc, err := Parse([]byte(emptySBDH))
	if err != nil {
		t.Fatalf("parse emptySBDH: %v", err)
	}
	if doc.HasSBDH {
		t.Fatalf("empty StandardBusinessDocumentHeader must not set HasSBDH=true")
	}

	badLists := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","sender":"0614141000019","epcisBody":{"eventList":[{"type":"TransformationEvent","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","inputEPCList":["not-an-epc"],"outputEPCList":["https://id.gs1.org/01/00300012345670/21/X"],"inputQuantityList":[{"epcClass":"bad-class","quantity":1,"uom":"EA"}]}]}}`
	bd, err := Parse([]byte(badLists))
	if err != nil {
		t.Fatalf("parse badLists: %v", err)
	}
	rep := Audit(bd, "standard")
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Field] = true
	}
	for _, field := range []string{"sbdh.sender", "inputEPCList", "outputEPCList", "inputQuantityList"} {
		if !seen[field] {
			t.Errorf("expected audit finding on field %q, got %+v", field, rep.Findings)
		}
	}

	badQty := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[{"type":"TransformationEvent","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","inputQuantityList":[{"epcClass":"urn:epc:class:lgtin:0614141.012345.L1","quantity":"not-a-number","uom":"EA"}]}]}}`
	if _, err := Parse([]byte(badQty)); err == nil {
		t.Fatalf("expected error on invalid JSON-LD quantity decimal")
	}
}

func TestVerifyAggregationOutOfOrderAndCanonicalIDs(t *testing.T) {
	// Valid shipment where packing (09:00) appears BEFORE commissioning (08:00) and mixes URN + Digital Link.
	outOfOrder := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[
		{"type":"AggregationEvent","eventTime":"2026-12-01T09:00:00Z","eventTimeZoneOffset":"-05:00","parentID":"https://id.gs1.org/00/106141412345678908","childEPCs":["https://id.gs1.org/01/00300012345671/21/SN42"],"action":"ADD","bizStep":"packing","disposition":"in_progress"},
		{"type":"ObjectEvent","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","epcList":["urn:epc:id:sgtin:0300012.034567.SN42"],"action":"ADD","bizStep":"commissioning","ilmd":{"cbvmda:lotNumber":"L1","cbvmda:itemExpirationDate":"2028-01-01"}},
		{"type":"ObjectEvent","eventTime":"2026-12-01T10:00:00Z","eventTimeZoneOffset":"-05:00","epcList":["urn:epc:id:sscc:0614141.1234567890"],"action":"OBSERVE","bizStep":"shipping"}
	]}}`
	doc, err := Parse([]byte(outOfOrder))
	if err != nil {
		t.Fatalf("parse outOfOrder: %v", err)
	}
	tree := VerifyAggregation(doc)
	if !tree.OK || len(tree.Findings) != 0 {
		t.Fatalf("expected valid tree for out-of-order mixed URN/DL doc, got %+v", tree)
	}
	if tree.TotalPallets != 1 || tree.TotalItems != 1 {
		t.Fatalf("expected 1 pallet & 1 item after canonicalization, got %+v", tree)
	}
}
