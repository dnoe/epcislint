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
	hl7 := "MSH|^~\\&|PHARM|CLINIC|EHR|HOSP|20261201||OMP^O09|1|P|2.5\rPID|1||12345||Doe^Jane"
	if err := EnforceNonPHI([]byte(hl7)); !errors.Is(err, ErrPHIProhibited) {
		t.Fatalf("expected ErrPHIProhibited on HL7, got %v", err)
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
