package redact

import (
	"strings"
	"testing"

	"github.com/dnoe/epcislint/pkg/gs1"
)

func TestRedactDeterministicAndPreservesMod10(t *testing.T) {
	in := `<epc>urn:epc:id:sgtin:0300012.034567.SECRET99</epc>
<epc>https://id.gs1.org/01/00300012345671/10/REALLOT/21/REALSN</epc>
<cbvmda:lotNumber>REALLOT</cbvmda:lotNumber>
<bizTransaction type="po">PO-REAL-123</bizTransaction>
<attribute id="urn:epcglobal:cbv:mda#name">Acme Pharma LLC</attribute>`

	r1 := Redact(in)
	r2 := Redact(in)
	if r1.Redacted != r2.Redacted || r1.Count == 0 {
		t.Fatalf("redaction not deterministic: %+v vs %+v", r1, r2)
	}
	for _, secret := range []string{"SECRET99", "REALLOT", "REALSN", "PO-REAL-123", "Acme Pharma LLC"} {
		if strings.Contains(r1.Redacted, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, r1.Redacted)
		}
	}
	// Verify Digital Link check digit stays valid
	idx := strings.Index(r1.Redacted, "/01/")
	if idx < 0 {
		t.Fatal("missing /01/ in redacted digital link")
	}
	gtin := r1.Redacted[idx+4 : idx+18]
	if ok, _, _ := gs1.ValidateMod10(gtin); !ok {
		t.Fatalf("redacted GTIN %s lost Mod-10 validity", gtin)
	}
}

func TestRedactAllIdentifiersAndDigitalLinkVariants(t *testing.T) {
	in := `<sbdh:Identifier Authority="GS1">0614141000012</sbdh:Identifier>
{"sender":"0614141000012","receiver":"0614141000029","attribute":"Secret Warehouse LLC"}
<epc>https://id.gs1.org/00/106141410000000019</epc>
<epc>https://id.gs1.org/414/0614141000012/254/DOCK99</epc>
<epc>https://id.gs1.org/01/00300012345671/21/SER987/10/LOTXYZ</epc>
<epc>https://id.gs1.org/01/00300012345671?10=QLOT42&amp;21=QSER42</epc>
<epc>urn:epc:id:sgln:0614141.00001.SITE7</epc>`

	r := Redact(in)
	for _, secret := range []string{"0614141000012", "0614141000029", "Secret Warehouse LLC", "106141410000000019", "DOCK99", "SER987", "LOTXYZ", "QLOT42", "QSER42", "SITE7"} {
		if strings.Contains(r.Redacted, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, r.Redacted)
		}
	}
	// Check redacted SSCC-18 and GLN-13 preserve Mod-10
	if idx := strings.Index(r.Redacted, "/00/"); idx >= 0 {
		sscc := r.Redacted[idx+4 : idx+22]
		if ok, _, _ := gs1.ValidateMod10(sscc); !ok {
			t.Errorf("redacted SSCC %s lost Mod-10 validity", sscc)
		}
	} else {
		t.Fatal("missing /00/ in redacted output")
	}
	if idx := strings.Index(r.Redacted, "/414/"); idx >= 0 {
		gln := r.Redacted[idx+5 : idx+18]
		if ok, _, _ := gs1.ValidateMod10(gln); !ok {
			t.Errorf("redacted GLN %s lost Mod-10 validity", gln)
		}
	} else {
		t.Fatal("missing /414/ in redacted output")
	}
}

func TestRedactCustomPrefixGRAIGIAINamespacesAndSalt(t *testing.T) {
	in := `https://track.acmemed.com/dl/01/00300012345671/21/REALSERIAL
<epc>urn:epc:id:sgtin:0300012.034567.SN1</epc>
<epc>https://id.gs1.org/01/00300012345671/21/SN1</epc>
<epc>urn:epc:id:grai:0614141.12345.RET99</epc>
<epc>urn:epc:id:giai:0614141.ASSET77</epc>
<ns1:lotNumber attr="x">PRIVLOT</ns1:lotNumber>
<epcis:bizTransaction type="po">PO-999</epcis:bizTransaction>
<cbvmda:itemExpirationDate>2028-04-15</cbvmda:itemExpirationDate>`

	r := Redact(in)
	for _, secret := range []string{"track.acmemed.com", "00300012345671", "REALSERIAL", "RET99", "ASSET77", "PRIVLOT", "PO-999", "2028-04-15"} {
		if strings.Contains(r.Redacted, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, r.Redacted)
		}
	}
	if !strings.Contains(r.Redacted, "https://id.gs1.org/01/") {
		t.Errorf("expected rewritten resolver host in output:\n%s", r.Redacted)
	}
	rs := RedactWithSalt(in, "ephemeral-salt-1")
	if rs.Redacted == r.Redacted {
		t.Errorf("expected RedactWithSalt to differ from unsalted Redact")
	}
}

func TestRedactMalformedLengthEPCURNs(t *testing.T) {
	cases := []struct {
		input   string
		secrets []string
		kind    string
		scheme  string
		seg1Len int
		seg2Len int
	}{
		{"urn:epc:id:sgtin:000000.0.0", nil, "id", "sgtin", 6, 1},
		{"urn:epc:id:sgtin:123456789012.1234567.SECRET", []string{"SECRET"}, "id", "sgtin", 12, 7},
		{"urn:epc:idpat:sgtin:000000.0.*", nil, "idpat", "sgtin", 6, 1},
		{"urn:epc:id:sscc:000000.00000", nil, "id", "sscc", 6, 5},
		{"urn:epc:id:sscc:123456789012.12345678901", nil, "id", "sscc", 12, 11},
		{"urn:epc:id:sgln:000000.0.0", nil, "id", "sgln", 6, 1},
		{"urn:epc:id:sgln:123456789012.123456.EXT9", []string{"EXT9"}, "id", "sgln", 12, 6},
		{"urn:epc:class:lgtin:000000.0.LOT1", []string{"LOT1"}, "class", "lgtin", 6, 1},
		{"urn:epc:class:lgtin:123456789012.1234567.LOT2", []string{"LOT2"}, "class", "lgtin", 12, 7},
		{"urn:epc:id:grai:000000.0.SN1", []string{"SN1"}, "id", "grai", 6, 1},
		{"urn:epc:id:grai:123456789012.123456.SN2", []string{"SN2"}, "id", "grai", 12, 6},
	}

	for _, tc := range cases {
		r1 := Redact(tc.input)
		if r1.Count == 0 {
			t.Errorf("expected Count > 0 for %q, got %+v", tc.input, r1)
		}
		for _, sec := range tc.secrets {
			if strings.Contains(r1.Redacted, sec) {
				t.Errorf("secret %q leaked in %q -> %q", sec, tc.input, r1.Redacted)
			}
		}
		prefix := "urn:epc:" + tc.kind + ":" + tc.scheme + ":"
		if !strings.HasPrefix(r1.Redacted, prefix) {
			t.Errorf("expected prefix %q for %q, got %q", prefix, tc.input, r1.Redacted)
			continue
		}
		parts := strings.Split(strings.TrimPrefix(r1.Redacted, prefix), ".")
		if len(parts) < 2 {
			t.Errorf("expected dot-separated segments for %q, got %q", tc.input, r1.Redacted)
			continue
		}
		if len(parts[0]) != tc.seg1Len || len(parts[1]) != tc.seg2Len {
			t.Errorf("segment lengths changed for %q -> %q: got (%d,%d), want (%d,%d)", tc.input, r1.Redacted, len(parts[0]), len(parts[1]), tc.seg1Len, tc.seg2Len)
		}
		// Re-redacting must not panic and must preserve match count.
		r2 := Redact(r1.Redacted)
		if r2.Count != r1.Count {
			t.Errorf("re-redact count drift for %q: r1=%d (%q), r2=%d (%q)", tc.input, r1.Count, r1.Redacted, r2.Count, r2.Redacted)
		}
	}

	// Valid SGTIN URN and Digital Link must still map to the same pseudonymized GTIN digits.
	urnRes := Redact("urn:epc:id:sgtin:0300012.034567.SN1")
	dlRes := Redact("https://id.gs1.org/01/00300012345671/21/SN1")
	urnParts := strings.Split(strings.TrimPrefix(urnRes.Redacted, "urn:epc:id:sgtin:"), ".")
	dlIdx := strings.Index(dlRes.Redacted, "/01/")
	if len(urnParts) != 3 || dlIdx < 0 {
		t.Fatalf("unexpected valid redaction outputs: urn=%q dl=%q", urnRes.Redacted, dlRes.Redacted)
	}
	urnGTIN13 := urnParts[1][:1] + urnParts[0] + urnParts[1][1:]
	dlGTIN14 := dlRes.Redacted[dlIdx+4 : dlIdx+18]
	if urnGTIN13 != dlGTIN14[:13] {
		t.Errorf("SGTIN and Digital Link pseudonymized GTIN diverged: urn=%q dl=%q", urnGTIN13, dlGTIN14)
	}
}
