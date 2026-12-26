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
