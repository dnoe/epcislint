package gs1

import (
	"strings"
	"testing"
)

func TestMod10AndGTIN14(t *testing.T) {
	cases := []struct {
		key  string
		want bool
		exp  byte
	}{
		{"00300012345671", true, '1'},
		{"00300012345670", false, '1'},
		{"106141410000000019", true, '9'}, // SSCC-18 check
		{"0614141000012", true, '2'},      // GLN-13
	}
	for _, tc := range cases {
		ok, exp, err := ValidateMod10(tc.key)
		if err != nil {
			t.Fatalf("ValidateMod10(%s): unexpected err %v", tc.key, err)
		}
		if ok != tc.want || exp != tc.exp {
			t.Errorf("ValidateMod10(%s) = (%v, %c), want (%v, %c)", tc.key, ok, exp, tc.want, tc.exp)
		}
	}
	// Verify computed SSCC check digit
	cd, err := ComputeMod10("10614141000000001")
	if err != nil {
		t.Fatal(err)
	}
	sscc := "10614141000000001" + string(cd)
	if ok, _, _ := ValidateMod10(sscc); !ok {
		t.Fatalf("computed SSCC %s failed validation", sscc)
	}
	gtin14, err := PadGTIN14("0300012345671")
	if err != nil || gtin14 != "00300012345671" {
		t.Fatalf("PadGTIN14 got (%q, %v)", gtin14, err)
	}
}

func TestEPCRoundTripURNAndDigitalLink(t *testing.T) {
	urn := "urn:epc:id:sgtin:0300012.034567.SN1001"
	p, err := ParseIdentifier(urn, 7)
	if err != nil {
		t.Fatalf("ParseIdentifier(%s): %v", urn, err)
	}
	if p.Type != "sgtin" || p.PrimaryAI != "01" || p.QualifierVal != "SN1001" {
		t.Fatalf("unexpected parsed sgtin: %+v", p)
	}
	if !strings.HasPrefix(p.DigitalLink, "https://id.gs1.org/01/"+p.PrimaryKey+"/21/SN1001") {
		t.Fatalf("unexpected digital link: %s", p.DigitalLink)
	}
	p2, err := ParseIdentifier(p.DigitalLink, 7)
	if err != nil {
		t.Fatalf("ParseIdentifier(DL): %v", err)
	}
	if p2.URN != urn || !p2.CheckDigitOK {
		t.Fatalf("round-trip mismatch: got %+v, want URN %s", p2, urn)
	}

	// SSCC
	ssccURN := "urn:epc:id:sscc:0614141.1234567890"
	ps, err := ParseIdentifier(ssccURN, 7)
	if err != nil {
		t.Fatalf("sscc parse: %v", err)
	}
	ps2, err := ParseIdentifier(ps.DigitalLink, 7)
	if err != nil || ps2.URN != ssccURN || !ps2.CheckDigitOK {
		t.Fatalf("sscc roundtrip: %+v %v", ps2, err)
	}

	// SGLN
	sglnURN := "urn:epc:id:sgln:0614141.00001.10"
	pl, err := ParseIdentifier(sglnURN, 7)
	if err != nil {
		t.Fatalf("sgln parse: %v", err)
	}
	pl2, err := ParseIdentifier(pl.DigitalLink, 7)
	if err != nil || pl2.URN != sglnURN || !pl2.CheckDigitOK {
		t.Fatalf("sgln roundtrip: %+v %v", pl2, err)
	}

	// LGTIN
	lgtinURN := "urn:epc:class:lgtin:0300012.034567.LOT2026A"
	pg, err := ParseIdentifier(lgtinURN, 7)
	if err != nil {
		t.Fatalf("lgtin parse: %v", err)
	}
	pg2, err := ParseIdentifier(pg.DigitalLink, 7)
	if err != nil || pg2.URN != lgtinURN {
		t.Fatalf("lgtin roundtrip: %+v %v", pg2, err)
	}
}

func TestParseBarcodeHumanAndFNC1(t *testing.T) {
	human := "(01)00300012345671(21)SN1001(17)280630(10)LOT2026A"
	r := ParseBarcode(human)
	if !r.Valid || len(r.Elements) != 4 {
		t.Fatalf("expected valid 4-element barcode, got: %+v", r)
	}
	if r.Elements[2].DisplayValue != "2028-06-30" {
		t.Fatalf("expected expiry 2028-06-30, got %s", r.Elements[2].DisplayValue)
	}
	if !strings.Contains(r.DigitalLink, "/01/00300012345671/10/LOT2026A/21/SN1001") {
		t.Fatalf("unexpected DigitalLink: %s", r.DigitalLink)
	}

	fnc1 := "]d2010030001234567121SN1001\x1d1728060010LOT2026A\x1d3102000125"
	r2 := ParseBarcode(fnc1)
	if !r2.Valid || r2.Symbology != "GS1 DataMatrix" || len(r2.Elements) != 5 {
		t.Fatalf("expected valid DataMatrix parse, got: %+v", r2)
	}
	if r2.Elements[2].DisplayValue != "2028-06-30" {
		t.Fatalf("expected DD=00 month-end 2028-06-30, got %s", r2.Elements[2].DisplayValue)
	}
	if r2.Elements[4].DisplayValue != "1.25 kg" {
		t.Fatalf("expected 1.25 kg, got %s", r2.Elements[4].DisplayValue)
	}

	bad := "(01)00300012345670(17)281301"
	r3 := ParseBarcode(bad)
	if r3.Valid || len(r3.Errors) < 2 {
		t.Fatalf("expected invalid GTIN+date errors, got: %+v", r3)
	}

	qr := "]Q3010030001234567121SNQR1"
	if !IsBarcodeInput(qr) {
		t.Fatalf("expected IsBarcodeInput(]Q3...) to be true")
	}
	rqr := ParseBarcode(qr)
	if !rqr.Valid || rqr.Symbology != "GS1 QR Code" {
		t.Fatalf("expected valid GS1 QR Code parse, got %+v", rqr)
	}
}

func TestParsedIDCheckDigitJSONString(t *testing.T) {
	id, err := ParseIdentifier("00300012345671", 7)
	if err != nil {
		t.Fatalf("ParseIdentifier: %v", err)
	}
	if id.CheckDigit != "1" {
		t.Fatalf("expected CheckDigit string \"1\", got %q", id.CheckDigit)
	}
}
