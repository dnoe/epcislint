package conformance

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dnoe/epcislint/pkg/epcis"
)

func TestConformanceFixtures(t *testing.T) {
	mustPass := []struct{ file, profile string }{
		{"01_valid_dscsa_12.xml", "dscsa"},
		{"01_valid_dscsa_12.xml", "tracelink"},
		{"02_valid_epcis20.jsonld", "standard"},
		{"08_fsma204_transform.jsonld", "fsma204"},
		{"10_sunrise2027_digital_link.jsonld", "sunrise2027"},
		{"11_epcis20_xml.xml", "standard"},
	}
	for _, tc := range mustPass {
		raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := epcis.Parse(raw)
		if err != nil {
			t.Fatalf("%s parse failed: %v", tc.file, err)
		}
		rep := epcis.Audit(doc, tc.profile)
		if !rep.OK {
			t.Errorf("%s (%s) unexpectedly failed: %+v", tc.file, tc.profile, rep.Findings)
		}
	}

	mustErrCode := []struct{ file, profile, code string }{
		{"03_tracelink_gln_missing.xml", "tracelink", "ERR_GLN_VOCAB_MISSING"},
		{"04_uncommissioned_child.jsonld", "dscsa", "ERR_AGG_UNCOMMISSIONED_CHILD"},
		{"05_flipped_hierarchy.jsonld", "dscsa", "ERR_AGG_FLIPPED_HIERARCHY"},
		{"06_duplicate_parent.jsonld", "dscsa", "ERR_AGG_DUPLICATE_PARENT"},
		{"07_chronology_violation.jsonld", "dscsa", "ERR_AGG_CHRONOLOGY_VIOLATION"},
		{"09_fsma204_missing_tlc.jsonld", "fsma204", "ERR_FSMA_MISSING_TLC"},
		{"15_bad_gtin_check_digit.jsonld", "standard", "ERR_GTIN_CHECK_DIGIT"},
	}
	for _, tc := range mustErrCode {
		raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := epcis.Parse(raw)
		if err != nil {
			t.Fatalf("%s parse failed: %v", tc.file, err)
		}
		rep := epcis.Audit(doc, tc.profile)
		found := false
		for _, f := range rep.Findings {
			if f.Code == tc.code {
				found = true
			}
		}
		if !found {
			t.Errorf("%s (%s) expected code %s, got %+v", tc.file, tc.profile, tc.code, rep.Findings)
		}
	}

	parseErrs := []struct {
		file string
		err  error
	}{
		{"12_xxe_bomb.xml", epcis.ErrXXEForbidden},
		{"13_deep_nesting.xml", epcis.ErrDeepNesting},
		{"14_phi_hipaa_blocked.jsonld", epcis.ErrPHIProhibited},
	}
	for _, tc := range parseErrs {
		raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := epcis.Parse(raw); !errors.Is(err, tc.err) {
			t.Errorf("%s: got %v, want %v", tc.file, err, tc.err)
		}
	}
}
