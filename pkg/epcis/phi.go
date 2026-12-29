package epcis

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
)

// ErrPHIProhibited is returned by the byte-0 non-PHI / non-HIPAA firewall.
var ErrPHIProhibited = errors.New("ERR_PHI_PROHIBITED")

type phiRule struct {
	name string
	re   *regexp.Regexp
}

var phiRules = []phiRule{
	{"hl7_v2_pid_rxe", regexp.MustCompile(`(?m)^(MSH\|[^\r\n]*|PID\||RXE\||ORC\|)`)},
	{"fhir_patient_or_rx", regexp.MustCompile(`"resourceType"\s*:\s*"(Patient|MedicationRequest|MedicationDispense|DiagnosticReport|Observation|Encounter|Claim)"`)},
	{"fhir_xml_patient", regexp.MustCompile(`<(?:[A-Za-z_][\w.-]*:)?(Patient|MedicationRequest|MedicationDispense|Prescription)(\s|>|/)`)},
	{"x12_hipaa_set", regexp.MustCompile(`ST\*(270|271|276|277|278|834|835|837)\*`)},
	{"x12_hipaa_guide", regexp.MustCompile(`(005010X22|005010X27|005010X218|005010X306|004010X09)`)},
	{"explicit_phi_field", regexp.MustCompile(`(?i)(<(?:[A-Za-z_][\w.-]*:)?|\")(patientName|patient_name|patientDOB|patient_dob|patientId|patient_id|medicalRecordNumber|mrn|prescriptionNumber|rxNumber|socialSecurityNumber|ssn)(>|\s|:|\"|=|/)`)},
	{"ssn_pattern_tagged", regexp.MustCompile(`(?i)(ssn|social.?security)[^0-9]{0,12}\d{3}-\d{2}-\d{4}`)},
}

// EnforceNonPHI scans raw EPCIS bytes before full parsing and rejects healthcare PHI / HIPAA payloads
// so epcishook remains strictly scoped to product-level DSCSA/FSMA supply-chain telemetry.
func EnforceNonPHI(raw []byte) error {
	// Bound scan to full document (max 16 MiB already enforced by InspectProlog).
	sample := bytes.TrimSpace(raw)
	sample = bytes.TrimPrefix(sample, []byte{0xEF, 0xBB, 0xBF})
	sample = bytes.TrimSpace(sample)
	if len(sample) == 0 {
		return nil
	}
	for _, rule := range phiRules {
		if rule.re.Match(sample) {
			return fmt.Errorf("%w: prohibited healthcare/PHI marker detected (%s); DSCSA EPCIS carries product GTIN/lot/expiry/serial and corporate GLNs only", ErrPHIProhibited, rule.name)
		}
	}
	return nil
}
