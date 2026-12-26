package epcis

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(sampleValidDSCSA12XML))
	f.Add([]byte(`{"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[]}}`))
	f.Add([]byte(`<!DOCTYPE foo><EPCISDocument/>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data)
		if err != nil || doc == nil {
			return
		}
		_ = Audit(doc, "dscsa")
		_ = VerifyAggregation(doc)
		_, _ = Convert(doc, FormatEPCIS20JSONLD, IDModeDigitalLink)
	})
}
