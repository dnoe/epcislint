package redact

import "testing"

func FuzzRedact(f *testing.F) {
	f.Add("urn:epc:id:sgtin:0300012.034567.SN1")
	f.Add("urn:epc:id:sgtin:000000.0.0")
	f.Add("urn:epc:idpat:sgtin:000000.0.*")
	f.Add("urn:epc:id:sscc:000000.00000")
	f.Add("urn:epc:id:sgln:000000.0.0")
	f.Add("urn:epc:class:lgtin:000000.0.LOT")
	f.Add("urn:epc:id:grai:000000.0.SN")
	f.Add("urn:epc:id:giai:0614141.ASSET77")
	f.Add("https://id.gs1.org/01/00300012345671/10/LOT1/21/SN1")
	f.Add("https://track.example.com/dl/01/00300012345671?10=L1&21=S1")

	f.Fuzz(func(t *testing.T, s string) {
		_ = Redact(s)
		_ = RedactWithSalt(s, "salt")
	})
}
