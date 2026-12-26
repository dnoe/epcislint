package gs1

import "testing"

func FuzzParseIdentifier(f *testing.F) {
	f.Add("urn:epc:id:sgtin:0300012.034567.SN1001")
	f.Add("urn:epc:id:sscc:0614141.1234567890")
	f.Add("https://id.gs1.org/01/00300012345671/21/SN1001")
	f.Add("00300012345671")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseIdentifier(s, 7)
	})
}

func FuzzParseBarcode(f *testing.F) {
	f.Add("(01)00300012345671(21)SN1001(17)280630(10)LOT1")
	f.Add("]d2010030001234567121SN1001\x1d1728060010LOT1")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ParseBarcode(s)
	})
}
