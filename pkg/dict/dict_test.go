package dict

import "testing"

func TestDictionariesAndLookup(t *testing.T) {
	if !IsValidBizStep("shipping") || !IsValidBizStep(CBVBizStepPrefix+"packing") {
		t.Fatal("expected valid bizSteps")
	}
	if IsValidBizStep("bogus_step") {
		t.Fatal("unexpected valid bogus bizStep")
	}
	if !IsValidDisposition("in_progress") || !IsValidDisposition(CBVDispositionPrefix+"in_transit") {
		t.Fatal("expected valid dispositions")
	}
	if e, ok := Lookup("ERR_GLN_VOCAB_MISSING"); !ok || e.Category != "exception" {
		t.Fatalf("Lookup ERR_GLN_VOCAB_MISSING failed: %+v %v", e, ok)
	}
	if res := Search("tracelink", "exception"); len(res) < 2 {
		t.Fatalf("expected >=2 tracelink exception hits, got %d", len(res))
	}
	if len(Exceptions) < 20 {
		t.Fatalf("expected >=20 exceptions, got %d", len(Exceptions))
	}
}
