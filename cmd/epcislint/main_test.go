package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLISubcommandsAndMCP(t *testing.T) {
	sample := `{"@context":["https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld"],"type":"EPCISDocument","schemaVersion":"2.0","epcisBody":{"eventList":[
		{"type":"ObjectEvent","eventTime":"2026-12-01T08:00:00Z","eventTimeZoneOffset":"-05:00","epcList":["urn:epc:id:sgtin:0300012.034567.SN1"],"action":"ADD","bizStep":"commissioning","ilmd":{"cbvmda:lotNumber":"L1","cbvmda:itemExpirationDate":"2028-06-30"}}
	]}}`

	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--profile", "dscsa", "--json", "-"}, strings.NewReader(sample), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("check failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"convert", "--to", "epcis2-xml", "--id-mode", "digital-link", "-"}, strings.NewReader(sample), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "https://id.gs1.org/01/") {
		t.Fatalf("convert failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"decode", "--json", "(01)00300012345671(21)SN1(17)280630(10)LOT1"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "2028-06-30") {
		t.Fatalf("decode failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"explain", "ERR_GLN_VOCAB_MISSING"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "VocabularyElement") {
		t.Fatalf("explain failed code=%d out=%s", code, out.String())
	}

	// MCP stdio handshake + tools/call
	mcpIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"epcislint_explain","arguments":{"query":"packing"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"epcislint_decode","arguments":{"value":"]Q3010030001234567121SNQR1"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"epcislint_decode","arguments":{"value":"00300012345671","gcp_len":6}}}`,
	}, "\n") + "\n"
	out.Reset()
	code = run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "epcislint_check") || !strings.Contains(out.String(), "packing") {
		t.Fatalf("mcp failed code=%d out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "GS1 QR Code") {
		t.Fatalf("expected ]Q3 QR symbology in MCP decode output: %s", out.String())
	}
	if !strings.Contains(out.String(), `\"check_digit\": \"1\"`) {
		t.Fatalf("expected check_digit string \"1\" in MCP decode output: %s", out.String())
	}
	if !strings.Contains(out.String(), `\"company_prefix\": \"030001\"`) {
		t.Fatalf("expected gcp_len=6 company_prefix in MCP decode output: %s", out.String())
	}
}
