package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dnoe/epcislint/pkg/dict"
	"github.com/dnoe/epcislint/pkg/epcis"
	"github.com/dnoe/epcislint/pkg/gs1"
	"github.com/dnoe/epcislint/pkg/redact"
)

const version = "0.1.1"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "epcislint %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "check":
		return cmdCheck(rest, stdin, stdout, stderr)
	case "convert":
		return cmdConvert(rest, stdin, stdout, stderr)
	case "tree":
		return cmdTree(rest, stdin, stdout, stderr)
	case "decode":
		return cmdDecode(rest, stdout, stderr)
	case "hash":
		return cmdHash(rest, stdin, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "mcp":
		return cmdMCP(stdin, stdout)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", cmd)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `epcislint — 100% offline zero-float GS1 EPCIS 1.2/2.0, DSCSA, FSMA 204 & Digital Link CLI/MCP

Usage:
  epcislint check   [--profile dscsa|tracelink|mckesson|cencora|cardinal|fsma204|sunrise2027|standard] [--strict] [--json] [file|-]
  epcislint convert [--to epcis2-jsonld|epcis2-xml|epcis12-xml] [--id-mode preserve|digital-link|urn] [file|-]
  epcislint tree    [--json] [file|-]
  epcislint decode  [--gcp-len 7] [--json] <urn|digital-link|barcode|gtin|sscc|gln>
  epcislint hash    [file|-]
  epcislint redact  [file|-]
  epcislint explain [--json] <code-or-query>
  epcislint mcp
  epcislint version`)
}

func readInput(paths []string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if len(paths) > 0 && paths[0] != "-" {
		f, err := os.Open(paths[0])
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, epcis.MaxPayloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > epcis.MaxPayloadBytes {
		return nil, epcis.ErrOversized
	}
	return raw, nil
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "dscsa", "validation profile")
	strict := fs.Bool("strict", false, "treat warnings as errors")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := epcis.Parse(raw)
	if err != nil {
		if *asJSON {
			writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		} else {
			fmt.Fprintf(stderr, "FAIL: %v\n", err)
		}
		return 1
	}
	rep := epcis.Audit(doc, *profile)
	failed := !rep.OK || (*strict && rep.WarnCount > 0)
	if *asJSON {
		writeJSON(stdout, rep)
	} else {
		status := "PASS"
		if failed {
			status = "FAIL"
		}
		fmt.Fprintf(stdout, "%s [%s/%s] profile=%s events=%d errors=%d warnings=%d\n",
			status, rep.Format, rep.Version, rep.Profile, rep.EventsCount, rep.ErrorCount, rep.WarnCount)
		for _, f := range rep.Findings {
			fmt.Fprintf(stdout, "  [%s] %s (event %d, %s): %s\n", strings.ToUpper(f.Severity), f.Code, f.EventIndex, f.Field, f.Message)
		}
	}
	if failed {
		return 1
	}
	return 0
}

func cmdConvert(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	to := fs.String("to", "epcis2-jsonld", "target format: epcis2-jsonld, epcis2-xml, epcis12-xml")
	idMode := fs.String("id-mode", "digital-link", "identifier mode: preserve, digital-link, urn")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := epcis.Parse(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse error: %v\n", err)
		return 1
	}
	out, err := epcis.Convert(doc, *to, *idMode)
	if err != nil {
		fmt.Fprintf(stderr, "convert error: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(out)
	return 0
}

func cmdTree(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tree", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON tree")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := epcis.Parse(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse error: %v\n", err)
		return 1
	}
	tree := epcis.VerifyAggregation(doc)
	if *asJSON {
		writeJSON(stdout, tree)
	} else {
		fmt.Fprintf(stdout, "Tree OK=%v epcs=%d pallets=%d items=%d commissioned=%d shipped=%d\n",
			tree.OK, tree.TotalEPCs, tree.TotalPallets, tree.TotalItems, tree.CommissionedCnt, tree.ShippedCnt)
		var printNode func(n *epcis.TreeNode, indent string)
		printNode = func(n *epcis.TreeNode, indent string) {
			fmt.Fprintf(stdout, "%s- [%s] %s (comm=%v ship=%v lot=%s exp=%s)\n",
				indent, n.Type, n.ID, n.Commissioned, n.Shipped, n.LotNumber, n.ExpirationDate)
			for _, c := range n.Children {
				printNode(c, indent+"  ")
			}
		}
		for _, r := range tree.Roots {
			printNode(r, "")
		}
		for _, f := range tree.Findings {
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(f.Severity), f.Code, f.Message)
		}
	}
	if !tree.OK {
		return 1
	}
	return 0
}

func cmdDecode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	gcpLen := fs.Int("gcp-len", 7, "GS1 Company Prefix length for bare/Digital Link keys")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) == 0 {
		fmt.Fprintln(stderr, "decode requires an identifier or GS1 barcode string")
		return 2
	}
	val := fs.Args()[0]
	if gs1.IsBarcodeInput(val) {
		res := gs1.ParseBarcode(val)
		if *asJSON {
			writeJSON(stdout, res)
		} else {
			fmt.Fprintf(stdout, "Valid=%v DigitalLink=%s\n", res.Valid, res.DigitalLink)
			for _, el := range res.Elements {
				fmt.Fprintf(stdout, "  (%s) %-30s = %s\n", el.AI, el.Label, el.DisplayValue)
			}
			for _, e := range res.Errors {
				fmt.Fprintf(stdout, "  ERROR: %s\n", e)
			}
		}
		if !res.Valid {
			return 1
		}
		return 0
	}
	id, err := gs1.ParseIdentifier(val, *gcpLen)
	if err != nil {
		fmt.Fprintf(stderr, "decode error: %v\n", err)
		return 1
	}
	if *asJSON {
		writeJSON(stdout, id)
	} else {
		fmt.Fprintf(stdout, "Type:         %s\nPrimaryKey:   %s (AI %s)\nCheckDigitOK: %v (expected %s)\nURN:          %s\nDigitalLink:  %s\n",
			id.Type, id.PrimaryKey, id.PrimaryAI, id.CheckDigitOK, id.CheckDigit, id.URN, id.DigitalLink)
	}
	if !id.CheckDigitOK {
		return 1
	}
	return 0
}

func cmdHash(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := readInput(args, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	doc, err := epcis.Parse(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse error: %v\n", err)
		return 1
	}
	for _, ev := range doc.Events {
		fmt.Fprintf(stdout, "%d\t%s\t%s\n", ev.Index, ev.Type, ev.EventHash)
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := readInput(args, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	res := redact.Redact(string(raw))
	fmt.Fprint(stdout, res.Redacted)
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) == 0 {
		fmt.Fprintln(stderr, "explain requires a code or search term")
		return 2
	}
	q := strings.Join(fs.Args(), " ")
	if e, ok := dict.Lookup(q); ok {
		if *asJSON {
			writeJSON(stdout, e)
		} else {
			fmt.Fprintf(stdout, "[%s] %s — %s\n%s\n", e.Category, e.Code, e.Title, e.Description)
			if e.Remediation != "" {
				fmt.Fprintf(stdout, "Fix: %s\n", e.Remediation)
			}
		}
		return 0
	}
	hits := dict.Search(q, "")
	if len(hits) == 0 {
		fmt.Fprintf(stderr, "no dictionary entries matching %q\n", q)
		return 1
	}
	if *asJSON {
		writeJSON(stdout, hits)
	} else {
		for _, e := range hits {
			fmt.Fprintf(stdout, "[%s] %s — %s: %s\n", e.Category, e.Code, e.Title, e.Description)
		}
	}
	return 0
}

// cmdMCP implements a minimal pure-stdlib stdio JSON-RPC 2.0 MCP server.
func cmdMCP(stdin io.Reader, stdout io.Writer) int {
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 64*1024), 20*1024*1024)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)

	tools := []map[string]any{
		{
			"name":        "epcislint_check",
			"description": "Validate EPCIS 1.2/2.0 XML or JSON-LD offline against DSCSA, TraceLink, McKesson, Cencora, Cardinal, FSMA 204, or Sunrise 2027 profiles.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"payload"}, "properties": map[string]any{"payload": map[string]any{"type": "string"}, "profile": map[string]any{"type": "string"}}},
		},
		{
			"name":        "epcislint_convert",
			"description": "Convert EPCIS documents between 1.2 XML, 2.0 JSON-LD, and 2.0 XML with Digital Link or URN identifiers.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"payload"}, "properties": map[string]any{"payload": map[string]any{"type": "string"}, "to": map[string]any{"type": "string"}, "id_mode": map[string]any{"type": "string"}}},
		},
		{
			"name":        "epcislint_tree",
			"description": "Verify SSCC -> Case -> SGTIN aggregation hierarchy integrity and chronology.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"payload"}, "properties": map[string]any{"payload": map[string]any{"type": "string"}}},
		},
		{
			"name":        "epcislint_decode",
			"description": "Decode GS1 SGTIN/SSCC/GLN URNs, Digital Link URIs, or GS1-128/DataMatrix barcode strings.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"value"}, "properties": map[string]any{"value": map[string]any{"type": "string"}, "gcp_len": map[string]any{"type": "integer"}}},
		},
		{
			"name":        "epcislint_redact",
			"description": "Deterministically redact EPCIS identifiers, lots, PO numbers, and party names preserving GS1 check digits.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"payload"}, "properties": map[string]any{"payload": map[string]any{"type": "string"}}},
		},
		{
			"name":        "epcislint_explain",
			"description": "Look up CBV 2.0 bizStep/disposition values, GS1 AIs, or DSCSA/TraceLink exception codes.",
			"inputSchema": map[string]any{"type": "object", "required": []string{"query"}, "properties": map[string]any{"query": map[string]any{"type": "string"}}},
		},
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		respond := func(result any, errObj any) {
			if req.ID == nil {
				return
			}
			msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
			if errObj != nil {
				msg["error"] = errObj
			} else {
				msg["result"] = result
			}
			_ = enc.Encode(msg)
		}
		switch req.Method {
		case "initialize":
			respond(map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "epcislint", "version": version},
			}, nil)
		case "notifications/initialized":
			continue
		case "tools/list":
			respond(map[string]any{"tools": tools}, nil)
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			pDec := json.NewDecoder(strings.NewReader(string(req.Params)))
			pDec.UseNumber()
			_ = pDec.Decode(&p)
			text, isErr := callMCPTool(p.Name, p.Arguments)
			respond(map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			}, nil)
		default:
			respond(nil, map[string]any{"code": -32601, "message": "method not found"})
		}
	}
	return 0
}

func callMCPTool(name string, args map[string]any) (string, bool) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "epcislint_check":
		doc, err := epcis.Parse([]byte(str("payload")))
		if err != nil {
			return err.Error(), true
		}
		prof := str("profile")
		if prof == "" {
			prof = "dscsa"
		}
		b, _ := json.MarshalIndent(epcis.Audit(doc, prof), "", "  ")
		return string(b), false
	case "epcislint_convert":
		doc, err := epcis.Parse([]byte(str("payload")))
		if err != nil {
			return err.Error(), true
		}
		to := str("to")
		if to == "" {
			to = "epcis2-jsonld"
		}
		idMode := str("id_mode")
		if idMode == "" {
			idMode = "digital-link"
		}
		out, err := epcis.Convert(doc, to, idMode)
		if err != nil {
			return err.Error(), true
		}
		return string(out), false
	case "epcislint_tree":
		doc, err := epcis.Parse([]byte(str("payload")))
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(epcis.VerifyAggregation(doc), "", "  ")
		return string(b), false
	case "epcislint_decode":
		v := str("value")
		if gs1.IsBarcodeInput(v) {
			b, _ := json.MarshalIndent(gs1.ParseBarcode(v), "", "  ")
			return string(b), false
		}
		gcpLen := 7
		switch rawLen := args["gcp_len"].(type) {
		case json.Number:
			if n, err := rawLen.Int64(); err == nil && n > 0 {
				gcpLen = int(n)
			}
		case int:
			if rawLen > 0 {
				gcpLen = rawLen
			}
		case int64:
			if rawLen > 0 {
				gcpLen = int(rawLen)
			}
		}
		id, err := gs1.ParseIdentifier(v, gcpLen)
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(id, "", "  ")
		return string(b), false
	case "epcislint_redact":
		b, _ := json.MarshalIndent(redact.Redact(str("payload")), "", "  ")
		return string(b), false
	case "epcislint_explain":
		hits := dict.Search(str("query"), "")
		b, _ := json.MarshalIndent(hits, "", "  ")
		return string(b), false
	default:
		return "unknown tool: " + name, true
	}
}
