# `epcislint`

Zero-dependency, zero-float pure-Go **GS1 EPCIS 1.2 / 2.0**, **FDA DSCSA**, **FDA FSMA 204**, and **GS1 Digital Link** validator, bidirectional converter, SSCC/SGTIN aggregation-tree debugger, deterministic redactor, CLI, GitHub Action, and stdio MCP server.

Companion hosted webhook gateway: **[epcishook.dev](https://epcishook.dev)** (managed AS2/SFTP/SMTP intake, HMAC webhooks, Ed25519 `/verify` receipts, and `joinhook` X12 856 reconciliation).

## Install

```bash
go install github.com/dnoe/epcislint/cmd/epcislint@latest
```

## Subcommands

```bash
epcislint check --profile dscsa|tracelink|mckesson|cencora|cardinal|fsma204|sunrise2027|standard file.xml
epcislint convert --to epcis2-jsonld --id-mode digital-link file.xml
epcislint tree --json file.xml
epcislint decode "(01)00300012345671(21)SN1001(17)280630(10)LOT2026A"
epcislint hash file.jsonld
epcislint redact file.xml > safe.xml
epcislint explain ERR_GLN_VOCAB_MISSING
epcislint mcp
```

## Security & Scope

- **Byte-0 XXE / DTD / Entity-Bomb Firewall** rejecting `<!DOCTYPE`, `<!ENTITY`, and nesting depth > 64.
- **Byte-0 Non-PHI Firewall** rejecting HL7 v2, FHIR Patient/Rx, X12 837/835/834, and explicit patient/SSN/MRN fields.
- **Zero-Float Core:** enforced by `nofloat_test.go` using exact `int64` scaled decimals.

## License

MIT License — Dan Noé (isomerica labs).
