package epcis

import (
	"fmt"
	"strings"

	"github.com/dnoe/epcislint/pkg/dict"
	"github.com/dnoe/epcislint/pkg/gs1"
)

// SupportedProfiles lists all supported validation/compliance profiles.
var SupportedProfiles = []string{
	"standard", "dscsa", "tracelink", "mckesson", "cencora", "cardinal", "fsma204", "sunrise2027",
}

// Audit runs GS1 structural, CBV 2.0, partner-specific (TraceLink/McKesson/Cencora/Cardinal),
// FDA DSCSA, FSMA 204, Sunrise 2027, and aggregation-tree checks.
func Audit(doc *Document, profile string) AuditReport {
	p := strings.ToLower(strings.TrimSpace(profile))
	if p == "" {
		p = "dscsa"
	}
	rep := AuditReport{
		OK:          true,
		Profile:     p,
		Format:      doc.SourceFormat,
		Version:     doc.SchemaVersion,
		EventsCount: len(doc.Events),
	}
	add := func(f Finding) {
		if f.Severity == "error" {
			rep.ErrorCount++
			rep.OK = false
		} else if f.Severity == "warning" {
			rep.WarnCount++
		}
		rep.Findings = append(rep.Findings, f)
	}

	isDSCSA := p == "dscsa" || p == "tracelink" || p == "mckesson" || p == "cencora" || p == "cardinal"
	vocabIDs := map[string]bool{}
	for _, ve := range doc.MasterData {
		vocabIDs[ve.ID] = true
		if parsed, err := gs1.ParseIdentifier(ve.ID, 7); err == nil {
			vocabIDs[parsed.PrimaryKey] = true
		}
	}

	if (p == "mckesson" || p == "cencora" || p == "cardinal") && !doc.HasSBDH {
		add(Finding{
			Severity:    "error",
			Code:        "ERR_MISSING_SBDH_PARTIES",
			Field:       "EPCISHeader",
			Message:     fmt.Sprintf("%s profile requires StandardBusinessDocumentHeader with Sender/Receiver GLNs", p),
			Remediation: "Add StandardBusinessDocumentHeader with GS1 Sender, Receiver, and InstanceIdentifier.",
		})
	}
	if isDSCSA && !doc.HasDSCSAStmt {
		add(Finding{
			Severity:    "warning",
			Code:        "ERR_MISSING_DSCSA_STATEMENT",
			Field:       "transactionStatement",
			Message:     "No explicit DSCSA Transaction Statement (TS) marker found in document",
			Remediation: "Attach cbvmda:transactionStatement or Authorized Trading Partner attestation reference.",
		})
	}

	checkID := func(evIdx int, field, raw string) {
		if raw == "" {
			return
		}
		parsed, err := gs1.ParseIdentifier(raw, 7)
		if err != nil {
			code := "ERR_INVALID_EPC_FORMAT"
			if strings.Contains(err.Error(), "check digit") {
				code = "ERR_GTIN_CHECK_DIGIT"
			}
			add(Finding{
				Severity:    "error",
				Code:        code,
				EventIndex:  evIdx,
				Field:       field,
				Message:     fmt.Sprintf("Invalid identifier %q: %v", raw, err),
				Remediation: "Verify GS1 Pure Identity URN or Digital Link syntax and Mod-10 check digit.",
			})
			return
		}
		if !parsed.CheckDigitOK {
			add(Finding{
				Severity:    "error",
				Code:        "ERR_GTIN_CHECK_DIGIT",
				EventIndex:  evIdx,
				Field:       field,
				Message:     fmt.Sprintf("GS1 Mod-10 check digit mismatch on %q (expected %s)", raw, parsed.CheckDigit),
				Remediation: "Recompute check digit using epcislint decode.",
			})
		}
		if p == "sunrise2027" && strings.HasPrefix(raw, "urn:epc:") {
			add(Finding{
				Severity:    "warning",
				Code:        "ERR_SUNRISE_NOT_DIGITAL_LINK",
				EventIndex:  evIdx,
				Field:       field,
				Message:     fmt.Sprintf("GS1 Sunrise 2027 recommends Digital Link URI instead of %s", raw),
				Remediation: "Convert with epcislint convert --id-mode digital-link.",
			})
		}
	}

	checkID(0, "sbdh.sender", doc.Sender)
	checkID(0, "sbdh.receiver", doc.Receiver)

	for _, ev := range doc.Events {
		if ev.EventTimeZoneOffset == "" {
			add(Finding{
				Severity:    "error",
				Code:        "ERR_MISSING_EVENT_TIMEZONE",
				EventIndex:  ev.Index,
				Field:       "eventTimeZoneOffset",
				Message:     "Event is missing eventTimeZoneOffset",
				Remediation: "Include UTC offset such as -05:00 or +00:00.",
			})
		}
		if ev.BizStep != "" && !dict.IsValidBizStep(ev.BizStep) {
			add(Finding{
				Severity:    "warning",
				Code:        "ERR_INVALID_CBV_VALUE",
				EventIndex:  ev.Index,
				Field:       "bizStep",
				Message:     fmt.Sprintf("Non-standard CBV 2.0 bizStep %q", ev.BizStep),
				Remediation: "Use a standard GS1 CBV 2.0 bizStep identifier.",
			})
		}
		if ev.Disposition != "" && !dict.IsValidDisposition(ev.Disposition) {
			add(Finding{
				Severity:    "warning",
				Code:        "ERR_INVALID_CBV_VALUE",
				EventIndex:  ev.Index,
				Field:       "disposition",
				Message:     fmt.Sprintf("Non-standard CBV 2.0 disposition %q", ev.Disposition),
				Remediation: "Use a standard GS1 CBV 2.0 disposition identifier.",
			})
		}

		checkID(ev.Index, "parentID", ev.ParentID)
		checkID(ev.Index, "readPoint", ev.ReadPoint)
		checkID(ev.Index, "bizLocation", ev.BizLocation)
		for _, id := range ev.EPCList {
			checkID(ev.Index, "epcList", id)
		}
		for _, id := range ev.ChildEPCs {
			checkID(ev.Index, "childEPCs", id)
		}
		for _, id := range ev.InputEPCList {
			checkID(ev.Index, "inputEPCList", id)
		}
		for _, id := range ev.OutputEPCList {
			checkID(ev.Index, "outputEPCList", id)
		}
		for _, q := range ev.QuantityList {
			checkID(ev.Index, "quantityList", q.EPCClass)
		}
		for _, q := range ev.ChildQuantityList {
			checkID(ev.Index, "childQuantityList", q.EPCClass)
		}
		for _, q := range ev.InputQuantityList {
			checkID(ev.Index, "inputQuantityList", q.EPCClass)
		}
		for _, q := range ev.OutputQuantityList {
			checkID(ev.Index, "outputQuantityList", q.EPCClass)
		}
		for _, s := range ev.SourceList {
			checkID(ev.Index, "sourceList", s.Value)
		}
		for _, d := range ev.DestinationList {
			checkID(ev.Index, "destinationList", d.Value)
		}

		// TraceLink master-data GLN vocabulary checks
		if p == "tracelink" || p == "dscsa" {
			checkVocab := func(field, gln string) {
				if gln == "" || len(doc.MasterData) == 0 {
					return
				}
				if vocabIDs[gln] {
					return
				}
				if parsed, err := gs1.ParseIdentifier(gln, 7); err == nil && vocabIDs[parsed.PrimaryKey] {
					return
				}
				sev := "warning"
				if p == "tracelink" {
					sev = "error"
				}
				add(Finding{
					Severity:    sev,
					Code:        "ERR_GLN_VOCAB_MISSING",
					EventIndex:  ev.Index,
					Field:       field,
					Message:     fmt.Sprintf("GLN %s not declared in EPCISMasterData VocabularyElement[@id]", gln),
					Remediation: "Add matching VocabularyElement with name and address in EPCISHeader.",
				})
			}
			checkVocab("bizLocation", ev.BizLocation)
			for _, s := range ev.SourceList {
				checkVocab("sourceList", s.Value)
			}
			for _, d := range ev.DestinationList {
				checkVocab("destinationList", d.Value)
			}
		}

		bs := dict.NormalizeBizStep(ev.BizStep)
		dp := dict.NormalizeDisposition(ev.Disposition)

		if ev.Type == "AggregationEvent" && ev.Action == "ADD" {
			if p == "tracelink" && bs != "packing" {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_BIZSTEP_PACKING_REQ",
					EventIndex:  ev.Index,
					Field:       "bizStep",
					Message:     fmt.Sprintf("TraceLink requires bizStep=packing for AggregationEvent ADD (got %q)", bs),
					Remediation: "Set bizStep to urn:epcglobal:cbv:bizstep:packing (or bare 'packing' in 2.0).",
				})
			}
			if p == "tracelink" && dp != "in_progress" && dp != "container_closed" {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_DISP_IN_PROGRESS_REQ",
					EventIndex:  ev.Index,
					Field:       "disposition",
					Message:     fmt.Sprintf("TraceLink requires disposition in_progress or container_closed for packing (got %q)", dp),
					Remediation: "Set disposition to in_progress.",
				})
			}
		}

		if isDSCSA && ev.Type == "ObjectEvent" && ev.Action == "ADD" && bs == "commissioning" {
			if ev.ILMD == nil || ev.ILMD.LotNumber == "" {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_MISSING_ILMD_LOT",
					EventIndex:  ev.Index,
					Field:       "ilmd.lotNumber",
					Message:     "DSCSA commissioning event is missing ILMD lotNumber",
					Remediation: "Populate lotNumber in ILMD matching printed 2D DataMatrix AI (10).",
				})
			}
			if ev.ILMD == nil || ev.ILMD.ExpirationDate == "" {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_MISSING_ILMD_EXPIRY",
					EventIndex:  ev.Index,
					Field:       "ilmd.itemExpirationDate",
					Message:     "DSCSA commissioning event is missing ILMD itemExpirationDate",
					Remediation: "Populate YYYY-MM-DD expiration date matching AI (17).",
				})
			}
		}

		if isDSCSA && bs == "shipping" {
			if len(ev.BizTransactionList) == 0 {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_MISSING_BIZ_TRANSACTION",
					EventIndex:  ev.Index,
					Field:       "bizTransactionList",
					Message:     "DSCSA shipping event missing bizTransactionList (po or desadv)",
					Remediation: "Add bizTransaction type='po' referencing the buyer purchase order.",
				})
			}
			if len(ev.SourceList) == 0 || len(ev.DestinationList) == 0 {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_MISSING_SOURCE_DEST",
					EventIndex:  ev.Index,
					Field:       "sourceList/destinationList",
					Message:     "DSCSA shipping event requires both sourceList and destinationList",
					Remediation: "Provide owning_party and possessing_party/location SGLNs in both lists.",
				})
			}
		}

		if p == "fsma204" {
			if ev.Type == "TransformationEvent" && (len(ev.InputEPCList)+len(ev.InputQuantityList) == 0 || len(ev.OutputEPCList)+len(ev.OutputQuantityList) == 0) {
				add(Finding{
					Severity:    "error",
					Code:        "ERR_FSMA_MISSING_TRANSFORM_IO",
					EventIndex:  ev.Index,
					Field:       "input/output",
					Message:     "FSMA 204 TransformationEvent requires both input and output lot lists",
					Remediation: "Populate inputQuantityList/inputEPCList and outputQuantityList/outputEPCList.",
				})
			}
			if bs == "shipping" || bs == "receiving" {
				hasTLC := ev.ILMD != nil && ev.ILMD.LotNumber != ""
				if !hasTLC {
					for _, q := range ev.QuantityList {
						if strings.Contains(q.EPCClass, ":lgtin:") || strings.Contains(q.EPCClass, "/10/") {
							hasTLC = true
							break
						}
					}
				}
				if !hasTLC {
					add(Finding{
						Severity:    "error",
						Code:        "ERR_FSMA_MISSING_TLC",
						EventIndex:  ev.Index,
						Field:       "quantityList/ilmd",
						Message:     "FSMA 204 KDE requires Traceability Lot Code (TLC) via LGTIN or ILMD lotNumber",
						Remediation: "Encode class EPC as urn:epc:class:lgtin:... or Digital Link /01/.../10/...",
					})
				}
			}
		}
	}

	tree := VerifyAggregation(doc)
	for _, f := range tree.Findings {
		add(f)
	}
	return rep
}
