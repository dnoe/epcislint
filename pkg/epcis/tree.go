package epcis

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dnoe/epcislint/pkg/dict"
	"github.com/dnoe/epcislint/pkg/gs1"
)

// TreeNode represents a node in the physical Pallet SSCC -> Case -> Item SGTIN hierarchy.
type TreeNode struct {
	ID             string      `json:"id"`
	Type           string      `json:"type"` // pallet/sscc, case/sgtin, item/sgtin, lgtin
	Commissioned   bool        `json:"commissioned"`
	Shipped        bool        `json:"shipped,omitempty"`
	Received       bool        `json:"received,omitempty"`
	LotNumber      string      `json:"lot_number,omitempty"`
	ExpirationDate string      `json:"expiration_date,omitempty"`
	LastBizStep    string      `json:"last_biz_step,omitempty"`
	Children       []*TreeNode `json:"children,omitempty"`
}

// HierarchyTree is the output of VerifyAggregation.
type HierarchyTree struct {
	OK              bool        `json:"ok"`
	TotalEPCs       int         `json:"total_epcs"`
	TotalPallets    int         `json:"total_pallets"`
	TotalItems      int         `json:"total_items"`
	CommissionedCnt int         `json:"commissioned_count"`
	ShippedCnt      int         `json:"shipped_count"`
	Roots           []*TreeNode `json:"roots"`
	Findings        []Finding   `json:"findings,omitempty"`
}

// VerifyAggregation walks EPCIS events chronologically and verifies commissioning, parent-child SSCC->SGTIN
// hierarchy integrity, duplicate parents, flipped hierarchies, chronology ordering, and orphan shipments.
func VerifyAggregation(doc *Document) HierarchyTree {
	out := HierarchyTree{OK: true}
	if doc == nil {
		return out
	}

	type epcMeta struct {
		commissioned bool
		commTime     time.Time
		hasCommTime  bool
		shipped      bool
		received     bool
		lot          string
		exp          string
		lastBizStep  string
		parent       string
		isContainer  bool
		isSSCC       bool
	}
	meta := map[string]*epcMeta{}
	getMeta := func(id string) *epcMeta {
		if m, ok := meta[id]; ok {
			return m
		}
		isSSCC := strings.Contains(id, ":sscc:") || strings.Contains(id, "/00/")
		m := &epcMeta{isSSCC: isSSCC}
		meta[id] = m
		return m
	}
	hasChildren := func(parentID string) bool {
		for _, m := range meta {
			if m.parent == parentID {
				return true
			}
		}
		return false
	}
	isAnc := func(candidateAnc, node string) bool {
		seen := map[string]bool{}
		cur := meta[node]
		for cur != nil && cur.parent != "" {
			if seen[cur.parent] {
				return true
			}
			seen[cur.parent] = true
			if cur.parent == candidateAnc {
				return true
			}
			cur = meta[cur.parent]
		}
		return false
	}

	for _, ev := range doc.Events {
		evTime, hasTime := parseEventTime(ev.EventTime)
		bs := dict.NormalizeBizStep(ev.BizStep)

		switch ev.Type {
		case "ObjectEvent":
			if ev.Action == "ADD" && bs == "commissioning" {
				for _, id := range ev.EPCList {
					m := getMeta(id)
					m.commissioned = true
					m.lastBizStep = bs
					if hasTime {
						m.commTime = evTime
						m.hasCommTime = true
					}
					if ev.ILMD != nil {
						if ev.ILMD.LotNumber != "" {
							m.lot = ev.ILMD.LotNumber
						}
						if ev.ILMD.ExpirationDate != "" {
							m.exp = ev.ILMD.ExpirationDate
						}
					}
				}
			} else if bs == "shipping" {
				for _, id := range ev.EPCList {
					m := getMeta(id)
					m.shipped = true
					m.lastBizStep = bs
					if !m.commissioned && !hasChildren(id) {
						out.Findings = append(out.Findings, Finding{
							Severity:    "warning",
							Code:        "ERR_AGG_ORPHAN_SHIPMENT",
							EventIndex:  ev.Index,
							Field:       "epcList",
							Message:     fmt.Sprintf("Shipping event references %s with no prior commissioning or packing event in document", id),
							Remediation: "Include commissioning/aggregation events or verify prior master batch.",
						})
					}
					if m.hasCommTime && hasTime && evTime.Before(m.commTime) {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_CHRONOLOGY_VIOLATION",
							EventIndex:  ev.Index,
							Field:       "eventTime",
							Message:     fmt.Sprintf("Shipping timestamp (%s) precedes commissioning of %s (%s)", ev.EventTime, id, m.commTime.UTC().Format(time.RFC3339)),
							Remediation: "Fix NTP clock skew and ensure Commissioning <= Packing <= Shipping.",
						})
					}
				}
			} else if bs == "receiving" {
				for _, id := range ev.EPCList {
					m := getMeta(id)
					m.received = true
					m.lastBizStep = bs
				}
			} else {
				for _, id := range ev.EPCList {
					m := getMeta(id)
					if bs != "" {
						m.lastBizStep = bs
					}
				}
			}

		case "AggregationEvent":
			if ev.ParentID == "" {
				continue
			}
			pm := getMeta(ev.ParentID)
			pm.isContainer = true
			if bs != "" {
				pm.lastBizStep = bs
			}

			if ev.Action == "ADD" {
				for _, cid := range ev.ChildEPCs {
					cm := getMeta(cid)
					// Flipped hierarchy: SSCC placed inside non-SSCC SGTIN parent, or direct cycle.
					if cm.isSSCC && !pm.isSSCC {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_FLIPPED_HIERARCHY",
							EventIndex:  ev.Index,
							Field:       "childEPCs",
							Message:     fmt.Sprintf("Container SSCC %s aggregated inside non-SSCC parent %s", cid, ev.ParentID),
							Remediation: "Put SSCC container in parentID and subordinate cases/items in childEPCs.",
						})
					}
					if cid == ev.ParentID || isAnc(cid, ev.ParentID) {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_FLIPPED_HIERARCHY",
							EventIndex:  ev.Index,
							Field:       "parentID",
							Message:     fmt.Sprintf("Cycle detected aggregating %s into %s", cid, ev.ParentID),
							Remediation: "Remove inverted parent/child reference.",
						})
						continue
					}
					if cm.parent != "" && cm.parent != ev.ParentID {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_DUPLICATE_PARENT",
							EventIndex:  ev.Index,
							Field:       "childEPCs",
							Message:     fmt.Sprintf("Child %s is already aggregated under parent %s (attempted re-parent to %s without DELETE)", cid, cm.parent, ev.ParentID),
							Remediation: "Emit an AggregationEvent action=DELETE (bizStep=unpacking) on the previous parent first.",
						})
					}
					if !cm.commissioned && !cm.isContainer && !cm.isSSCC {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_UNCOMMISSIONED_CHILD",
							EventIndex:  ev.Index,
							Field:       "childEPCs",
							Message:     fmt.Sprintf("Child EPC %s packed into %s without prior commissioning event", cid, ev.ParentID),
							Remediation: "Emit ObjectEvent action=ADD bizStep=commissioning before AggregationEvent.",
						})
					}
					if cm.hasCommTime && hasTime && evTime.Before(cm.commTime) {
						out.OK = false
						out.Findings = append(out.Findings, Finding{
							Severity:    "error",
							Code:        "ERR_AGG_CHRONOLOGY_VIOLATION",
							EventIndex:  ev.Index,
							Field:       "eventTime",
							Message:     fmt.Sprintf("Packing event (%s) precedes commissioning of %s (%s)", ev.EventTime, cid, cm.commTime.UTC().Format(time.RFC3339)),
							Remediation: "Verify event timestamps satisfy Commissioning <= Packing.",
						})
					}
					cm.parent = ev.ParentID
					if bs != "" {
						cm.lastBizStep = bs
					}
				}
			} else if ev.Action == "DELETE" {
				for _, cid := range ev.ChildEPCs {
					cm := getMeta(cid)
					if cm.parent == ev.ParentID {
						cm.parent = ""
					}
					if bs != "" {
						cm.lastBizStep = bs
					}
				}
			}
		}
	}

	// Build tree nodes deterministically.
	nodeMap := make(map[string]*TreeNode, len(meta))
	ids := make([]string, 0, len(meta))
	for id := range meta {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := meta[id]
		t := "item"
		if m.isSSCC {
			t = "sscc"
		} else if m.isContainer {
			t = "case"
		} else if strings.Contains(id, ":lgtin:") || (strings.Contains(id, "/10/") && !strings.Contains(id, "/21/")) {
			t = "lgtin"
		}
		if m.commissioned {
			out.CommissionedCnt++
		}
		if m.shipped {
			out.ShippedCnt++
		}
		if m.isSSCC {
			out.TotalPallets++
		} else if !m.isContainer {
			out.TotalItems++
		}
		nodeMap[id] = &TreeNode{
			ID:             id,
			Type:           t,
			Commissioned:   m.commissioned,
			Shipped:        m.shipped,
			Received:       m.received,
			LotNumber:      m.lot,
			ExpirationDate: m.exp,
			LastBizStep:    m.lastBizStep,
		}
	}
	for _, id := range ids {
		m := meta[id]
		n := nodeMap[id]
		if m.parent != "" && nodeMap[m.parent] != nil && m.parent != id {
			nodeMap[m.parent].Children = append(nodeMap[m.parent].Children, n)
		} else {
			out.Roots = append(out.Roots, n)
		}
	}
	out.TotalEPCs = len(meta)
	return out
}

// ReconcileASN compares serialized unit counts per GTIN-14 inside the hierarchy tree against expected ASN counts (e.g. X12 856).
func ReconcileASN(tree HierarchyTree, expectedByGTIN map[string]int) []Finding {
	actual := map[string]int{}
	var walk func(n *TreeNode)
	walk = func(n *TreeNode) {
		if n == nil {
			return
		}
		if len(n.Children) == 0 && n.Type == "item" {
			if g := gs1.ExtractGTIN14FromEPC(n.ID); g != "" {
				actual[g]++
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, r := range tree.Roots {
		walk(r)
	}
	var findings []Finding
	for gtin, want := range expectedByGTIN {
		got := actual[gtin]
		if got != want {
			findings = append(findings, Finding{
				Severity:    "error",
				Code:        "ERR_AGG_COUNT_MISMATCH",
				Field:       gtin,
				Message:     fmt.Sprintf("GTIN %s count mismatch: ASN expects %d serialized units, EPCIS tree contains %d", gtin, want, got),
				Remediation: "Reconcile missing or extra serials against X12 856 ASN via joinhook.",
			})
		}
	}
	return findings
}

func parseEventTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
