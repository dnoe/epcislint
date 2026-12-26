package dict

import "strings"

// Entry represents a single CBV 2.0, AI, or exception dictionary record.
type Entry struct {
	Code        string `json:"code"`
	Category    string `json:"category"` // bizStep, disposition, bizTransactionType, sourceDestType, ai, exception
	URN         string `json:"urn,omitempty"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediation string `json:"remediation,omitempty"`
}

const (
	CBVBizStepPrefix      = "urn:epcglobal:cbv:bizstep:"
	CBVDispositionPrefix  = "urn:epcglobal:cbv:disp:"
	CBVBizTransTypePrefix = "urn:epcglobal:cbv:btt:"
	CBVSrcDestPrefix      = "urn:epcglobal:cbv:sdt:"
)

// BizSteps lists standard GS1 CBV 2.0 bizStep identifiers.
var BizSteps = []Entry{
	{Code: "accepting", Category: "bizStep", URN: CBVBizStepPrefix + "accepting", Title: "Accepting", Description: "Object accepted into a party's possession or inventory after inspection."},
	{Code: "arriving", Category: "bizStep", URN: CBVBizStepPrefix + "arriving", Title: "Arriving", Description: "Transport asset or shipment arrives at a business location."},
	{Code: "assembling", Category: "bizStep", URN: CBVBizStepPrefix + "assembling", Title: "Assembling", Description: "Combining separate objects into a finished product or kit."},
	{Code: "collecting", Category: "bizStep", URN: CBVBizStepPrefix + "collecting", Title: "Collecting", Description: "Gathering objects (e.g., returned drugs or produce lots) for processing."},
	{Code: "commissioning", Category: "bizStep", URN: CBVBizStepPrefix + "commissioning", Title: "Commissioning", Description: "Assigning a serialized identifier (SGTIN/SSCC) to a newly manufactured or packed item."},
	{Code: "consigning", Category: "bizStep", URN: CBVBizStepPrefix + "consigning", Title: "Consigning", Description: "Handing custody of goods to a carrier without transferring ownership."},
	{Code: "creating_class_instance", Category: "bizStep", URN: CBVBizStepPrefix + "creating_class_instance", Title: "Creating Class Instance", Description: "Creating a lot/batch quantity instance for class-level traceability (FSMA 204)."},
	{Code: "cycle_counting", Category: "bizStep", URN: CBVBizStepPrefix + "cycle_counting", Title: "Cycle Counting", Description: "Observing objects during a warehouse inventory count."},
	{Code: "decommissioning", Category: "bizStep", URN: CBVBizStepPrefix + "decommissioning", Title: "Decommissioning", Description: "Permanently disassociating an EPC from a physical object."},
	{Code: "departing", Category: "bizStep", URN: CBVBizStepPrefix + "departing", Title: "Departing", Description: "Transport asset or shipment leaves a business location."},
	{Code: "destroying", Category: "bizStep", URN: CBVBizStepPrefix + "destroying", Title: "Destroying", Description: "Permanently destroying suspect, expired, or recalled serialized units."},
	{Code: "disassembling", Category: "bizStep", URN: CBVBizStepPrefix + "disassembling", Title: "Disassembling", Description: "Separating an assembled product back into constituent parts."},
	{Code: "dispensing", Category: "bizStep", URN: CBVBizStepPrefix + "dispensing", Title: "Dispensing", Description: "Dispenser provides a serialized drug product to a patient (DSCSA terminal step, zero PHI)."},
	{Code: "encoding", Category: "bizStep", URN: CBVBizStepPrefix + "encoding", Title: "Encoding", Description: "Writing an EPC identifier into an RFID tag or 2D DataMatrix barcode."},
	{Code: "entering_exiting", Category: "bizStep", URN: CBVBizStepPrefix + "entering_exiting", Title: "Entering / Exiting", Description: "Crossing a portal or dock-door boundary."},
	{Code: "holding", Category: "bizStep", URN: CBVBizStepPrefix + "holding", Title: "Holding", Description: "Temporarily retaining objects (e.g., quarantine or suspect-product hold)."},
	{Code: "inspecting", Category: "bizStep", URN: CBVBizStepPrefix + "inspecting", Title: "Inspecting", Description: "Checking product integrity, tamper seals, or DSCSA verification status."},
	{Code: "installing", Category: "bizStep", URN: CBVBizStepPrefix + "installing", Title: "Installing", Description: "Attaching a serialized component to a parent asset."},
	{Code: "killing", Category: "bizStep", URN: CBVBizStepPrefix + "killing", Title: "Killing", Description: "Rendering an RFID tag permanently unreadable."},
	{Code: "loading", Category: "bizStep", URN: CBVBizStepPrefix + "loading", Title: "Loading", Description: "Loading pallets/cases onto a conveyance."},
	{Code: "other", Category: "bizStep", URN: CBVBizStepPrefix + "other", Title: "Other", Description: "Business step outside standard CBV definitions."},
	{Code: "packing", Category: "bizStep", URN: CBVBizStepPrefix + "packing", Title: "Packing", Description: "Aggregating child SGTINs into a case or cases into a pallet SSCC."},
	{Code: "picking", Category: "bizStep", URN: CBVBizStepPrefix + "picking", Title: "Picking", Description: "Selecting items from inventory to fulfill an order."},
	{Code: "receiving", Category: "bizStep", URN: CBVBizStepPrefix + "receiving", Title: "Receiving", Description: "Receiving a shipment at the destination location (DSCSA/FSMA 204 KDE)."},
	{Code: "removing", Category: "bizStep", URN: CBVBizStepPrefix + "removing", Title: "Removing", Description: "Removing an object from a container or parent asset."},
	{Code: "repackaging", Category: "bizStep", URN: CBVBizStepPrefix + "repackaging", Title: "Repackaging", Description: "Repackaging trade items under a new GTIN/NDC or lot."},
	{Code: "repairing", Category: "bizStep", URN: CBVBizStepPrefix + "repairing", Title: "Repairing", Description: "Restoring a malfunctioning object."},
	{Code: "replacing", Category: "bizStep", URN: CBVBizStepPrefix + "replacing", Title: "Replacing", Description: "Swapping one serialized component for another."},
	{Code: "reserving", Category: "bizStep", URN: CBVBizStepPrefix + "reserving", Title: "Reserving", Description: "Allocating serialized inventory to an order."},
	{Code: "retail_selling", Category: "bizStep", URN: CBVBizStepPrefix + "retail_selling", Title: "Retail Selling", Description: "Point-of-sale checkout event (GS1 Sunrise 2027)."},
	{Code: "sampling", Category: "bizStep", URN: CBVBizStepPrefix + "sampling", Title: "Sampling", Description: "Pulling representative units for QA testing."},
	{Code: "sensor_reporting", Category: "bizStep", URN: CBVBizStepPrefix + "sensor_reporting", Title: "Sensor Reporting", Description: "Cold-chain temperature/humidity sensor telemetry observation (EPCIS 2.0)."},
	{Code: "shipping", Category: "bizStep", URN: CBVBizStepPrefix + "shipping", Title: "Shipping", Description: "Releasing shipment to carrier with sourceList/destinationList and bizTransactionList."},
	{Code: "staging_outbound", Category: "bizStep", URN: CBVBizStepPrefix + "staging_outbound", Title: "Staging Outbound", Description: "Moving packed pallets to an outbound dock lane."},
	{Code: "stock_taking", Category: "bizStep", URN: CBVBizStepPrefix + "stock_taking", Title: "Stock Taking", Description: "Full physical inventory audit."},
	{Code: "stocking", Category: "bizStep", URN: CBVBizStepPrefix + "stocking", Title: "Stocking", Description: "Putting received product into sellable shelf/bin stock."},
	{Code: "storing", Category: "bizStep", URN: CBVBizStepPrefix + "storing", Title: "Storing", Description: "Placing objects into warehouse storage."},
	{Code: "transforming", Category: "bizStep", URN: CBVBizStepPrefix + "transforming", Title: "Transforming", Description: "Consuming input lots to create new output lots (FSMA 204 transformation CTE)."},
	{Code: "transporting", Category: "bizStep", URN: CBVBizStepPrefix + "transporting", Title: "Transporting", Description: "Moving shipment between business locations."},
	{Code: "unloading", Category: "bizStep", URN: CBVBizStepPrefix + "unloading", Title: "Unloading", Description: "Unloading pallets/cases from a conveyance."},
	{Code: "unpacking", Category: "bizStep", URN: CBVBizStepPrefix + "unpacking", Title: "Unpacking", Description: "Disaggregating child items from a parent case or pallet SSCC."},
	{Code: "void_shipping", Category: "bizStep", URN: CBVBizStepPrefix + "void_shipping", Title: "Void Shipping", Description: "Canceling a previously recorded shipping event before handoff."},
}

// Dispositions lists standard GS1 CBV 2.0 disposition identifiers.
var Dispositions = []Entry{
	{Code: "active", Category: "disposition", URN: CBVDispositionPrefix + "active", Title: "Active", Description: "Commissioned object in active lifecycle."},
	{Code: "available", Category: "disposition", URN: CBVDispositionPrefix + "available", Title: "Available", Description: "Ready for picking or transfer."},
	{Code: "completeness_verified", Category: "disposition", URN: CBVDispositionPrefix + "completeness_verified", Title: "Completeness Verified", Description: "Parent container child count verified against scan."},
	{Code: "completeness_inferred", Category: "disposition", URN: CBVDispositionPrefix + "completeness_inferred", Title: "Completeness Inferred", Description: "Child list inferred from upstream aggregation data."},
	{Code: "conformant", Category: "disposition", URN: CBVDispositionPrefix + "conformant", Title: "Conformant", Description: "Passed QA or regulatory inspection."},
	{Code: "container_closed", Category: "disposition", URN: CBVDispositionPrefix + "container_closed", Title: "Container Closed", Description: "Case or pallet sealed after packing."},
	{Code: "container_open", Category: "disposition", URN: CBVDispositionPrefix + "container_open", Title: "Container Open", Description: "Case or pallet opened for picking or unpacking."},
	{Code: "damaged", Category: "disposition", URN: CBVDispositionPrefix + "damaged", Title: "Damaged", Description: "Physically damaged; not sellable."},
	{Code: "destroyed", Category: "disposition", URN: CBVDispositionPrefix + "destroyed", Title: "Destroyed", Description: "Permanently destroyed."},
	{Code: "dispensed", Category: "disposition", URN: CBVDispositionPrefix + "dispensed", Title: "Dispensed", Description: "Provided to an end patient/customer."},
	{Code: "disposed", Category: "disposition", URN: CBVDispositionPrefix + "disposed", Title: "Disposed", Description: "Disposed out of supply chain."},
	{Code: "encoded", Category: "disposition", URN: CBVDispositionPrefix + "encoded", Title: "Encoded", Description: "Identifier written to carrier."},
	{Code: "expired", Category: "disposition", URN: CBVDispositionPrefix + "expired", Title: "Expired", Description: "Past labeled expiration date."},
	{Code: "in_progress", Category: "disposition", URN: CBVDispositionPrefix + "in_progress", Title: "In Progress", Description: "Required by many DSCSA partners during packing/aggregation."},
	{Code: "in_transit", Category: "disposition", URN: CBVDispositionPrefix + "in_transit", Title: "In Transit", Description: "Standard disposition on shipping events."},
	{Code: "inactive", Category: "disposition", URN: CBVDispositionPrefix + "inactive", Title: "Inactive", Description: "Decommissioned or not currently active."},
	{Code: "mismatch_instance", Category: "disposition", URN: CBVDispositionPrefix + "mismatch_instance", Title: "Mismatch Instance", Description: "Serial number does not match expected instance."},
	{Code: "mismatch_class", Category: "disposition", URN: CBVDispositionPrefix + "mismatch_class", Title: "Mismatch Class", Description: "GTIN/lot does not match expected class."},
	{Code: "mismatch_quantity", Category: "disposition", URN: CBVDispositionPrefix + "mismatch_quantity", Title: "Mismatch Quantity", Description: "Physical count differs from expected quantity."},
	{Code: "needs_replacement", Category: "disposition", URN: CBVDispositionPrefix + "needs_replacement", Title: "Needs Replacement", Description: "Damaged/unreadable label requiring re-commissioning."},
	{Code: "non_conformant", Category: "disposition", URN: CBVDispositionPrefix + "non_conformant", Title: "Non-Conformant", Description: "Failed inspection; suspect under DSCSA."},
	{Code: "non_sellable_other", Category: "disposition", URN: CBVDispositionPrefix + "non_sellable_other", Title: "Non-Sellable (Other)", Description: "Excluded from sale for non-damage reasons."},
	{Code: "quarantined", Category: "disposition", URN: CBVDispositionPrefix + "quarantined", Title: "Quarantined", Description: "Segregated pending suspect-product investigation."},
	{Code: "recalled", Category: "disposition", URN: CBVDispositionPrefix + "recalled", Title: "Recalled", Description: "Subject to FDA/manufacturer recall."},
	{Code: "reserved", Category: "disposition", URN: CBVDispositionPrefix + "reserved", Title: "Reserved", Description: "Held for specific order."},
	{Code: "retail_sold", Category: "disposition", URN: CBVDispositionPrefix + "retail_sold", Title: "Retail Sold", Description: "Sold at POS."},
	{Code: "returned", Category: "disposition", URN: CBVDispositionPrefix + "returned", Title: "Returned", Description: "Returned by buyer/dispenser (requires DSCSA VRS verification if resold)."},
	{Code: "sellable_accessible", Category: "disposition", URN: CBVDispositionPrefix + "sellable_accessible", Title: "Sellable Accessible", Description: "Received, verified, and available for sale."},
	{Code: "sellable_not_accessible", Category: "disposition", URN: CBVDispositionPrefix + "sellable_not_accessible", Title: "Sellable Not Accessible", Description: "Saleable stock held in reserve location."},
	{Code: "stolen", Category: "disposition", URN: CBVDispositionPrefix + "stolen", Title: "Stolen", Description: "Reported stolen (illegitimate product alert)."},
	{Code: "unavailable", Category: "disposition", URN: CBVDispositionPrefix + "unavailable", Title: "Unavailable", Description: "Temporarily unavailable."},
	{Code: "unknown", Category: "disposition", URN: CBVDispositionPrefix + "unknown", Title: "Unknown", Description: "Status unknown pending reconciliation."},
}

// BizTransactionTypes lists standard CBV 2.0 business transaction types.
var BizTransactionTypes = []Entry{
	{Code: "bol", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "bol", Title: "Bill of Lading", Description: "Freight bill of lading reference."},
	{Code: "cert", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "cert", Title: "Certificate", Description: "Compliance or QA certificate reference."},
	{Code: "desadv", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "desadv", Title: "Despatch Advice / ASN", Description: "Advance Ship Notice (X12 856 / EDIFACT DESADV)."},
	{Code: "inv", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "inv", Title: "Invoice", Description: "Commercial invoice reference."},
	{Code: "pedigree", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "pedigree", Title: "Pedigree", Description: "Product pedigree reference."},
	{Code: "po", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "po", Title: "Purchase Order", Description: "Buyer purchase order (required on most DSCSA shipping events)."},
	{Code: "poc", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "poc", Title: "PO Confirmation", Description: "Seller confirmation of purchase order."},
	{Code: "prodorder", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "prodorder", Title: "Production Order", Description: "Manufacturing work order."},
	{Code: "recadv", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "recadv", Title: "Receiving Advice", Description: "Receiving confirmation reference."},
	{Code: "rma", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "rma", Title: "Return Merchandise Auth", Description: "Authorized return reference."},
	{Code: "testprd", Category: "bizTransactionType", URN: CBVBizTransTypePrefix + "testprd", Title: "Test Procedure", Description: "Laboratory or QA test procedure reference."},
}

// ApplicationIdentifiers lists core GS1-128 / DataMatrix Application Identifiers.
var ApplicationIdentifiers = []Entry{
	{Code: "00", Category: "ai", Title: "SSCC (18 digits)", Description: "Serial Shipping Container Code identifying a pallet, tote, or logistic unit (Mod-10)."},
	{Code: "01", Category: "ai", Title: "GTIN (14 digits)", Description: "Global Trade Item Number identifying a drug, case, or retail SKU (Mod-10)."},
	{Code: "02", Category: "ai", Title: "CONTENT GTIN (14 digits)", Description: "GTIN of trade items contained inside a logistic unit."},
	{Code: "10", Category: "ai", Title: "Batch / Lot (1–20 chars)", Description: "Variable-length lot number; terminate with FNC1 (0x1D) if followed by another AI."},
	{Code: "11", Category: "ai", Title: "Production Date (YYMMDD)", Description: "Manufacturing date. DD=00 means last day of month."},
	{Code: "13", Category: "ai", Title: "Packaging Date (YYMMDD)", Description: "Packaging date."},
	{Code: "15", Category: "ai", Title: "Best Before Date (YYMMDD)", Description: "Best-before quality date."},
	{Code: "17", Category: "ai", Title: "Expiration Date (YYMMDD)", Description: "DSCSA mandatory expiration date. DD=00 means last day of month."},
	{Code: "20", Category: "ai", Title: "Internal Variant (2 digits)", Description: "Product variant code."},
	{Code: "21", Category: "ai", Title: "Serial Number (1–20 chars)", Description: "DSCSA unique serialized identifier; variable length (requires FNC1 terminator)."},
	{Code: "30", Category: "ai", Title: "Variable Count (1–8 digits)", Description: "Count of variable-measure items."},
	{Code: "37", Category: "ai", Title: "Count of Trade Items (1–8 digits)", Description: "Number of units contained in a logistic unit."},
	{Code: "240", Category: "ai", Title: "Additional Item ID", Description: "Additional product identifier assigned by manufacturer."},
	{Code: "241", Category: "ai", Title: "Customer Part Number", Description: "Buyer-assigned SKU or part number."},
	{Code: "254", Category: "ai", Title: "GLN Extension", Description: "Location extension paired with AI (414)."},
	{Code: "310n", Category: "ai", Title: "Net Weight kg (6 digits)", Description: "n = decimal places (0–5). Stored as exact scaled int64."},
	{Code: "400", Category: "ai", Title: "Customer PO Number", Description: "Buyer purchase order number."},
	{Code: "410", Category: "ai", Title: "Ship-To GLN (13 digits)", Description: "Destination location Global Location Number (Mod-10)."},
	{Code: "414", Category: "ai", Title: "Physical Location GLN (13 digits)", Description: "Physical location identifier (Mod-10)."},
	{Code: "417", Category: "ai", Title: "Party GLN (13 digits)", Description: "Owning or transacting party GLN (Mod-10)."},
	{Code: "420", Category: "ai", Title: "Ship-To Postal Code", Description: "Domestic postal code."},
}

// Exceptions lists 24 real-world DSCSA, TraceLink, wholesaler, and FSMA 204 rejection/exception codes.
var Exceptions = []Entry{
	{Code: "ERR_XXE_FORBIDDEN", Category: "exception", Title: "DTD / Entity Declaration Rejected", Description: "Payload contains <!DOCTYPE or <!ENTITY, blocked at byte 0 to prevent XXE/entity-bomb attacks.", Remediation: "Strip DTD/entity declarations and re-submit canonical EPCIS XML or JSON-LD."},
	{Code: "ERR_PHI_PROHIBITED", Category: "exception", Title: "Healthcare PHI / HIPAA Marker Detected", Description: "Payload contains patient/prescription identifiers (FHIR Patient, HL7 PID/RXE, X12 837/835/834, SSN/MRN).", Remediation: "Remove all patient/prescription PHI; DSCSA EPCIS carries product GTIN/lot/expiry/serial and corporate GLNs only."},
	{Code: "ERR_INVALID_EPC_FORMAT", Category: "exception", Title: "Invalid EPC Format (TraceLink / GS1)", Description: "SGTIN, SSCC, or SGLN URI failed GS1 Pure Identity URN or Digital Link syntax parsing.", Remediation: "Check dot-delimited digit lengths (prefix+itemRef=13 for SGTIN, prefix+serialRef=17 for SSCC, prefix+locRef=12 for SGLN)."},
	{Code: "ERR_GTIN_CHECK_DIGIT", Category: "exception", Title: "GS1 Mod-10 Check Digit Mismatch", Description: "GTIN-14, SSCC-18, or GLN-13 check digit fails GS1 Modulo-10 verification.", Remediation: "Recompute check digit using epcislint decode or /tools/gs1-epcis-decoder."},
	{Code: "ERR_GLN_VOCAB_MISSING", Category: "exception", Title: "Missing MasterData VocabularyElement[@id] for GLN", Description: "A sourceList, destinationList, or bizLocation GLN is absent from EPCISMasterData VocabularyElement list (top TraceLink rejection).", Remediation: "Add the corresponding urn:epcglobal:epcis:vtype:Location or :Party entry with name and streetAddress to EPCISHeader."},
	{Code: "ERR_BIZSTEP_PACKING_REQ", Category: "exception", Title: "TraceLink bizStep:packing Required on Aggregation", Description: "AggregationEvent lacks bizStep=urn:epcglobal:cbv:bizstep:packing (or bare 'packing' in EPCIS 2.0).", Remediation: "Set bizStep to 'packing' on ADD events or 'unpacking' on DELETE events."},
	{Code: "ERR_DISP_IN_PROGRESS_REQ", Category: "exception", Title: "TraceLink disposition:in_progress Required", Description: "AggregationEvent packing step expects disposition 'in_progress' or 'container_closed'.", Remediation: "Set disposition to 'in_progress' or confirm partner profile expectation."},
	{Code: "ERR_AGG_UNCOMMISSIONED_CHILD", Category: "exception", Title: "Uncommissioned Child SGTIN in AggregationEvent", Description: "A child EPC was packed or shipped without a prior commissioning ObjectEvent (TraceLink 'Serial number not found').", Remediation: "Emit ObjectEvent action=ADD bizStep=commissioning before AggregationEvent."},
	{Code: "ERR_AGG_DUPLICATE_PARENT", Category: "exception", Title: "Duplicate Parent SSCC Aggregation", Description: "Child EPC is aggregated under two active parent containers without an intervening DELETE/unpacking event.", Remediation: "Emit DELETE on the prior parent or correct duplicate packing event."},
	{Code: "ERR_AGG_FLIPPED_HIERARCHY", Category: "exception", Title: "Flipped Parent/Child Hierarchy", Description: "An SSCC container appears inside childEPCs of an SGTIN item or creates a cycle.", Remediation: "Ensure SSCC/case containers occupy parentID and subordinate items occupy childEPCs."},
	{Code: "ERR_AGG_CHRONOLOGY_VIOLATION", Category: "exception", Title: "Out-of-Order EPCIS Event Chronology", Description: "Shipping or AggregationEvent timestamp precedes commissioning of one or more serialized units.", Remediation: "Verify NTP clock sync and event ordering (Commissioning <= Packing <= Shipping <= Receiving)."},
	{Code: "ERR_AGG_ORPHAN_SHIPMENT", Category: "exception", Title: "Orphan Shipping Event (No Commissioning / Packing)", Description: "Shipping ObjectEvent references a container or serial never commissioned or packed in the file.", Remediation: "Include full commissioning and aggregation events (or reference prior master batch)."},
	{Code: "ERR_AGG_COUNT_MISMATCH", Category: "exception", Title: "ASN / Expected Item Count Mismatch", Description: "Serialized unit count inside the aggregation tree does not match expected X12 856 ASN or PO line count.", Remediation: "Reconcile via joinhook or inspect missing serials in the tree debugger."},
	{Code: "ERR_MISSING_ILMD_LOT", Category: "exception", Title: "Missing ILMD lotNumber (DSCSA / FSMA 204)", Description: "Commissioning event omits extension/ilmd/lotNumber (batchLot).", Remediation: "Populate lotNumber in ILMD on commissioning ObjectEvent."},
	{Code: "ERR_MISSING_ILMD_EXPIRY", Category: "exception", Title: "Missing ILMD itemExpirationDate (DSCSA)", Description: "DSCSA commissioning event omits expirationDate (YYYY-MM-DD).", Remediation: "Populate itemExpirationDate in ISO YYYY-MM-DD format matching printed 2D DataMatrix AI (17)."},
	{Code: "ERR_MISSING_SBDH_PARTIES", Category: "exception", Title: "Missing SBDH Sender/Receiver Header", Description: "EPCIS 1.2/2.0 XML lacks StandardBusinessDocumentHeader Sender/Receiver GLN identifiers (McKesson/Cencora/Cardinal requirement).", Remediation: "Add StandardBusinessDocumentHeader with valid SGLN/GLN Sender, Receiver, and InstanceIdentifier."},
	{Code: "ERR_MISSING_BIZ_TRANSACTION", Category: "exception", Title: "Missing Purchase Order / DESADV Transaction Reference", Description: "Shipping event lacks bizTransactionList entry for PO ('po') or ASN ('desadv').", Remediation: "Add bizTransaction with type urn:epcglobal:cbv:btt:po on shipping events."},
	{Code: "ERR_MISSING_SOURCE_DEST", Category: "exception", Title: "Missing sourceList / destinationList on Shipping", Description: "DSCSA requires owning_party and possessing_party/location in both sourceList and destinationList.", Remediation: "Include owning_party and location SGLNs in both sourceList and destinationList."},
	{Code: "ERR_MISSING_DSCSA_STATEMENT", Category: "exception", Title: "Missing DSCSA Transaction Statement (TS)", Description: "DSCSA profile requires affirmative legal possession / Authorized Trading Partner statement reference.", Remediation: "Attach cbvmda:transactionStatement or DSCSA certification reference in EPCIS header/extension."},
	{Code: "ERR_MISSING_EVENT_TIMEZONE", Category: "exception", Title: "Missing eventTimeZoneOffset", Description: "Every EPCIS event requires an explicit UTC offset (e.g., -05:00 or +00:00).", Remediation: "Include eventTimeZoneOffset on every event element."},
	{Code: "ERR_INVALID_CBV_VALUE", Category: "exception", Title: "Non-Standard CBV bizStep or disposition", Description: "Value does not match GS1 CBV 2.0 vocabulary.", Remediation: "Replace with standard CBV 2.0 value or verify custom extension namespace."},
	{Code: "ERR_FSMA_MISSING_TLC", Category: "exception", Title: "FSMA 204 Missing Traceability Lot Code (TLC)", Description: "Shipping/receiving/transforming event lacks a lot-level LGTIN or ILMD lotNumber/TLC.", Remediation: "Provide LGTIN class EPC or ILMD lotNumber matching the Food Traceability List (FTL) product."},
	{Code: "ERR_FSMA_MISSING_TRANSFORM_IO", Category: "exception", Title: "FSMA 204 Transformation Missing Input/Output", Description: "TransformationEvent must declare both inputEPCList/inputQuantityList and outputEPCList/outputQuantityList.", Remediation: "Populate both input and output lot lists on TransformationEvent."},
	{Code: "ERR_SUNRISE_NOT_DIGITAL_LINK", Category: "exception", Title: "GS1 Sunrise 2027 Prefers Digital Link URI", Description: "Event uses legacy EPC URN rather than GS1 Digital Link URI (https://id.gs1.org/...).", Remediation: "Convert identifiers using epcislint convert --id-mode digital-link."},
}

// NormalizeBizStep returns the bare CBV 2.0 name (e.g., "shipping") for either bare or full URN form.
func NormalizeBizStep(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimPrefix(s, CBVBizStepPrefix)
}

// NormalizeDisposition returns the bare CBV 2.0 name (e.g., "in_transit") for either bare or full URN form.
func NormalizeDisposition(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimPrefix(s, CBVDispositionPrefix)
}

// NormalizeBizTransType returns the bare CBV 2.0 bizTransactionType (e.g., "po").
func NormalizeBizTransType(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimPrefix(s, CBVBizTransTypePrefix)
}

// NormalizeSourceDestType returns the bare CBV 2.0 sourceDestType (e.g., "owning_party").
func NormalizeSourceDestType(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimPrefix(s, CBVSrcDestPrefix)
}

var (
	bizStepSet     map[string]Entry
	dispositionSet map[string]Entry
	allByCode      map[string]Entry
)

func init() {
	bizStepSet = make(map[string]Entry, len(BizSteps))
	dispositionSet = make(map[string]Entry, len(Dispositions))
	allByCode = make(map[string]Entry, len(BizSteps)+len(Dispositions)+len(BizTransactionTypes)+len(ApplicationIdentifiers)+len(Exceptions))
	for _, e := range BizSteps {
		bizStepSet[e.Code] = e
		allByCode[strings.ToLower(e.Code)] = e
		allByCode[strings.ToLower(e.URN)] = e
	}
	for _, e := range Dispositions {
		dispositionSet[e.Code] = e
		allByCode[strings.ToLower(e.Code)] = e
		allByCode[strings.ToLower(e.URN)] = e
	}
	for _, e := range BizTransactionTypes {
		allByCode[strings.ToLower(e.Code)] = e
		allByCode[strings.ToLower(e.URN)] = e
	}
	for _, e := range ApplicationIdentifiers {
		allByCode[strings.ToLower(e.Code)] = e
	}
	for _, e := range Exceptions {
		allByCode[strings.ToLower(e.Code)] = e
	}
}

// IsValidBizStep reports whether raw matches a standard CBV 2.0 bizStep.
func IsValidBizStep(raw string) bool {
	_, ok := bizStepSet[NormalizeBizStep(raw)]
	return ok
}

// IsValidDisposition reports whether raw matches a standard CBV 2.0 disposition.
func IsValidDisposition(raw string) bool {
	_, ok := dispositionSet[NormalizeDisposition(raw)]
	return ok
}

// Lookup searches all dictionaries by code or URN (case-insensitive).
func Lookup(code string) (Entry, bool) {
	q := strings.ToLower(strings.TrimSpace(code))
	e, ok := allByCode[q]
	return e, ok
}

// Search returns entries matching substring q across code, title, description, and remediation.
func Search(q, category string) []Entry {
	ql := strings.ToLower(strings.TrimSpace(q))
	cl := strings.ToLower(strings.TrimSpace(category))
	var out []Entry
	appendList := func(list []Entry) {
		for _, e := range list {
			if cl != "" && strings.ToLower(e.Category) != cl {
				continue
			}
			if ql == "" ||
				strings.Contains(strings.ToLower(e.Code), ql) ||
				strings.Contains(strings.ToLower(e.Title), ql) ||
				strings.Contains(strings.ToLower(e.Description), ql) ||
				strings.Contains(strings.ToLower(e.Remediation), ql) {
				out = append(out, e)
			}
		}
	}
	appendList(Exceptions)
	appendList(BizSteps)
	appendList(Dispositions)
	appendList(BizTransactionTypes)
	appendList(ApplicationIdentifiers)
	return out
}
