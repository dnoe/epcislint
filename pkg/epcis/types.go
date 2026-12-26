package epcis

const (
	FormatEPCIS12XML    = "epcis12_xml"
	FormatEPCIS20XML    = "epcis20_xml"
	FormatEPCIS20JSONLD = "epcis20_jsonld"

	IDModePreserve    = "preserve"
	IDModeDigitalLink = "digital-link"
	IDModeURN         = "urn"
)

// Document is the canonical internal representation of an EPCIS 1.2 or 2.0 document.
type Document struct {
	SourceFormat    string         `json:"source_format"`
	SchemaVersion   string         `json:"schema_version"`
	CreationDate    string         `json:"creation_date,omitempty"`
	Sender          string         `json:"sender,omitempty"`
	Receiver        string         `json:"receiver,omitempty"`
	DocumentID      string         `json:"document_id,omitempty"`
	HasSBDH         bool           `json:"has_sbdh"`
	HasDSCSAStmt    bool           `json:"has_dscsa_statement,omitempty"`
	MasterData      []VocabElement `json:"master_data,omitempty"`
	Events          []Event        `json:"events"`
	TotalEventUnits int            `json:"total_event_units"`
}

// VocabElement represents a MasterData VocabularyElement (e.g., Location or Party GLN).
type VocabElement struct {
	Type       string            `json:"type"`
	ID         string            `json:"id"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// QuantityElement represents a lot/class quantity with exact zero-float decimal representation.
type QuantityElement struct {
	EPCClass string       `json:"epc_class"`
	Quantity ExactDecimal `json:"quantity"`
	UOM      string       `json:"uom,omitempty"`
}

// BizTransaction links an EPCIS event to a PO, Invoice, DESADV/ASN, BOL, etc.
type BizTransaction struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// PartyRef represents a sourceList or destinationList entry.
type PartyRef struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ILMD captures Instance/Lot Master Data (DSCSA lotNumber + itemExpirationDate).
type ILMD struct {
	LotNumber      string            `json:"lot_number,omitempty"`
	ExpirationDate string            `json:"expiration_date,omitempty"`
	Extra          map[string]string `json:"extra,omitempty"`
}

// ErrorDeclaration records EPCIS 1.2/2.0 corrective error declarations.
type ErrorDeclaration struct {
	DeclarationTime string   `json:"declaration_time,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	CorrectiveIDs   []string `json:"corrective_event_ids,omitempty"`
}

// Event is the canonical representation of Object, Aggregation, Quantity, Transaction, Transformation, or Association events.
type Event struct {
	Index                 int                 `json:"index"`
	Type                  string              `json:"type"` // ObjectEvent, AggregationEvent, TransactionEvent, TransformationEvent, AssociationEvent, QuantityEvent
	EventID               string              `json:"event_id,omitempty"`
	EventTime             string              `json:"event_time"`
	EventTimeZoneOffset   string              `json:"event_time_zone_offset"`
	RecordTime            string              `json:"record_time,omitempty"`
	Action                string              `json:"action,omitempty"` // ADD, OBSERVE, DELETE
	BizStep               string              `json:"biz_step,omitempty"`
	Disposition           string              `json:"disposition,omitempty"`
	PersistentDisposition map[string][]string `json:"persistent_disposition,omitempty"`
	ReadPoint             string              `json:"read_point,omitempty"`
	BizLocation           string              `json:"biz_location,omitempty"`
	ParentID              string              `json:"parent_id,omitempty"`
	EPCList               []string            `json:"epc_list,omitempty"`
	ChildEPCs             []string            `json:"child_epcs,omitempty"`
	QuantityList          []QuantityElement   `json:"quantity_list,omitempty"`
	ChildQuantityList     []QuantityElement   `json:"child_quantity_list,omitempty"`
	InputEPCList          []string            `json:"input_epc_list,omitempty"`
	InputQuantityList     []QuantityElement   `json:"input_quantity_list,omitempty"`
	OutputEPCList         []string            `json:"output_epc_list,omitempty"`
	OutputQuantityList    []QuantityElement   `json:"output_quantity_list,omitempty"`
	TransformationID      string              `json:"transformation_id,omitempty"`
	BizTransactionList    []BizTransaction    `json:"biz_transaction_list,omitempty"`
	SourceList            []PartyRef          `json:"source_list,omitempty"`
	DestinationList       []PartyRef          `json:"destination_list,omitempty"`
	ILMD                  *ILMD               `json:"ilmd,omitempty"`
	ErrorDeclaration      *ErrorDeclaration   `json:"error_declaration,omitempty"`
	EventHash             string              `json:"event_hash,omitempty"`
}

// Finding represents a single deterministic validation, aggregation, or compliance issue.
type Finding struct {
	Severity    string `json:"severity"` // error, warning, info
	Code        string `json:"code"`
	EventIndex  int    `json:"event_index,omitempty"`
	Field       string `json:"field,omitempty"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// AuditReport summarizes parse + profile audit + aggregation verification results.
type AuditReport struct {
	OK          bool      `json:"ok"`
	Profile     string    `json:"profile"`
	Format      string    `json:"format"`
	Version     string    `json:"version"`
	EventsCount int       `json:"events_count"`
	ErrorCount  int       `json:"error_count"`
	WarnCount   int       `json:"warn_count"`
	Findings    []Finding `json:"findings,omitempty"`
}
