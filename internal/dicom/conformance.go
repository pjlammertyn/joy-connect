// SPDX-License-Identifier: MPL-2.0

package dicom

// ConformanceStatement describes Joy Connect's DICOM capabilities for API and documentation export.
type ConformanceStatement struct {
	ProductName              string   `json:"product_name"`
	ImplementationClassUID   string   `json:"implementation_class_uid"`
	ImplementationVersion    string   `json:"implementation_version"`
	DefaultMaxPDULength      uint32   `json:"default_max_pdu_length"`
	SupportedSOPClasses      []string `json:"supported_sop_classes"`
	SupportedTransferSyntax  []string `json:"supported_transfer_syntaxes"`
	SupportedCharacterSets   []string `json:"supported_character_sets"`
	SupportedDIMSEOperations []string `json:"supported_dimse_operations"`
}

// DefaultConformanceStatement returns Joy Connect's standard DICOM Conformance Statement.
func DefaultConformanceStatement() ConformanceStatement {
	return ConformanceStatement{
		ProductName:            "Joy Connect DICOM Engine",
		ImplementationClassUID: DefaultImplUID,
		ImplementationVersion:  DefaultImplVersion,
		DefaultMaxPDULength:    DefaultMaxPDU,
		SupportedSOPClasses: []string{
			SOPVerification,
			SOPCTImageStorage,
			SOPStudyRootFind,
			SOPStudyRootMove,
			SOPStudyRootGet,
			SOPModalityWorklistFind,
			SOPStorageCommitmentPushModel,
			SOPMPPS,
		},
		SupportedTransferSyntax: []string{
			TSExplicitVRLE,
			TSImplicitVRLE,
		},
		SupportedCharacterSets: []string{
			"ISO_IR 6",
			"ISO_IR 100",
			"ISO_IR 192",
			"ISO 2022 IR 87",
			"GB18030",
			"GBK",
		},
		SupportedDIMSEOperations: []string{
			"C-ECHO",
			"C-STORE",
			"C-FIND",
			"C-MOVE",
			"C-GET",
			"MWL-C-FIND",
			"N-ACTION",
			"N-EVENT-REPORT",
			"N-CREATE",
			"N-SET",
		},
	}
}
