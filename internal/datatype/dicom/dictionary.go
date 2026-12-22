// SPDX-License-Identifier: MPL-2.0

// Package dicom implements PS3.18 Annex F DICOM JSON documents, VR validation,
// character set decoding, and Part 10 parsing/serialization with bulk blob offloading.
package dicom

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// Entry describes a standard DICOM data dictionary element.
type Entry struct {
	Tag     string // 8 uppercase hex chars, e.g. "00100010"
	Keyword string
	VR      string
}

var tagHexRe = regexp.MustCompile(`^[0-9A-F]{8}$`)
var uiRe = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`)
var daRe = regexp.MustCompile(`^[0-9]{8}$`)

var dictByTag = map[string]Entry{
	"00020000": {Tag: "00020000", Keyword: "FileMetaInformationGroupLength", VR: "UL"},
	"00020001": {Tag: "00020001", Keyword: "FileMetaInformationVersion", VR: "OB"},
	"00020002": {Tag: "00020002", Keyword: "MediaStorageSOPClassUID", VR: "UI"},
	"00020003": {Tag: "00020003", Keyword: "MediaStorageSOPInstanceUID", VR: "UI"},
	"00020010": {Tag: "00020010", Keyword: "TransferSyntaxUID", VR: "UI"},
	"00020012": {Tag: "00020012", Keyword: "ImplementationClassUID", VR: "UI"},
	"00020013": {Tag: "00020013", Keyword: "ImplementationVersionName", VR: "SH"},
	"00080005": {Tag: "00080005", Keyword: "SpecificCharacterSet", VR: "CS"},
	"00080008": {Tag: "00080008", Keyword: "ImageType", VR: "CS"},
	"00080012": {Tag: "00080012", Keyword: "InstanceCreationDate", VR: "DA"},
	"00080013": {Tag: "00080013", Keyword: "InstanceCreationTime", VR: "TM"},
	"00080016": {Tag: "00080016", Keyword: "SOPClassUID", VR: "UI"},
	"00080018": {Tag: "00080018", Keyword: "SOPInstanceUID", VR: "UI"},
	"00080020": {Tag: "00080020", Keyword: "StudyDate", VR: "DA"},
	"00080021": {Tag: "00080021", Keyword: "SeriesDate", VR: "DA"},
	"00080022": {Tag: "00080022", Keyword: "AcquisitionDate", VR: "DA"},
	"00080023": {Tag: "00080023", Keyword: "ContentDate", VR: "DA"},
	"0008002A": {Tag: "0008002A", Keyword: "AcquisitionDateTime", VR: "DT"},
	"00080030": {Tag: "00080030", Keyword: "StudyTime", VR: "TM"},
	"00080031": {Tag: "00080031", Keyword: "SeriesTime", VR: "TM"},
	"00080032": {Tag: "00080032", Keyword: "AcquisitionTime", VR: "TM"},
	"00080033": {Tag: "00080033", Keyword: "ContentTime", VR: "TM"},
	"00080050": {Tag: "00080050", Keyword: "AccessionNumber", VR: "SH"},
	"00080052": {Tag: "00080052", Keyword: "QueryRetrieveLevel", VR: "CS"},
	"00080054": {Tag: "00080054", Keyword: "RetrieveAETitle", VR: "AE"},
	"00080060": {Tag: "00080060", Keyword: "Modality", VR: "CS"},
	"00080070": {Tag: "00080070", Keyword: "Manufacturer", VR: "LO"},
	"00080080": {Tag: "00080080", Keyword: "InstitutionName", VR: "LO"},
	"00080081": {Tag: "00080081", Keyword: "InstitutionAddress", VR: "ST"},
	"00080090": {Tag: "00080090", Keyword: "ReferringPhysicianName", VR: "PN"},
	"00081010": {Tag: "00081010", Keyword: "StationName", VR: "SH"},
	"00081030": {Tag: "00081030", Keyword: "StudyDescription", VR: "LO"},
	"0008103E": {Tag: "0008103E", Keyword: "SeriesDescription", VR: "LO"},
	"00081090": {Tag: "00081090", Keyword: "ManufacturerModelName", VR: "LO"},
	"00081150": {Tag: "00081150", Keyword: "ReferencedSOPClassUID", VR: "UI"},
	"00081155": {Tag: "00081155", Keyword: "ReferencedSOPInstanceUID", VR: "UI"},
	"00081195": {Tag: "00081195", Keyword: "TransactionUID", VR: "UI"},
	"00081197": {Tag: "00081197", Keyword: "FailureReason", VR: "US"},
	"00081198": {Tag: "00081198", Keyword: "FailedSOPSequence", VR: "SQ"},
	"00081199": {Tag: "00081199", Keyword: "ReferencedSOPSequence", VR: "SQ"},
	"00100010": {Tag: "00100010", Keyword: "PatientName", VR: "PN"},
	"00100020": {Tag: "00100020", Keyword: "PatientID", VR: "LO"},
	"00100030": {Tag: "00100030", Keyword: "PatientBirthDate", VR: "DA"},
	"00100040": {Tag: "00100040", Keyword: "PatientSex", VR: "CS"},
	"00101010": {Tag: "00101010", Keyword: "PatientAge", VR: "AS"},
	"00101020": {Tag: "00101020", Keyword: "PatientSize", VR: "DS"},
	"00101030": {Tag: "00101030", Keyword: "PatientWeight", VR: "DS"},
	"00120062": {Tag: "00120062", Keyword: "PatientIdentityRemoved", VR: "CS"},
	"00120063": {Tag: "00120063", Keyword: "DeidentificationMethod", VR: "LO"},
	"00120064": {Tag: "00120064", Keyword: "DeidentificationMethodCodeSequence", VR: "SQ"},
	"00181000": {Tag: "00181000", Keyword: "DeviceSerialNumber", VR: "LO"},
	"0020000D": {Tag: "0020000D", Keyword: "StudyInstanceUID", VR: "UI"},
	"0020000E": {Tag: "0020000E", Keyword: "SeriesInstanceUID", VR: "UI"},
	"00200010": {Tag: "00200010", Keyword: "StudyID", VR: "SH"},
	"00200011": {Tag: "00200011", Keyword: "SeriesNumber", VR: "IS"},
	"00200013": {Tag: "00200013", Keyword: "InstanceNumber", VR: "IS"},
	"00280002": {Tag: "00280002", Keyword: "SamplesPerPixel", VR: "US"},
	"00280010": {Tag: "00280010", Keyword: "Rows", VR: "US"},
	"00280011": {Tag: "00280011", Keyword: "Columns", VR: "US"},
	"00280100": {Tag: "00280100", Keyword: "BitsAllocated", VR: "US"},
	"00280301": {Tag: "00280301", Keyword: "BurnedInAnnotation", VR: "CS"},
	"00400001": {Tag: "00400001", Keyword: "ScheduledStationAETitle", VR: "AE"},
	"00400002": {Tag: "00400002", Keyword: "ScheduledProcedureStepStartDate", VR: "DA"},
	"00400003": {Tag: "00400003", Keyword: "ScheduledProcedureStepStartTime", VR: "TM"},
	"00400007": {Tag: "00400007", Keyword: "ScheduledProcedureStepDescription", VR: "LO"},
	"00400009": {Tag: "00400009", Keyword: "ScheduledProcedureStepID", VR: "SH"},
	"00400100": {Tag: "00400100", Keyword: "ScheduledProcedureStepSequence", VR: "SQ"},
	"00400241": {Tag: "00400241", Keyword: "PerformedStationAETitle", VR: "AE"},
	"00400242": {Tag: "00400242", Keyword: "PerformedStationName", VR: "SH"},
	"00400243": {Tag: "00400243", Keyword: "PerformedLocation", VR: "SH"},
	"00400244": {Tag: "00400244", Keyword: "PerformedProcedureStepStartDate", VR: "DA"},
	"00400245": {Tag: "00400245", Keyword: "PerformedProcedureStepStartTime", VR: "TM"},
	"00400250": {Tag: "00400250", Keyword: "PerformedProcedureStepEndDate", VR: "DA"},
	"00400251": {Tag: "00400251", Keyword: "PerformedProcedureStepEndTime", VR: "TM"},
	"00400252": {Tag: "00400252", Keyword: "PerformedProcedureStepStatus", VR: "CS"},
	"00400253": {Tag: "00400253", Keyword: "PerformedProcedureStepID", VR: "SH"},
	"00400254": {Tag: "00400254", Keyword: "PerformedProcedureStepDescription", VR: "LO"},
	"00400260": {Tag: "00400260", Keyword: "PerformedProtocolCodeSequence", VR: "SQ"},
	"00400270": {Tag: "00400270", Keyword: "ScheduledStepAttributesSequence", VR: "SQ"},
	"00400280": {Tag: "00400280", Keyword: "CommentsOnThePerformedProcedureStep", VR: "ST"},
	"00400281": {Tag: "00400281", Keyword: "PerformedProcedureStepDiscontinuationReasonCodeSequence", VR: "SQ"},
	"00400300": {Tag: "00400300", Keyword: "TotalTimeOfFluoroscopy", VR: "US"},
	"00400301": {Tag: "00400301", Keyword: "TotalNumberOfExposures", VR: "US"},
	"00400302": {Tag: "00400302", Keyword: "EntranceDose", VR: "US"},
	"00400310": {Tag: "00400310", Keyword: "CommentsOnRadiationDose", VR: "ST"},
	"00400314": {Tag: "00400314", Keyword: "ImageAndFluoroscopyAreaDoseProduct", VR: "DS"},
	"00400320": {Tag: "00400320", Keyword: "BillingProcedureStepSequence", VR: "SQ"},
	"00400340": {Tag: "00400340", Keyword: "PerformedSeriesSequence", VR: "SQ"},
	"00401001": {Tag: "00401001", Keyword: "RequestedProcedureID", VR: "SH"},
	"7FE00010": {Tag: "7FE00010", Keyword: "PixelData", VR: "OB"},
}

var dictByKeyword = func() map[string]Entry {
	m := make(map[string]Entry, len(dictByTag))
	for _, e := range dictByTag {
		m[e.Keyword] = e
	}
	return m
}()

// ResolveTag parses `(gggg,eeee)`, `ggggeeee`, `gggg,eeee`, or a keyword into uppercase 8-hex tag + default VR.
func ResolveTag(spec string) (string, string, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", "", fmt.Errorf("dicom: empty tag")
	}
	if e, ok := dictByKeyword[s]; ok {
		return e.Tag, e.VR, nil
	}
	clean := strings.ToUpper(strings.NewReplacer("(", "", ")", "", ",", "", " ", "").Replace(s))
	if tagHexRe.MatchString(clean) {
		if e, ok := dictByTag[clean]; ok {
			return clean, e.VR, nil
		}
		return clean, "UN", nil
	}
	return "", "", fmt.Errorf("dicom: unknown tag or keyword %q", spec)
}

// ParseTagUint16 splits an 8-hex tag string into (group, element).
func ParseTagUint16(tagHex string) (uint16, uint16, error) {
	if !tagHexRe.MatchString(tagHex) {
		return 0, 0, fmt.Errorf("invalid tag %q", tagHex)
	}
	g, err := strconv.ParseUint(tagHex[:4], 16, 16)
	if err != nil {
		return 0, 0, err
	}
	el, err := strconv.ParseUint(tagHex[4:], 16, 16)
	if err != nil {
		return 0, 0, err
	}
	return uint16(g), uint16(el), nil
}

// FormatTag formats group and element numbers as uppercase 8-hex string.
func FormatTag(group, element uint16) string {
	return fmt.Sprintf("%04X%04X", group, element)
}

// IsPrivateTag returns true if the group number is odd.
func IsPrivateTag(tagHex string) bool {
	g, _, err := ParseTagUint16(tagHex)
	return err == nil && (g%2 == 1)
}

// ValidateVR checks val against PS3.5 constraints for vr.
func ValidateVR(vr, val string) error {
	switch vr {
	case "AE":
		if len(val) > 16 || strings.Contains(val, `\`) {
			return fmt.Errorf("AE value exceeds 16 chars or contains backslash")
		}
	case "CS":
		if len(val) > 16 {
			return fmt.Errorf("CS exceeds 16 chars")
		}
	case "DA":
		if val != "" && !daRe.MatchString(val) {
			return fmt.Errorf("DA must be YYYYMMDD")
		}
	case "IS":
		if val != "" {
			if len(val) > 12 {
				return fmt.Errorf("IS exceeds 12 chars")
			}
			if _, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err != nil {
				return fmt.Errorf("IS invalid integer: %w", err)
			}
		}
	case "DS":
		if val != "" {
			if len(val) > 16 {
				return fmt.Errorf("DS exceeds 16 chars")
			}
			if _, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err != nil {
				return fmt.Errorf("DS invalid decimal: %w", err)
			}
		}
	case "UI":
		if val != "" && (len(val) > 64 || !uiRe.MatchString(val)) {
			return fmt.Errorf("UI invalid UID format %q", val)
		}
	case "LO":
		if len(val) > 64 {
			return fmt.Errorf("LO exceeds 64 chars")
		}
	case "SH":
		if len(val) > 16 {
			return fmt.Errorf("SH exceeds 16 chars")
		}
	}
	return nil
}

// NewUUIDDerivedUID generates a valid DICOM UID under root 2.25.<UUID integer> per PS3.5 / ITU-T X.667.
func NewUUIDDerivedUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	// Set UUID v4 variant/version bits
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	n := new(big.Int).SetBytes(b[:])
	return "2.25." + n.String()
}
