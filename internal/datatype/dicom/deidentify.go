// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// DeidentifyOptions configures PS3.15 Annex E Basic Application Level Confidentiality Profile de-identification.
// Note: this implements a deterministic PS3.15 profile subset and is not a certified anonymization.
type DeidentifyOptions struct {
	Profile              string            // default "basic"
	RetainUIDs           bool              // retain Study/Series/SOP Instance UIDs
	RetainLongModifDates bool              // shift dates deterministically per patient rather than removing/zeroing
	RetainPatientChars   bool              // retain PatientSex, PatientAge, PatientSize, PatientWeight
	RetainDeviceIdentity bool              // retain StationName, DeviceSerialNumber, ManufacturerModelName
	CleanDescriptors     bool              // remove free-text study/series descriptions
	DateShiftDays        int               // max +/- shift window when RetainLongModifDates is true (default 30)
	Secret               []byte            // HMAC key (from named secret)
	RejectBurnedIn       *bool             // default true: reject instances with (0028,0301) BurnedInAnnotation=YES
	PseudonymLookup      map[string]string // optional explicit PatientID -> pseudonym override
}

type deidAction string

const (
	actDummy  deidAction = "D"
	actZero   deidAction = "Z"
	actRemove deidAction = "X"
	actKeep   deidAction = "K"
	actClean  deidAction = "C"
	actUID    deidAction = "U"
)

var ps315BasicTable = map[string]deidAction{
	"00080012": actRemove,
	"00080013": actRemove,
	"00080018": actUID,
	"00080020": actZero,
	"00080021": actRemove,
	"00080022": actRemove,
	"00080023": actZero,
	"0008002A": actRemove,
	"00080030": actZero,
	"00080031": actRemove,
	"00080032": actRemove,
	"00080033": actZero,
	"00080050": actZero,
	"00080080": actRemove,
	"00080081": actRemove,
	"00080090": actZero,
	"00081010": actRemove,
	"00081030": actRemove,
	"0008103E": actRemove,
	"00081090": actRemove,
	"00081155": actUID,
	"00100010": actZero,
	"00100020": actZero,
	"00100030": actZero,
	"00100040": actZero,
	"00101010": actRemove,
	"00101020": actRemove,
	"00101030": actRemove,
	"00181000": actRemove,
	"0020000D": actUID,
	"0020000E": actUID,
	"00200010": actZero,
}

var (
	patientCharTags = map[string]bool{"00100040": true, "00101010": true, "00101020": true, "00101030": true}
	deviceTags      = map[string]bool{"00081010": true, "00081090": true, "00181000": true}
	dateTags        = map[string]bool{"00080012": true, "00080020": true, "00080021": true, "00080022": true, "00080023": true, "0008002A": true}
	timeTags        = map[string]bool{"00080013": true, "00080030": true, "00080031": true, "00080032": true, "00080033": true}
	descriptorTags  = map[string]bool{"00081030": true, "0008103E": true}
)

// Deidentify returns a de-identified clone of doc per PS3.15 Annex E Basic Confidentiality Profile.
func Deidentify(doc *Document, opts DeidentifyOptions) (*Document, error) {
	if doc == nil {
		return nil, errs.New(errs.KindValidation, "dicom.nil_document", "document must not be nil")
	}
	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	if profile == "" {
		profile = "basic"
	}
	if profile != "basic" {
		return nil, errs.New(errs.KindValidation, "dicom.unsupported_deid_profile", fmt.Sprintf("unsupported de-identification profile %q", opts.Profile))
	}

	rejectBurned := true
	if opts.RejectBurnedIn != nil {
		rejectBurned = *opts.RejectBurnedIn
	}
	if rejectBurned {
		if v, ok := doc.Get("00280301"); ok && strings.EqualFold(strings.TrimSpace(v), "YES") {
			return nil, errs.New(errs.KindValidation, "dicom.burned_in_annotation", "instance declares BurnedInAnnotation=YES; pixel PHI cannot be removed")
		}
	}

	if len(opts.Secret) == 0 {
		return nil, errs.New(errs.KindValidation, "dicom.missing_deid_secret", "de-identification requires a non-empty secret key")
	}

	shiftMax := opts.DateShiftDays
	if shiftMax <= 0 {
		shiftMax = 30
	}

	origPatientID, _ := doc.Get("00100020")
	dateOffset := deterministicDateOffset(opts.Secret, origPatientID, shiftMax)

	out := doc.Clone().(*Document)
	out.Strict = false
	out.RemovePrivate(nil)

	applyDeidMap(out.Elements, opts, origPatientID, dateOffset)

	_ = out.SetWithVR("00120062", "YES", "CS")
	methodDesc := "PS3.15 Basic Profile"
	codes := []any{
		codedItem("113100", "DCM", "Basic Application Confidentiality Profile"),
	}
	if opts.RetainUIDs {
		methodDesc += "; Retain UIDs"
		codes = append(codes, codedItem("113110", "DCM", "Retain UIDs Option"))
	}
	if opts.RetainLongModifDates {
		methodDesc += "; Retain Long Modif Dates"
		codes = append(codes, codedItem("113107", "DCM", "Retain Longitudinal Temporal Information Modified Dates Option"))
	}
	if opts.RetainPatientChars {
		methodDesc += "; Retain Patient Chars"
		codes = append(codes, codedItem("113108", "DCM", "Retain Patient Characteristics Option"))
	}
	if opts.RetainDeviceIdentity {
		methodDesc += "; Retain Device Identity"
		codes = append(codes, codedItem("113109", "DCM", "Retain Device Identity Option"))
	}
	if len(methodDesc) > 64 {
		methodDesc = methodDesc[:64]
	}
	_ = out.SetWithVR("00120063", methodDesc, "LO")
	out.Elements["00120064"] = &ElementJSON{VR: "SQ", Value: codes}

	return out, nil
}

func applyDeidMap(elems map[string]*ElementJSON, opts DeidentifyOptions, origPatientID string, dateOffset int) {
	for tag, el := range elems {
		if el == nil {
			delete(elems, tag)
			continue
		}
		if IsPrivateTag(tag) {
			delete(elems, tag)
			continue
		}

		if el.VR == "SQ" {
			for idx, rawItem := range el.Value {
				itemMap, ok := rawItem.(map[string]any)
				if !ok {
					continue
				}
				child := make(map[string]*ElementJSON, len(itemMap))
				for k, v := range itemMap {
					b, _ := json.Marshal(v)
					var ej ElementJSON
					if json.Unmarshal(b, &ej) == nil {
						child[k] = &ej
					}
				}
				applyDeidMap(child, opts, origPatientID, dateOffset)
				rebuilt := make(map[string]any, len(child))
				for k, v := range child {
					rebuilt[k] = v
				}
				el.Value[idx] = rebuilt
			}
			continue
		}

		act, known := ps315BasicTable[tag]
		if !known {
			continue
		}

		if opts.RetainPatientChars && patientCharTags[tag] {
			continue
		}
		if opts.RetainDeviceIdentity && deviceTags[tag] {
			continue
		}
		if opts.CleanDescriptors && descriptorTags[tag] {
			delete(elems, tag)
			continue
		}
		if opts.RetainLongModifDates && (dateTags[tag] || timeTags[tag]) {
			if dateTags[tag] {
				shiftElementDates(el, dateOffset)
			}
			continue
		}

		if tag == "00100020" || tag == "00100010" {
			pseudo := resolvePseudonym(opts.Secret, origPatientID, opts.PseudonymLookup)
			if tag == "00100010" {
				el.Value = []any{map[string]any{"Alphabetic": "ANON^" + pseudo}}
			} else {
				el.Value = []any{pseudo}
			}
			continue
		}

		switch act {
		case actKeep:
			continue
		case actRemove, actClean:
			delete(elems, tag)
		case actZero:
			el.Value = nil
			el.InlineBinary = ""
		case actDummy:
			el.Value = []any{"REDACTED"}
		case actUID:
			if opts.RetainUIDs {
				continue
			}
			for i, v := range el.Value {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					el.Value[i] = DeterministicUID(opts.Secret, s)
				}
			}
		}
	}
}

// DeterministicUID remaps oldUID into a valid 2.25.<decimal> UID deterministically using HMAC-SHA256.
func DeterministicUID(secret []byte, oldUID string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("dicom-uid:"))
	_, _ = mac.Write([]byte(strings.TrimSpace(oldUID)))
	sum := mac.Sum(nil)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	n := new(big.Int).SetBytes(u[:])
	return "2.25." + n.String()
}

func deterministicDateOffset(secret []byte, patientID string, maxDays int) int {
	if maxDays <= 0 {
		return 0
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("dicom-date-shift:"))
	_, _ = mac.Write([]byte(strings.TrimSpace(patientID)))
	sum := mac.Sum(nil)
	v := binary.BigEndian.Uint64(sum[:8])
	span := uint64(2*maxDays + 1) // #nosec G115 -- maxDays > 0 checked above
	return int(v%span) - maxDays  // #nosec G115 -- v%span < 2*maxDays+1 fits in int
}

func resolvePseudonym(secret []byte, patientID string, lookup map[string]string) string {
	key := strings.TrimSpace(patientID)
	if lookup != nil {
		if mapped, ok := lookup[key]; ok && strings.TrimSpace(mapped) != "" {
			return strings.TrimSpace(mapped)
		}
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("dicom-patient:"))
	_, _ = mac.Write([]byte(key))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil)[:8])
	return "JC" + enc[:10]
}

func shiftElementDates(el *ElementJSON, offsetDays int) {
	for i, v := range el.Value {
		s, ok := v.(string)
		if !ok || len(s) < 8 {
			continue
		}
		t, err := time.Parse("20060102", s[:8])
		if err != nil {
			continue
		}
		shifted := t.AddDate(0, 0, offsetDays).Format("20060102")
		if len(s) > 8 {
			el.Value[i] = shifted + s[8:]
		} else {
			el.Value[i] = shifted
		}
	}
}

func codedItem(codeVal, scheme, meaning string) map[string]any {
	return map[string]any{
		"00080100": map[string]any{"vr": "SH", "Value": []any{codeVal}},
		"00080102": map[string]any{"vr": "SH", "Value": []any{scheme}},
		"00080104": map[string]any{"vr": "LO", "Value": []any{meaning}},
	}
}
