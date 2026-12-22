// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"testing"
)

func TestDeidentifyPS315BasicProfileAndOptions(t *testing.T) {
	doc := NewDocument("1.2.840.10008.1.2.1")
	doc.Strict = false
	_ = doc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2")
	_ = doc.Set("SOPInstanceUID", "1.2.826.0.1.3680043.8.498.1")
	_ = doc.Set("StudyInstanceUID", "1.2.826.0.1.3680043.8.498.10")
	_ = doc.Set("SeriesInstanceUID", "1.2.826.0.1.3680043.8.498.100")
	_ = doc.Set("PatientName", "Doe^Jane")
	_ = doc.Set("PatientID", "MRN-42")
	_ = doc.Set("PatientBirthDate", "19850615")
	_ = doc.Set("PatientSex", "F")
	_ = doc.Set("PatientAge", "040Y")
	_ = doc.Set("StudyDate", "20260501")
	_ = doc.Set("StudyTime", "123000")
	_ = doc.Set("AccessionNumber", "ACC-99")
	_ = doc.Set("InstitutionName", "General Hospital")
	_ = doc.Set("StudyDescription", "CT CHEST CONTRAST")
	_ = doc.Set("StationName", "CT-SCANNER-1")
	_ = doc.SetWithVR("00290010", "PRIVATE_CREATOR", "LO")
	doc.Elements["00081199"] = &ElementJSON{
		VR: "SQ",
		Value: []any{
			map[string]any{
				"00081155": map[string]any{"vr": "UI", "Value": []any{"1.2.826.0.1.3680043.8.498.999"}},
			},
		},
	}

	secret := []byte("super-secret-deid-key-32-bytes!!")

	// Validation errors: nil doc, bad profile, missing secret, burned-in annotation.
	if _, err := Deidentify(nil, DeidentifyOptions{Secret: secret}); err == nil {
		t.Fatal("expected error for nil doc")
	}
	if _, err := Deidentify(doc, DeidentifyOptions{Profile: "unknown", Secret: secret}); err == nil {
		t.Fatal("expected error for unsupported profile")
	}
	if _, err := Deidentify(doc, DeidentifyOptions{}); err == nil {
		t.Fatal("expected error for missing secret")
	}

	burned := doc.Clone().(*Document)
	_ = burned.Set("BurnedInAnnotation", "YES")
	if _, err := Deidentify(burned, DeidentifyOptions{Secret: secret}); err == nil {
		t.Fatal("expected rejection when BurnedInAnnotation=YES")
	}
	allowBurned := false
	if _, err := Deidentify(burned, DeidentifyOptions{Secret: secret, RejectBurnedIn: &allowBurned}); err != nil {
		t.Fatalf("explicit RejectBurnedIn=false should succeed: %v", err)
	}

	// Standard basic profile run (deterministic across runs).
	out1, err := Deidentify(doc, DeidentifyOptions{Secret: secret})
	if err != nil {
		t.Fatalf("Deidentify basic: %v", err)
	}
	out2, err := Deidentify(doc, DeidentifyOptions{Secret: secret})
	if err != nil {
		t.Fatalf("Deidentify repeat: %v", err)
	}
	if v, _ := out1.Get("PatientIdentityRemoved"); v != "YES" {
		t.Fatalf("PatientIdentityRemoved = %q, want YES", v)
	}
	if v, _ := out1.Get("DeidentificationMethod"); v == "" {
		t.Fatal("expected DeidentificationMethod")
	}
	if out1.Count("DeidentificationMethodCodeSequence") < 1 {
		t.Fatal("expected DeidentificationMethodCodeSequence")
	}
	if out1.Exists("00290010") {
		t.Fatal("private tag should be removed")
	}
	if out1.Exists("InstitutionName") || out1.Exists("StationName") {
		t.Fatal("institution/device tags should be removed under basic profile")
	}
	pid1, _ := out1.Get("PatientID")
	pid2, _ := out2.Get("PatientID")
	if pid1 == "MRN-42" || pid1 != pid2 {
		t.Fatalf("PatientID pseudonym not deterministic/redacted: %q vs %q", pid1, pid2)
	}
	suid1, _ := out1.Get("StudyInstanceUID")
	suid2, _ := out2.Get("StudyInstanceUID")
	if suid1 == "1.2.826.0.1.3680043.8.498.10" || suid1 != suid2 {
		t.Fatalf("StudyInstanceUID not deterministically remapped: %q vs %q", suid1, suid2)
	}
	// Different secret produces different UID.
	outDiff, err := Deidentify(doc, DeidentifyOptions{Secret: []byte("different-secret-key-32-bytes!!!")})
	if err != nil {
		t.Fatal(err)
	}
	if suidDiff, _ := outDiff.Get("StudyInstanceUID"); suidDiff == suid1 {
		t.Fatal("different secret should remap to a different UID")
	}

	// Retention options + lookup pseudonym + longitudinal date shift.
	outOpts, err := Deidentify(doc, DeidentifyOptions{
		Secret:               secret,
		RetainUIDs:           true,
		RetainLongModifDates: true,
		RetainPatientChars:   true,
		RetainDeviceIdentity: true,
		CleanDescriptors:     true,
		DateShiftDays:        15,
		PseudonymLookup:      map[string]string{"MRN-42": "SUBJ-007"},
	})
	if err != nil {
		t.Fatalf("Deidentify with options: %v", err)
	}
	if got, _ := outOpts.Get("StudyInstanceUID"); got != "1.2.826.0.1.3680043.8.498.10" {
		t.Fatalf("RetainUIDs failed: %q", got)
	}
	if got, _ := outOpts.Get("PatientSex"); got != "F" {
		t.Fatalf("RetainPatientChars failed: %q", got)
	}
	if got, _ := outOpts.Get("StationName"); got != "CT-SCANNER-1" {
		t.Fatalf("RetainDeviceIdentity failed: %q", got)
	}
	if outOpts.Exists("StudyDescription") {
		t.Fatal("CleanDescriptors should remove StudyDescription")
	}
	if got, _ := outOpts.Get("PatientID"); got != "SUBJ-007" {
		t.Fatalf("PseudonymLookup PatientID = %q, want SUBJ-007", got)
	}
	if got, _ := outOpts.Get("StudyTime"); got != "123000" {
		t.Fatalf("RetainLongModifDates should keep StudyTime, got %q", got)
	}
	if got, _ := outOpts.Get("StudyDate"); len(got) != 8 {
		t.Fatalf("shifted StudyDate invalid: %q", got)
	}
}
