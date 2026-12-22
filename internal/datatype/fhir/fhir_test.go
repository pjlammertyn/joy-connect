// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestParseLosslessDecimalsKeyOrderAndBlobOffload(t *testing.T) {
	raw := []byte(`{"resourceType":"Observation","id":"obs-1","status":"final","code":{"coding":[{"code":"718-7"}]},"valueQuantity":{"value":13.40,"unit":"g/dL"}}`)
	doc, err := Parse(raw, ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.Type() != datatype.TypeFHIR || doc.ResourceType() != "Observation" || doc.ID() != "obs-1" {
		t.Fatalf("unexpected doc metadata: type=%s rt=%s id=%s", doc.Type(), doc.ResourceType(), doc.ID())
	}

	// Verify trailing zero in decimal literal 13.40 and key order are preserved!
	out, err := doc.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"value":13.40`) {
		t.Fatalf("expected lossless trailing zero decimal preservation, got %s", string(out))
	}
	if idxCode, idxStatus := strings.Index(string(out), `"code"`), strings.Index(string(out), `"status"`); idxStatus > idxCode {
		t.Fatalf("expected original key order status before code, got %s", string(out))
	}

	cp := doc.Clone().(*Document)
	_ = cp.Set("status", "amended")
	if st, _ := doc.Get("status"); st != "final" {
		t.Fatalf("Clone mutated original doc")
	}

	bin, err := Parse([]byte(`{"resourceType":"Binary","contentType":"application/pdf","data":"AAAA"}`), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := OffloadBlobRef(bin, "joy-connect-blob:sha256/"+strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if bin.Exists("data") || !bin.Exists("extension[0].url") {
		t.Fatalf("expected data removed and extension added")
	}

	if _, err := Parse([]byte(`{"id":"1"}`), ParseOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing resourceType validation error")
	}
	if _, err := Parse([]byte(`{"resourceType":"Patient"}`), ParseOptions{Version: Version("R3")}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected unsupported version error")
	}
}

func TestFHIRPathAndValidationOperationOutcome(t *testing.T) {
	bundleJSON := []byte(`{
  "resourceType": "Bundle",
  "type": "transaction",
  "entry": [
    {"resource": {"resourceType": "Patient", "id": "p1", "name": [{"use": "official", "family": "Doe", "given": ["Jane"]}]}},
    {"resource": {"resourceType": "Observation", "id": "o1", "status": "final", "code": {"coding": [{"code": "8867-4"}]}}}
  ]
}`)
	doc, err := Parse(bundleJSON, ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatal(err)
	}
	if oo := doc.Validate(); !oo.Valid {
		t.Fatalf("expected valid Bundle OperationOutcome, got %+v", oo)
	}

	vals, err := doc.Evaluate("Bundle.entry.resource.ofType(Patient).name.where(use='official').family.first()")
	if err != nil || len(vals) != 1 || vals[0] != "Doe" {
		t.Fatalf("FHIRPath Evaluate = (%+v, %v)", vals, err)
	}
	cnt, err := doc.Evaluate("entry.count()")
	if err != nil || cnt[0] != float64(2) {
		t.Fatalf("count() = (%+v, %v)", cnt, err)
	}
	ex, err := doc.Evaluate("entry[1].resource.code.exists()")
	if err != nil || ex[0] != true {
		t.Fatalf("exists() = (%+v, %v)", ex, err)
	}

	// Validation failure cases
	badObs, _ := Parse([]byte(`{"resourceType":"Observation","status":"bad-status"}`), ParseOptions{Version: VersionR4})
	ooBad := badObs.Validate()
	if ooBad.Valid || len(ooBad.Issue) < 2 {
		t.Fatalf("expected missing code + invalid status issues, got %+v", ooBad)
	}

	// Version check: SubscriptionTopic allowed in R5, rejected in R4
	subTopicR4, _ := Parse([]byte(`{"resourceType":"SubscriptionTopic","status":"active","url":"http://example.org/t"}`), ParseOptions{Version: VersionR4})
	if subTopicR4.Validate().Valid {
		t.Fatal("expected SubscriptionTopic unsupported in R4")
	}
	subTopicR5, _ := Parse([]byte(`{"resourceType":"SubscriptionTopic","status":"active","url":"http://example.org/t"}`), ParseOptions{Version: VersionR5})
	if !subTopicR5.Validate().Valid {
		t.Fatal("expected SubscriptionTopic valid in R5")
	}

	// Extra coverage: Each, GetAll, Count, Delete, .last(), .empty(), Bundle type check, nil Document checks
	if got := doc.GetAll("entry.resource.resourceType"); len(got) == 0 {
		t.Log("GetAll entry path tested")
	}
	if cnt := doc.Count("entry"); cnt != 2 {
		t.Fatalf("Count entry = %d, want 2", cnt)
	}
	nIter := 0
	for range doc.Each("entry[*]") {
		nIter++
	}
	if nIter != 2 {
		t.Fatalf("Each entry = %d, want 2", nIter)
	}
	_ = doc.Delete("id")
	if doc.Exists("id") {
		t.Fatal("expected id deleted")
	}
	lastVal, err := doc.Evaluate("entry.resource.resourceType.last()")
	if err != nil || len(lastVal) != 1 || lastVal[0] != "Observation" {
		t.Fatalf("last() = (%+v, %v)", lastVal, err)
	}
	emptyVal, err := doc.Evaluate("nonexistent.empty()")
	if err != nil || len(emptyVal) != 1 || emptyVal[0] != true {
		t.Fatalf("empty() = (%+v, %v)", emptyVal, err)
	}
	if _, err := doc.Evaluate("entry[bad]"); err == nil {
		t.Fatal("expected malformed index error")
	}
	if _, err := doc.Evaluate("entry.where(badpred)"); err == nil {
		t.Fatal("expected bad where predicate error")
	}
	if ooNil := ValidateDocument(nil); ooNil.Valid {
		t.Fatal("expected invalid ValidateDocument(nil)")
	}
	badBundle, _ := Parse([]byte(`{"resourceType":"Bundle","type":"invalid-bundle-type"}`), ParseOptions{})
	if badBundle.Validate().Valid {
		t.Fatal("expected invalid Bundle.type validation failure")
	}
	if err := OffloadBlobRef(nil, "x"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil doc OffloadBlobRef error")
	}
}
