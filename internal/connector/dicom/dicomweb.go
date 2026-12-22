// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

const (
	DefaultSTOWMaxParts      = 10000
	DefaultSTOWMaxObjectSize = 64 << 20
)

// STOWInstanceOutcome records one referenced or failed SOP instance in a STOW-RS response.
type STOWInstanceOutcome struct {
	SOPClassUID    string `json:"sop_class_uid"`
	SOPInstanceUID string `json:"sop_instance_uid"`
	FailureReason  int    `json:"failure_reason,omitempty"`
}

// STOWResult summarizes a DICOMweb STOW-RS response (200 / 202 / 409).
type STOWResult struct {
	StatusCode int                   `json:"status_code"`
	Referenced []STOWInstanceOutcome `json:"referenced"`
	Failed     []STOWInstanceOutcome `json:"failed"`
}

// DICOMwebClient implements STOW-RS, QIDO-RS, and WADO-RS over httpx.Client and blob.Store.
type DICOMwebClient struct {
	BaseURL string
	Client  *httpx.Client
	Blobs   *blob.Store
}

// NewDICOMwebClient creates a DICOMweb HTTP client.
func NewDICOMwebClient(baseURL string, client *httpx.Client, blobs *blob.Store) *DICOMwebClient {
	return &DICOMwebClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  client,
		Blobs:   blobs,
	}
}

// STOW posts one or more DICOM Part 10 instances via multipart/related; type="application/dicom".
func (c *DICOMwebClient) STOW(ctx context.Context, studyUID string, instances [][]byte, partialOK bool) (STOWResult, error) {
	if c == nil || c.Client == nil {
		return STOWResult{}, errs.New(errs.KindValidation, "dicomweb.nil_client", "httpx client required")
	}
	if len(instances) == 0 {
		return STOWResult{}, errs.New(errs.KindValidation, "dicomweb.empty_stow", "at least one DICOM instance required")
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, raw := range instances {
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Type", "application/dicom")
		pw, err := mw.CreatePart(hdr)
		if err != nil {
			return STOWResult{}, err
		}
		if _, err := pw.Write(raw); err != nil {
			return STOWResult{}, err
		}
	}
	if err := mw.Close(); err != nil {
		return STOWResult{}, err
	}

	target := c.BaseURL + "/studies"
	if strings.TrimSpace(studyUID) != "" {
		target += "/" + url.PathEscape(strings.TrimSpace(studyUID))
	}
	hdrs := map[string]string{
		"Content-Type": fmt.Sprintf(`multipart/related; type="application/dicom"; boundary=%q`, mw.Boundary()),
		"Accept":       "application/dicom+json",
	}
	resp, err := c.Client.Do(ctx, http.MethodPost, target, hdrs, body.Bytes())
	if err != nil {
		return STOWResult{}, err
	}

	res := STOWResult{StatusCode: resp.StatusCode}
	if len(resp.Body) > 0 {
		if doc, perr := dicomdt.ParseJSON(resp.Body); perr == nil {
			res.Referenced = extractSTOWSeq(doc.Elements["00081199"])
			res.Failed = extractSTOWSeq(doc.Elements["00081198"])
		}
	}
	if resp.StatusCode == http.StatusOK {
		return res, nil
	}
	if resp.StatusCode == http.StatusAccepted && partialOK {
		return res, nil
	}
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusAccepted {
		return res, errs.New(errs.KindBadRequest, "dicomweb.stow_partial_or_conflict", fmt.Sprintf("STOW-RS returned status %d (%d failed)", resp.StatusCode, len(res.Failed)))
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return res, errs.New(errs.KindBusy, "dicomweb.stow_transient", fmt.Sprintf("STOW-RS transient HTTP %d", resp.StatusCode))
	}
	return res, errs.New(errs.KindBadRequest, "dicomweb.stow_failed", fmt.Sprintf("STOW-RS HTTP %d", resp.StatusCode))
}

// QIDO queries studies, series, or instances via QIDO-RS returning DICOM JSON Documents.
func (c *DICOMwebClient) QIDO(ctx context.Context, level string, params map[string]string) ([]*dicomdt.Document, error) {
	if c == nil || c.Client == nil {
		return nil, errs.New(errs.KindValidation, "dicomweb.nil_client", "httpx client required")
	}
	lvl := strings.Trim(strings.ToLower(strings.TrimSpace(level)), "/")
	if lvl == "" {
		lvl = "studies"
	}
	u, err := url.Parse(c.BaseURL + "/" + lvl)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	resp, err := c.Client.Do(ctx, http.MethodGet, u.String(), map[string]string{
		"Accept": "application/dicom+json",
	}, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errs.New(errs.KindBadRequest, "dicomweb.qido_failed", fmt.Sprintf("QIDO-RS HTTP %d", resp.StatusCode))
	}
	if len(bytes.TrimSpace(resp.Body)) == 0 {
		return nil, nil
	}
	return decodeDICOMJSONArray(resp.Body)
}

// WADOMetadata fetches study/series/instance metadata as DICOM JSON Documents.
func (c *DICOMwebClient) WADOMetadata(ctx context.Context, studyUID, seriesUID, sopUID string) ([]*dicomdt.Document, error) {
	if c == nil || c.Client == nil {
		return nil, errs.New(errs.KindValidation, "dicomweb.nil_client", "httpx client required")
	}
	path := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID) + "/metadata"
	resp, err := c.Client.Do(ctx, http.MethodGet, path, map[string]string{
		"Accept": "application/dicom+json",
	}, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errs.New(errs.KindBadRequest, "dicomweb.wado_metadata_failed", fmt.Sprintf("WADO-RS metadata HTTP %d", resp.StatusCode))
	}
	return decodeDICOMJSONArray(resp.Body)
}

// WADOInstance fetches a DICOM instance and streams it directly into the blob store.
func (c *DICOMwebClient) WADOInstance(ctx context.Context, studyUID, seriesUID, sopUID, transferSyntax string) (blob.Ref, error) {
	if c == nil || c.Client == nil || c.Blobs == nil {
		return blob.Ref{}, errs.New(errs.KindValidation, "dicomweb.nil_deps", "httpx client and blob store required")
	}
	accept := `application/dicom`
	if strings.TrimSpace(transferSyntax) != "" {
		accept = fmt.Sprintf(`application/dicom; transfer-syntax=%s`, strings.TrimSpace(transferSyntax))
	}
	path := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID)
	resp, err := c.Client.Do(ctx, http.MethodGet, path, map[string]string{"Accept": accept}, nil)
	if err != nil {
		return blob.Ref{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return blob.Ref{}, errs.New(errs.KindBadRequest, "dicomweb.wado_instance_failed", fmt.Sprintf("WADO-RS instance HTTP %d", resp.StatusCode))
	}
	ref, _, err := c.Blobs.Put(ctx, bytes.NewReader(resp.Body), blob.PutOptions{
		Type:  "application/dicom",
		Owner: "wado_instance",
	})
	return ref, err
}

// WADOFrames retrieves one or more frames from a WADO-RS multipart/related response into blob refs.
func (c *DICOMwebClient) WADOFrames(ctx context.Context, studyUID, seriesUID, sopUID string, frames []int) ([]blob.Ref, error) {
	if c == nil || c.Client == nil || c.Blobs == nil {
		return nil, errs.New(errs.KindValidation, "dicomweb.nil_deps", "httpx client and blob store required")
	}
	if len(frames) == 0 {
		frames = []int{1}
	}
	nums := make([]string, len(frames))
	for i, f := range frames {
		nums[i] = strconv.Itoa(f)
	}
	path := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID) + "/frames/" + strings.Join(nums, ",")
	resp, err := c.Client.Do(ctx, http.MethodGet, path, map[string]string{
		"Accept": `multipart/related; type="application/octet-stream"`,
	}, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errs.New(errs.KindBadRequest, "dicomweb.wado_frames_failed", fmt.Sprintf("WADO-RS frames HTTP %d", resp.StatusCode))
	}
	ct := resp.Headers.Get("Content-Type")
	_, params, perr := mime.ParseMediaType(ct)
	if perr != nil || params["boundary"] == "" {
		// Single raw frame fallback.
		ref, _, err := c.Blobs.Put(ctx, bytes.NewReader(resp.Body), blob.PutOptions{Type: "application/octet-stream", Owner: "wado_frame"})
		if err != nil {
			return nil, err
		}
		return []blob.Ref{ref}, nil
	}
	mr := multipart.NewReader(bytes.NewReader(resp.Body), params["boundary"])
	var refs []blob.Ref
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return refs, err
		}
		ref, _, perr := c.Blobs.Put(ctx, p, blob.PutOptions{Type: "application/octet-stream", Owner: "wado_frame"})
		_ = p.Close()
		if perr != nil {
			return refs, perr
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// STOWListenerConfig configures the streaming DICOMweb STOW-RS HTTP listener.
type STOWListenerConfig struct {
	MaxObjectSize int64
	MaxParts      int
	InlineLimit   int
}

// STOWListener streams multipart/related DICOM Part 10 uploads without whole-request buffering.
type STOWListener struct {
	cfg        STOWListenerConfig
	blobs      *blob.Store
	onInstance func(ctx context.Context, studyUID string, doc *dicomdt.Document, refs []blob.Ref) error
}

// NewSTOWListener builds a STOW-RS http.Handler.
func NewSTOWListener(cfg STOWListenerConfig, blobs *blob.Store, onInstance func(ctx context.Context, studyUID string, doc *dicomdt.Document, refs []blob.Ref) error) *STOWListener {
	if cfg.MaxObjectSize <= 0 {
		cfg.MaxObjectSize = DefaultSTOWMaxObjectSize
	}
	if cfg.MaxParts <= 0 {
		cfg.MaxParts = DefaultSTOWMaxParts
	}
	return &STOWListener{cfg: cfg, blobs: blobs, onInstance: onInstance}
}

func (l *STOWListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/related") || params["boundary"] == "" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	studyUID := ""
	if idx := strings.Index(r.URL.Path, "/studies/"); idx >= 0 {
		studyUID = strings.Trim(r.URL.Path[idx+len("/studies/"):], "/")
	}

	mr := multipart.NewReader(r.Body, params["boundary"])
	var referenced []any
	var failed []any
	count := 0

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		count++
		if count > l.cfg.MaxParts {
			_ = part.Close()
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		limited := io.LimitReader(part, l.cfg.MaxObjectSize+1)
		raw, rerr := io.ReadAll(limited)
		_ = part.Close()
		if rerr != nil || int64(len(raw)) > l.cfg.MaxObjectSize {
			failed = append(failed, stowItem("", "", 0xA700))
			continue
		}
		doc, refs, perr := dicomdt.ParsePart10(r.Context(), bytes.NewReader(raw), l.blobs, dicomdt.Part10Options{
			InlineLimit: l.cfg.InlineLimit,
		})
		if perr != nil {
			failed = append(failed, stowItem("", "", 0xC000))
			continue
		}
		if l.onInstance != nil {
			if ierr := l.onInstance(r.Context(), studyUID, doc, refs); ierr != nil {
				failed = append(failed, stowItem(doc.SOPClass(), doc.SOPInstance(), 0x0110))
				continue
			}
		}
		referenced = append(referenced, stowItem(doc.SOPClass(), doc.SOPInstance(), 0))
	}

	respDoc := dicomdt.NewDocument("")
	respDoc.Strict = false
	if len(referenced) > 0 {
		respDoc.Elements["00081199"] = &dicomdt.ElementJSON{VR: "SQ", Value: referenced}
	}
	if len(failed) > 0 {
		respDoc.Elements["00081198"] = &dicomdt.ElementJSON{VR: "SQ", Value: failed}
	}

	status := http.StatusOK
	if len(failed) > 0 && len(referenced) > 0 {
		status = http.StatusAccepted
	} else if len(failed) > 0 && len(referenced) == 0 {
		status = http.StatusConflict
	}
	out, _ := respDoc.Serialize()
	w.Header().Set("Content-Type", "application/dicom+json")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

func stowItem(sopClass, sopInst string, failureReason int) map[string]any {
	m := map[string]any{}
	if sopClass != "" {
		m["00081150"] = map[string]any{"vr": "UI", "Value": []any{sopClass}}
	}
	if sopInst != "" {
		m["00081155"] = map[string]any{"vr": "UI", "Value": []any{sopInst}}
	}
	if failureReason > 0 {
		m["00081197"] = map[string]any{"vr": "US", "Value": []any{failureReason}}
	}
	return m
}

func extractSTOWSeq(el *dicomdt.ElementJSON) []STOWInstanceOutcome {
	if el == nil || el.VR != "SQ" {
		return nil
	}
	out := make([]STOWInstanceOutcome, 0, len(el.Value))
	for _, raw := range el.Value {
		m := toElemMap(raw)
		var item STOWInstanceOutcome
		if s := elemStrings(m["00081150"]); len(s) > 0 {
			item.SOPClassUID = s[0]
		}
		if s := elemStrings(m["00081155"]); len(s) > 0 {
			item.SOPInstanceUID = s[0]
		}
		if s := elemStrings(m["00081197"]); len(s) > 0 {
			item.FailureReason, _ = strconv.Atoi(s[0])
		}
		out = append(out, item)
	}
	return out
}

func decodeDICOMJSONArray(raw []byte) ([]*dicomdt.Document, error) {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "dicomweb.decode_array", "decode DICOM JSON array", err)
	}
	docs := make([]*dicomdt.Document, 0, len(arr))
	for _, elem := range arr {
		d, err := dicomdt.ParseJSON(elem)
		if err != nil {
			return nil, err
		}
		docs = append(docs, d)
	}
	return docs, nil
}

func buildWADOPath(baseURL, studyUID, seriesUID, sopUID string) string {
	p := strings.TrimRight(baseURL, "/") + "/studies/" + url.PathEscape(strings.TrimSpace(studyUID))
	if strings.TrimSpace(seriesUID) != "" {
		p += "/series/" + url.PathEscape(strings.TrimSpace(seriesUID))
	}
	if strings.TrimSpace(sopUID) != "" {
		p += "/instances/" + url.PathEscape(strings.TrimSpace(sopUID))
	}
	return p
}
