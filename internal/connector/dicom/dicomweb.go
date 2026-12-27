// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

const (
	DefaultSTOWMaxParts         = 10000
	DefaultSTOWMaxObjectSize    = 64 << 20
	DefaultSTOWMaxTotalReqBytes = 256 << 20
)

var dicomUIDRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

func validateDICOMUID(uid string) error {
	s := strings.TrimSpace(uid)
	if s == "" || len(s) > 64 || !dicomUIDRe.MatchString(s) {
		return errs.New(errs.KindValidation, "dicomweb.invalid_uid", fmt.Sprintf("invalid DICOM UID %q", uid))
	}
	return nil
}

func validateQIDOLevel(level string) (string, error) {
	lvl := strings.Trim(strings.ToLower(strings.TrimSpace(level)), "/")
	if lvl == "" {
		return "studies", nil
	}
	switch lvl {
	case "studies", "series", "instances":
		return lvl, nil
	}
	parts := strings.Split(lvl, "/")
	switch len(parts) {
	case 3:
		if parts[0] == "studies" && (parts[2] == "series" || parts[2] == "instances") && validateDICOMUID(parts[1]) == nil {
			return lvl, nil
		}
	case 5:
		if parts[0] == "studies" && parts[2] == "series" && parts[4] == "instances" &&
			validateDICOMUID(parts[1]) == nil && validateDICOMUID(parts[3]) == nil {
			return lvl, nil
		}
	}
	return "", errs.New(errs.KindValidation, "dicomweb.invalid_qido_level", fmt.Sprintf("invalid QIDO level %q", level))
}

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
	if s := strings.TrimSpace(studyUID); s != "" {
		if err := validateDICOMUID(s); err != nil {
			return STOWResult{}, err
		}
		target += "/" + url.PathEscape(s)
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
	lvl, err := validateQIDOLevel(level)
	if err != nil {
		return nil, err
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
	wadoPath, err := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID)
	if err != nil {
		return nil, err
	}
	path := wadoPath + "/metadata"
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
	if ts := strings.TrimSpace(transferSyntax); ts != "" {
		if err := validateDICOMUID(ts); err != nil {
			return blob.Ref{}, err
		}
		accept = fmt.Sprintf(`application/dicom; transfer-syntax=%s`, ts)
	}
	path, err := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID)
	if err != nil {
		return blob.Ref{}, err
	}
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
	wadoPath, err := buildWADOPath(c.BaseURL, studyUID, seriesUID, sopUID)
	if err != nil {
		return nil, err
	}
	path := wadoPath + "/frames/" + strings.Join(nums, ",")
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
	MaxObjectSize        int64
	MaxParts             int
	MaxTotalRequestBytes int64
	InlineLimit          int
	AuthConfig           *httpx.AuthConfig // optional inbound bearer/basic auth check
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
	if cfg.MaxTotalRequestBytes <= 0 {
		cfg.MaxTotalRequestBytes = DefaultSTOWMaxTotalReqBytes
	}
	return &STOWListener{cfg: cfg, blobs: blobs, onInstance: onInstance}
}

func (l *STOWListener) authenticate(r *http.Request) bool {
	if l.cfg.AuthConfig == nil {
		return true
	}
	ac := l.cfg.AuthConfig
	switch ac.Type {
	case "", httpx.AuthNone:
		return true
	case httpx.AuthBearer:
		if ac.Token == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(authz, prefix)), []byte(ac.Token)) == 1
	case httpx.AuthBasic:
		if ac.Username == "" || ac.Password == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Basic "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authz, prefix))
		if err != nil {
			return false
		}
		expected := ac.Username + ":" + ac.Password
		return subtle.ConstantTimeCompare(dec, []byte(expected)) == 1
	default:
		return false
	}
}

func (l *STOWListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !l.authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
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
		if studyUID != "" {
			if err := validateDICOMUID(studyUID); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
	}

	body := http.MaxBytesReader(w, r.Body, l.cfg.MaxTotalRequestBytes)
	mr := multipart.NewReader(body, params["boundary"])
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

func buildWADOPath(baseURL, studyUID, seriesUID, sopUID string) (string, error) {
	st := strings.TrimSpace(studyUID)
	if err := validateDICOMUID(st); err != nil {
		return "", err
	}
	p := strings.TrimRight(baseURL, "/") + "/studies/" + url.PathEscape(st)
	if sr := strings.TrimSpace(seriesUID); sr != "" {
		if err := validateDICOMUID(sr); err != nil {
			return "", err
		}
		p += "/series/" + url.PathEscape(sr)
	}
	if sp := strings.TrimSpace(sopUID); sp != "" {
		if err := validateDICOMUID(sp); err != nil {
			return "", err
		}
		p += "/instances/" + url.PathEscape(sp)
	}
	return p, nil
}
