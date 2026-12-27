// SPDX-License-Identifier: MPL-2.0

package http

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- OASIS WS-Security UsernameToken Profile 1.0 mandates SHA-1 digest
	"crypto/subtle"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

const (
	soap11NS = "http://schemas.xmlsoap.org/soap/envelope/"
	soap12NS = "http://www.w3.org/2003/05/soap-envelope"
	wsseNS   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	wsuNS    = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
	wsaNS    = "http://www.w3.org/2005/08/addressing"

	defaultWSSMaxSkew = 5 * time.Minute
	maxSeenWSSEnonces = 10_000
)

// WSSecurityConfig configures OASIS WS-Security UsernameToken (text or SHA-1 digest) + Timestamp.
type WSSecurityConfig struct {
	Username     string
	Password     string
	PasswordType string // "text" (default) or "digest"
	TimestampTTL time.Duration
	Nonce        []byte // optional deterministic nonce for tests
}

// WSAddressingConfig configures WS-Addressing headers.
type WSAddressingConfig struct {
	Enabled   bool
	To        string
	Action    string
	MessageID string
}

// SOAPOptions configures advanced SOAP 1.1 / 1.2 XML options (M10).
type SOAPOptions struct {
	WSSecurity   *WSSecurityConfig
	WSAddressing *WSAddressingConfig
	ExtraHeaders []string
	EnvelopeMode string // "body" (default) or "full"
	Clock        clock.Clock
}

// SOAPClient executes SOAP 1.1 / 1.2 requests over httpx.Client.
type SOAPClient struct {
	client *httpx.Client
	url    string
	soap12 bool
	opts   SOAPOptions
}

// NewSOAPClient constructs a SOAPClient targeting url.
func NewSOAPClient(client *httpx.Client, url string, soap12 bool) *SOAPClient {
	return &SOAPClient{client: client, url: url, soap12: soap12}
}

// WithOptions attaches WS-Security, WS-Addressing, or custom envelope options to a SOAPClient copy.
func (s *SOAPClient) WithOptions(opts SOAPOptions) *SOAPClient {
	cp := *s
	cp.opts = opts
	return &cp
}

// ComputeUsernameTokenDigest computes OASIS UsernameToken Profile 1.0 digest: Base64(SHA1(nonce + created + password)).
func ComputeUsernameTokenDigest(nonce []byte, created, password string) string {
	h := sha1.New() // #nosec G401 -- OASIS WS-Security UsernameToken Profile 1.0 mandates SHA-1 digest
	_, _ = h.Write(nonce)
	_, _ = h.Write([]byte(created))
	_, _ = h.Write([]byte(password))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Call wraps bodyXML in a SOAP Envelope, dispatches it with action, and returns inner XML or a Fault error.
func (s *SOAPClient) Call(ctx context.Context, action string, bodyXML []byte) ([]byte, error) {
	if err := rejectXMLDTD(bodyXML); err != nil {
		return nil, err
	}
	ns := soap11NS
	ct := "text/xml; charset=utf-8"
	if s.soap12 {
		ns = soap12NS
		ct = fmt.Sprintf(`application/soap+xml; charset=utf-8; action=%q`, action)
	}

	var envelope []byte
	if strings.EqualFold(s.opts.EnvelopeMode, "full") {
		if err := rejectXMLDTDStrict(bodyXML); err != nil {
			return nil, err
		}
		envelope = bodyXML
	} else {
		for _, hdr := range s.opts.ExtraHeaders {
			if err := rejectXMLDTD([]byte(hdr)); err != nil {
				return nil, err
			}
		}
		hdrXML := s.buildHeaders(action)
		if hdrXML == "" {
			envelope = []byte(fmt.Sprintf(`<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Header/><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>`,
				ns, string(bodyXML)))
		} else {
			envelope = []byte(fmt.Sprintf(`<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Header>%s</soapenv:Header><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>`,
				ns, hdrXML, string(bodyXML)))
		}
	}

	hdrs := map[string]string{"Content-Type": ct}
	if !s.soap12 && action != "" {
		hdrs["SOAPAction"] = fmt.Sprintf("%q", action)
	}

	resp, err := s.client.Do(ctx, http.MethodPost, s.url, hdrs, envelope)
	if err != nil {
		return nil, err
	}
	if err := rejectXMLDTDStrict(resp.Body); err != nil {
		return nil, err
	}

	var parsed struct {
		Body struct {
			Inner []byte `xml:",innerxml"`
			Fault *struct {
				Code   string `xml:"faultcode"`
				String string `xml:"faultstring"`
				Code12 struct {
					Value string `xml:"Value"`
				} `xml:"Code"`
				Reason struct {
					Text string `xml:"Text"`
				} `xml:"Reason"`
			} `xml:"Fault"`
		} `xml:"Body"`
	}
	if uerr := xml.Unmarshal(resp.Body, &parsed); uerr != nil {
		return nil, errs.Wrap(errs.KindInternal, "soap.decode_failed", "parse SOAP response", uerr)
	}
	if parsed.Body.Fault != nil {
		msg := parsed.Body.Fault.String
		if msg == "" {
			msg = parsed.Body.Fault.Reason.Text
		}
		code := strings.ToLower(parsed.Body.Fault.Code + " " + parsed.Body.Fault.Code12.Value)
		kind := errs.KindBadRequest
		if strings.Contains(code, "server") || strings.Contains(code, "receiver") {
			kind = errs.KindBusy
		}
		return resp.Body, errs.New(kind, "soap.fault", fmt.Sprintf("SOAP Fault: %s", msg))
	}
	return parsed.Body.Inner, nil
}

func (s *SOAPClient) buildHeaders(action string) string {
	var b strings.Builder
	clk := s.opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	now := clk.Now().UTC()

	if ws := s.opts.WSSecurity; ws != nil && ws.Username != "" {
		b.WriteString(`<wsse:Security xmlns:wsse="` + wsseNS + `" xmlns:wsu="` + wsuNS + `">`)
		if ws.TimestampTTL > 0 {
			created := now.Format(time.RFC3339)
			expires := now.Add(ws.TimestampTTL).Format(time.RFC3339)
			b.WriteString(`<wsu:Timestamp><wsu:Created>` + xmlEscape(created) + `</wsu:Created><wsu:Expires>` + xmlEscape(expires) + `</wsu:Expires></wsu:Timestamp>`)
		}
		b.WriteString(`<wsse:UsernameToken><wsse:Username>` + xmlEscape(ws.Username) + `</wsse:Username>`)
		if strings.EqualFold(ws.PasswordType, "digest") {
			nonce := ws.Nonce
			if len(nonce) == 0 {
				nonce = make([]byte, 16)
				_, _ = rand.Read(nonce)
			}
			created := now.Format(time.RFC3339)
			digest := ComputeUsernameTokenDigest(nonce, created, ws.Password)
			b.WriteString(`<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">` + xmlEscape(digest) + `</wsse:Password>`)
			b.WriteString(`<wsse:Nonce>` + base64.StdEncoding.EncodeToString(nonce) + `</wsse:Nonce>`)
			b.WriteString(`<wsu:Created>` + xmlEscape(created) + `</wsu:Created>`)
		} else {
			b.WriteString(`<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">` + xmlEscape(ws.Password) + `</wsse:Password>`)
		}
		b.WriteString(`</wsse:UsernameToken></wsse:Security>`)
	}

	if wsa := s.opts.WSAddressing; wsa != nil && wsa.Enabled {
		to := wsa.To
		if to == "" {
			to = s.url
		}
		act := wsa.Action
		if act == "" {
			act = action
		}
		msgID := wsa.MessageID
		if msgID == "" {
			msgID = "urn:uuid:joy-connect-" + fmt.Sprintf("%d", now.UnixNano())
		}
		b.WriteString(`<wsa:To xmlns:wsa="` + wsaNS + `">` + xmlEscape(to) + `</wsa:To>`)
		b.WriteString(`<wsa:Action xmlns:wsa="` + wsaNS + `">` + xmlEscape(act) + `</wsa:Action>`)
		b.WriteString(`<wsa:MessageID xmlns:wsa="` + wsaNS + `">` + xmlEscape(msgID) + `</wsa:MessageID>`)
		b.WriteString(`<wsa:ReplyTo xmlns:wsa="` + wsaNS + `"><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo>`)
	}

	for _, h := range s.opts.ExtraHeaders {
		b.WriteString(h)
	}
	return b.String()
}

// SOAPListenerConfig configures an inbound SOAP 1.1/1.2 XML endpoint with optional WSDL and WS-Security.
type SOAPListenerConfig struct {
	MaxBodyBytes  int64
	WSDLDocument  []byte            // served on GET ?wsdl when non-empty
	Users         map[string]string // optional username -> plaintext password for WS-Security verification
	RequireDigest bool              // reject PasswordText when true
	MaxSkew       time.Duration     // WS-Security Created/Timestamp freshness tolerance (default 5m)
	Clock         clock.Clock
}

// SOAPRequest carries extracted SOAP metadata and body XML to the handler.
type SOAPRequest struct {
	SOAPVersion string // "1.1" or "1.2"
	Action      string
	Operation   string
	BodyXML     []byte
}

// SOAPListener serves SOAP 1.1/1.2 XML envelopes, validates WS-Security when configured, and publishes ?wsdl.
type SOAPListener struct {
	cfg        SOAPListenerConfig
	handler    func(ctx context.Context, req SOAPRequest) ([]byte, error)
	mu         sync.Mutex
	seenNonces map[string]time.Time
}

// NewSOAPListener builds a SOAP XML HTTP handler.
func NewSOAPListener(cfg SOAPListenerConfig, handler func(ctx context.Context, req SOAPRequest) ([]byte, error)) *SOAPListener {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 16 << 20
	}
	if cfg.MaxSkew <= 0 {
		cfg.MaxSkew = defaultWSSMaxSkew
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.Real()
	}
	return &SOAPListener{
		cfg:        cfg,
		handler:    handler,
		seenNonces: make(map[string]time.Time),
	}
}

func (l *SOAPListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Query().Has("wsdl") {
		if len(l.cfg.WSDLDocument) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(l.cfg.WSDLDocument)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, l.cfg.MaxBodyBytes+1))
	if err != nil || int64(len(raw)) > l.cfg.MaxBodyBytes {
		writeSOAPFault(w, false, "Client", "request body invalid or too large")
		return
	}
	if err := rejectXMLDTDStrict(raw); err != nil {
		writeSOAPFault(w, false, "Client", "XML DTD/ENTITY forbidden or malformed")
		return
	}

	var env struct {
		XMLName xml.Name
		Header  struct {
			Security *wsseSecurity `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd Security"`
		} `xml:"Header"`
		Body struct {
			Inner []byte `xml:",innerxml"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(raw, &env); err != nil {
		writeSOAPFault(w, false, "Client", "malformed SOAP envelope")
		return
	}

	soap12 := env.XMLName.Space == soap12NS
	version := "1.1"
	if soap12 {
		version = "1.2"
	} else if env.XMLName.Space != soap11NS {
		writeSOAPFault(w, false, "VersionMismatch", "unsupported SOAP envelope namespace")
		return
	}

	if len(l.cfg.Users) > 0 {
		if !l.verifyWSSecurity(env.Header.Security) {
			writeSOAPFault(w, soap12, "Client", "WS-Security authentication failed")
			return
		}
	}

	action := strings.Trim(r.Header.Get("SOAPAction"), `" `)
	opName := firstChildLocalName(env.Body.Inner)
	respInner := []byte(`<Ack xmlns="urn:joy-connect">OK</Ack>`)
	if l.handler != nil {
		out, herr := l.handler(r.Context(), SOAPRequest{
			SOAPVersion: version,
			Action:      action,
			Operation:   opName,
			BodyXML:     bytes.TrimSpace(env.Body.Inner),
		})
		if herr != nil {
			writeSOAPFault(w, soap12, "Server", "internal SOAP processing error")
			return
		}
		if len(out) > 0 {
			respInner = out
		}
	}

	ns := soap11NS
	ct := "text/xml; charset=utf-8"
	if soap12 {
		ns = soap12NS
		ct = "application/soap+xml; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>`, ns, string(respInner))
}

type wsseSecurity struct {
	Timestamp *struct {
		Created string `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd Created"`
		Expires string `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd Expires"`
	} `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd Timestamp"`
	UsernameToken *struct {
		Username string `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd Username"`
		Password struct {
			Type  string `xml:"Type,attr"`
			Value string `xml:",chardata"`
		} `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd Password"`
		Nonce   string `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd Nonce"`
		Created string `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd Created"`
	} `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd UsernameToken"`
}

func (l *SOAPListener) verifyWSSecurity(sec *wsseSecurity) bool {
	if sec == nil || sec.UsernameToken == nil {
		return false
	}
	now := l.cfg.Clock.Now().UTC()
	maxSkew := l.cfg.MaxSkew
	if maxSkew <= 0 {
		maxSkew = defaultWSSMaxSkew
	}
	if sec.Timestamp != nil {
		if tsCreated := strings.TrimSpace(sec.Timestamp.Created); tsCreated != "" {
			ct, err := parseWSSDateTime(tsCreated)
			if err != nil || absDuration(now.Sub(ct)) > maxSkew {
				return false
			}
		}
		if tsExpires := strings.TrimSpace(sec.Timestamp.Expires); tsExpires != "" {
			et, err := parseWSSDateTime(tsExpires)
			if err != nil || now.After(et) {
				return false
			}
		}
	}

	ut := sec.UsernameToken
	username := strings.TrimSpace(ut.Username)
	expected, ok := l.cfg.Users[username]
	if !ok || username == "" || expected == "" {
		return false
	}
	isDigest := strings.Contains(ut.Password.Type, "PasswordDigest")
	if l.cfg.RequireDigest && !isDigest {
		return false
	}
	if isDigest {
		createdStr := strings.TrimSpace(ut.Created)
		createdTime, err := parseWSSDateTime(createdStr)
		if err != nil || absDuration(now.Sub(createdTime)) > maxSkew {
			return false
		}
		nonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ut.Nonce))
		if err != nil || len(nonce) == 0 {
			return false
		}
		want := ComputeUsernameTokenDigest(nonce, createdStr, expected)
		if subtle.ConstantTimeCompare([]byte(want), []byte(strings.TrimSpace(ut.Password.Value))) != 1 {
			return false
		}
		replayKey := username + "\x00" + base64.StdEncoding.EncodeToString(nonce)
		return l.recordWSSNonce(replayKey, now, maxSkew*2)
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(ut.Password.Value))) == 1
}

func (l *SOAPListener) recordWSSNonce(key string, now time.Time, ttl time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seenNonces == nil {
		l.seenNonces = make(map[string]time.Time)
	}
	for k, exp := range l.seenNonces {
		if !now.Before(exp) {
			delete(l.seenNonces, k)
		}
	}
	if exp, exists := l.seenNonces[key]; exists && now.Before(exp) {
		return false
	}
	if len(l.seenNonces) >= maxSeenWSSEnonces {
		return false
	}
	l.seenNonces[key] = now.Add(ttl)
	return true
}

func parseWSSDateTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid WS-Security timestamp")
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// WSDLOperation describes one operation parsed from a WSDL 1.1 document.
type WSDLOperation struct {
	Name       string `json:"name"`
	SOAPAction string `json:"soap_action"`
	Endpoint   string `json:"endpoint"`
	Style      string `json:"style"`
}

// ParseWSDL parses a WSDL 1.1 document subset into an operation catalog, rejecting DTD/XXE.
func ParseWSDL(raw []byte) ([]WSDLOperation, error) {
	if err := rejectXMLDTDStrict(raw); err != nil {
		return nil, err
	}
	var defs struct {
		Bindings []struct {
			Name       string `xml:"name,attr"`
			Operations []struct {
				Name     string `xml:"name,attr"`
				SOAP11Op *struct {
					Action string `xml:"soapAction,attr"`
					Style  string `xml:"style,attr"`
				} `xml:"http://schemas.xmlsoap.org/wsdl/soap/ operation"`
				SOAP12Op *struct {
					Action string `xml:"soapAction,attr"`
					Style  string `xml:"style,attr"`
				} `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ operation"`
			} `xml:"operation"`
		} `xml:"binding"`
		Services []struct {
			Ports []struct {
				Binding string `xml:"binding,attr"`
				Addr11  *struct {
					Location string `xml:"location,attr"`
				} `xml:"http://schemas.xmlsoap.org/wsdl/soap/ address"`
				Addr12 *struct {
					Location string `xml:"location,attr"`
				} `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ address"`
			} `xml:"port"`
		} `xml:"service"`
	}
	if err := xml.Unmarshal(raw, &defs); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "soap.wsdl_parse", "parse WSDL", err)
	}
	endpointByBinding := make(map[string]string)
	for _, svc := range defs.Services {
		for _, p := range svc.Ports {
			bName := p.Binding
			if idx := strings.LastIndex(bName, ":"); idx >= 0 {
				bName = bName[idx+1:]
			}
			if p.Addr11 != nil && p.Addr11.Location != "" {
				endpointByBinding[bName] = p.Addr11.Location
			} else if p.Addr12 != nil && p.Addr12.Location != "" {
				endpointByBinding[bName] = p.Addr12.Location
			}
		}
	}
	var ops []WSDLOperation
	for _, b := range defs.Bindings {
		ep := endpointByBinding[b.Name]
		for _, op := range b.Operations {
			wop := WSDLOperation{Name: op.Name, Endpoint: ep, Style: "document"}
			if op.SOAP11Op != nil {
				wop.SOAPAction = op.SOAP11Op.Action
				if op.SOAP11Op.Style != "" {
					wop.Style = op.SOAP11Op.Style
				}
			} else if op.SOAP12Op != nil {
				wop.SOAPAction = op.SOAP12Op.Action
				if op.SOAP12Op.Style != "" {
					wop.Style = op.SOAP12Op.Style
				}
			}
			ops = append(ops, wop)
		}
	}
	return ops, nil
}

func writeSOAPFault(w http.ResponseWriter, soap12 bool, code, msg string) {
	if soap12 {
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		c12 := "soapenv:Sender"
		if strings.EqualFold(code, "Server") {
			c12 = "soapenv:Receiver"
		}
		_, _ = fmt.Fprintf(w, `<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Body><soapenv:Fault><soapenv:Code><soapenv:Value>%s</soapenv:Value></soapenv:Code><soapenv:Reason><soapenv:Text xml:lang="en">%s</soapenv:Text></soapenv:Reason></soapenv:Fault></soapenv:Body></soapenv:Envelope>`, soap12NS, c12, xmlEscape(msg))
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = fmt.Fprintf(w, `<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Body><soapenv:Fault><faultcode>soapenv:%s</faultcode><faultstring>%s</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`, soap11NS, xmlEscape(code), xmlEscape(msg))
}

func rejectXMLDTD(raw []byte) error {
	return scanXMLDTD(raw, false)
}

func rejectXMLDTDStrict(raw []byte) error {
	return scanXMLDTD(raw, true)
}

func scanXMLDTD(raw []byte, failOnErr bool) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Entity = map[string]string{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if failOnErr {
				return errs.Wrap(errs.KindValidation, "soap.xml_invalid", "malformed XML", err)
			}
			// Let main unmarshal handle syntax errors on partial XML fragments.
			return nil
		}
		if dir, ok := tok.(xml.Directive); ok {
			upper := strings.ToUpper(string(dir))
			if strings.Contains(upper, "DOCTYPE") || strings.Contains(upper, "ENTITY") {
				return errs.New(errs.KindValidation, "soap.xxe_rejected", "XML DTD/ENTITY directives are forbidden")
			}
		}
	}
}

func firstChildLocalName(inner []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(inner))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local
		}
	}
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
