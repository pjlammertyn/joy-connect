// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSOAPWSSecurityWSAddressingListenerAndWSDL(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))

	const sampleWSDL = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
             xmlns:tns="urn:lab">
  <binding name="LabBinding" type="tns:LabPortType">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="SubmitOrder">
      <soap:operation soapAction="urn:lab#SubmitOrder" style="document"/>
    </operation>
  </binding>
  <service name="LabService">
    <port name="LabPort" binding="tns:LabBinding">
      <soap:address location="https://lab.example/soap"/>
    </port>
  </service>
</definitions>`

	ops, err := ParseWSDL([]byte(sampleWSDL))
	if err != nil || len(ops) != 1 || ops[0].Name != "SubmitOrder" || ops[0].SOAPAction != "urn:lab#SubmitOrder" || ops[0].Endpoint != "https://lab.example/soap" {
		t.Fatalf("ParseWSDL = (%+v, %v)", ops, err)
	}

	var gotReq SOAPRequest
	listener := NewSOAPListener(SOAPListenerConfig{
		WSDLDocument: []byte(sampleWSDL),
		Users:        map[string]string{"svc_lab": "s3cr3t"},
		Clock:        clk,
	}, func(_ context.Context, req SOAPRequest) ([]byte, error) {
		gotReq = req
		if strings.Contains(string(req.BodyXML), "FAIL") {
			return nil, errors.New("backend busy")
		}
		return []byte(`<OrderAck xmlns="urn:lab">ACCEPTED</OrderAck>`), nil
	})

	// GET ?wsdl serves the WSDL document.
	wsdlRec := httptest.NewRecorder()
	listener.ServeHTTP(wsdlRec, httptest.NewRequest(http.MethodGet, "/soap?wsdl", nil))
	if wsdlRec.Code != http.StatusOK || !strings.Contains(wsdlRec.Body.String(), "SubmitOrder") {
		t.Fatalf("GET ?wsdl = %d %s", wsdlRec.Code, wsdlRec.Body.String())
	}

	hClient := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{BaseURL: "https://lab.example", AllowedHosts: []string{"lab.example"}, AllowPrivate: true},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			listener.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	})

	// SOAP 1.1 with WS-Security digest + Timestamp + WS-Addressing.
	soapCli := NewSOAPClient(hClient, "https://lab.example/soap", false).WithOptions(SOAPOptions{
		WSSecurity: &WSSecurityConfig{
			Username:     "svc_lab",
			Password:     "s3cr3t",
			PasswordType: "digest",
			TimestampTTL: 5 * time.Minute,
			Nonce:        []byte("1234567890abcdef"),
		},
		WSAddressing: &WSAddressingConfig{Enabled: true},
		Clock:        clk,
	})
	respBody, err := soapCli.Call(ctx, "urn:lab#SubmitOrder", []byte(`<SubmitOrder xmlns="urn:lab"><id>42</id></SubmitOrder>`))
	if err != nil {
		t.Fatalf("SOAP 1.1 digest Call: %v", err)
	}
	if !strings.Contains(string(respBody), "ACCEPTED") || gotReq.Operation != "SubmitOrder" || gotReq.Action != "urn:lab#SubmitOrder" {
		t.Fatalf("unexpected SOAP response/req: body=%s req=%+v", string(respBody), gotReq)
	}

	// SOAP 1.2 with plaintext UsernameToken and Server Fault path.
	soap12Cli := NewSOAPClient(hClient, "https://lab.example/soap", true).WithOptions(SOAPOptions{
		WSSecurity: &WSSecurityConfig{Username: "svc_lab", Password: "s3cr3t", PasswordType: "text"},
		Clock:      clk,
	})
	if _, err := soap12Cli.Call(ctx, "urn:lab#SubmitOrder", []byte(`<SubmitOrder>FAIL</SubmitOrder>`)); err == nil {
		t.Fatal("expected SOAP 1.2 Fault error")
	}

	// Bad credentials -> Client Fault.
	badCli := NewSOAPClient(hClient, "https://lab.example/soap", false).WithOptions(SOAPOptions{
		WSSecurity: &WSSecurityConfig{Username: "svc_lab", Password: "wrong"},
		Clock:      clk,
	})
	if _, err := badCli.Call(ctx, "urn:lab#SubmitOrder", []byte(`<SubmitOrder/>`)); err == nil {
		t.Fatal("expected auth fault")
	}

	// DTD / XXE payload rejected before sending.
	xxe := []byte(`<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><SubmitOrder/>`)
	if _, err := soapCli.Call(ctx, "urn:lab#SubmitOrder", xxe); err == nil {
		t.Fatal("expected XXE rejection on SOAP client")
	}

	// ExtraHeaders + EnvelopeMode=full + listener edge paths (404 missing WSDL, 405 method, bad namespace, malformed XML).
	fullEnv := []byte(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Header/><soapenv:Body><SubmitOrder/></soapenv:Body></soapenv:Envelope>`)
	noAuthListener := NewSOAPListener(SOAPListenerConfig{}, nil)
	r404 := httptest.NewRecorder()
	noAuthListener.ServeHTTP(r404, httptest.NewRequest(http.MethodGet, "/soap?wsdl", nil))
	if r404.Code != http.StatusNotFound {
		t.Fatalf("missing WSDL status = %d, want 404", r404.Code)
	}
	r405 := httptest.NewRecorder()
	noAuthListener.ServeHTTP(r405, httptest.NewRequest(http.MethodPut, "/soap", nil))
	if r405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT status = %d, want 405", r405.Code)
	}
	rBadNS := httptest.NewRecorder()
	noAuthListener.ServeHTTP(rBadNS, httptest.NewRequest(http.MethodPost, "/soap", strings.NewReader(`<Envelope xmlns="urn:bad"><Body/></Envelope>`)))
	if rBadNS.Code != http.StatusInternalServerError || !strings.Contains(rBadNS.Body.String(), "VersionMismatch") {
		t.Fatalf("expected VersionMismatch fault, got %d %s", rBadNS.Code, rBadNS.Body.String())
	}
	rBadXML := httptest.NewRecorder()
	noAuthListener.ServeHTTP(rBadXML, httptest.NewRequest(http.MethodPost, "/soap", strings.NewReader(`<not-xml`)))
	if rBadXML.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 fault for bad XML, got %d", rBadXML.Code)
	}

	hNoAuth := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{BaseURL: "https://lab.example", AllowedHosts: []string{"lab.example"}, AllowPrivate: true},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			noAuthListener.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	})
	fullCli := NewSOAPClient(hNoAuth, "https://lab.example/soap", false).WithOptions(SOAPOptions{
		EnvelopeMode: "full",
		ExtraHeaders: []string{`<x:Trace xmlns:x="urn:t">1</x:Trace>`},
	})
	if out, err := fullCli.Call(ctx, "urn:lab#SubmitOrder", fullEnv); err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("full envelope call = (%s, %v)", string(out), err)
	}
	if _, err := ParseWSDL(xxe); err == nil {
		t.Fatal("expected ParseWSDL to reject XXE")
	}
}
