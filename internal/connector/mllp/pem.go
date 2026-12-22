// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func parseFirstCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	for len(pemBytes) > 0 {
		var blk *pem.Block
		blk, pemBytes = pem.Decode(pemBytes)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
	return nil, errors.New("mllp: no CERTIFICATE block in PEM")
}
