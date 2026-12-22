// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"io"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// SenderConfig configures a DICOM C-STORE SCU sender.
type SenderConfig struct {
	CallingAE string
	CalledAE  string
	Addr      string
	MaxPDU    uint32
	Dial      dicomnet.DialFunc
}

// Sender transmits DICOM objects over Upper Layer associations, resolving offloaded blobs when present.
type Sender struct {
	cfg   SenderConfig
	blobs *blob.Store
}

// NewSender creates a DICOM Storage SCU Sender.
func NewSender(cfg SenderConfig, blobs *blob.Store) *Sender {
	if cfg.MaxPDU == 0 {
		cfg.MaxPDU = dicomnet.DefaultMaxPDU
	}
	return &Sender{cfg: cfg, blobs: blobs}
}

// SendRaw connects, negotiates sopClassUID, transmits rawDataset via C-STORE, and releases cleanly.
func (s *Sender) SendRaw(ctx context.Context, sopClassUID, sopInstanceUID string, rawDataset []byte) error {
	if sopClassUID == "" {
		sopClassUID = dicomnet.SOPCTImageStorage
	}
	if sopInstanceUID == "" {
		sopInstanceUID = dicomdt.NewUUIDDerivedUID()
	}
	assoc, err := dicomnet.Associate(ctx, s.cfg.Dial, s.cfg.Addr, s.cfg.CallingAE, s.cfg.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: sopClassUID, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, s.cfg.MaxPDU)
	if err != nil {
		return err
	}
	defer func() { _ = assoc.Release() }()
	return dicomnet.CStore(ctx, assoc, sopClassUID, sopInstanceUID, rawDataset)
}

// SendDocument resolves any BulkDataURI in doc from blobs (falling back to doc.Serialize()) and sends via C-STORE.
func (s *Sender) SendDocument(ctx context.Context, doc *dicomdt.Document) error {
	if doc == nil {
		return errs.New(errs.KindValidation, "dicomconn.nil_doc", "DICOM document required")
	}
	var payload []byte
	if uri := doc.GetBulk("PixelData"); uri != "" && s.blobs != nil {
		ref, err := blob.ParseRef(uri)
		if err != nil {
			return err
		}
		rc, err := s.blobs.Open(ctx, ref)
		if err != nil {
			return err
		}
		payload, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	} else {
		var err error
		payload, err = doc.Serialize()
		if err != nil {
			return err
		}
	}
	return s.SendRaw(ctx, doc.SOPClass(), doc.SOPInstance(), payload)
}
