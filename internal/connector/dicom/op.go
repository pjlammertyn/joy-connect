// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"

	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Client executes C-ECHO, C-FIND, C-MOVE, and C-GET DIMSE-C operations against a remote DICOM AE.
type Client struct {
	CallingAE string
	CalledAE  string
	Addr      string
	MaxPDU    uint32
	Dial      dicomnet.DialFunc
	DB        *sqlite.Store
	FlowID    string
}

func (c *Client) maxPDU() uint32 {
	if c.MaxPDU == 0 {
		return dicomnet.DefaultMaxPDU
	}
	return c.MaxPDU
}

// Echo runs C-ECHO verification against the remote AE.
func (c *Client) Echo(ctx context.Context) error {
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicomnet.SOPVerification, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return err
	}
	defer func() { _ = assoc.Release() }()
	return dicomnet.CEcho(ctx, assoc)
}

// Find executes C-FIND against the remote AE.
func (c *Client) Find(ctx context.Context, sopClassUID string, queryDataset []byte) ([][]byte, error) {
	if sopClassUID == "" {
		sopClassUID = dicomnet.SOPStudyRootFind
	}
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: sopClassUID, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return nil, err
	}
	defer func() { _ = assoc.Release() }()
	return dicomnet.CFind(ctx, assoc, sopClassUID, queryDataset)
}

// Move issues C-MOVE and records job tracking in SQLite dicom_move_jobs when DB is set.
func (c *Client) Move(ctx context.Context, sopClassUID, destAE, studyUID string, queryDataset []byte) (dicomnet.MoveJob, error) {
	if sopClassUID == "" {
		sopClassUID = dicomnet.SOPStudyRootMove
	}
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: sopClassUID, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return dicomnet.MoveJob{}, err
	}
	defer func() { _ = assoc.Release() }()
	return dicomnet.CMove(ctx, assoc, sopClassUID, destAE, studyUID, queryDataset, c.DB, c.FlowID)
}

// Get executes C-GET receiving sub-store instances over the same association.
func (c *Client) Get(ctx context.Context, sopClassUID string, queryDataset []byte, onStore func(sopClass, sopInst string, ds []byte) error) (int, error) {
	if sopClassUID == "" {
		sopClassUID = dicomnet.SOPStudyRootGet
	}
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: sopClassUID, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
		{ID: 3, AbstractSyntax: dicomnet.SOPCTImageStorage, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return 0, err
	}
	defer func() { _ = assoc.Release() }()
	return dicomnet.CGet(ctx, assoc, sopClassUID, queryDataset, onStore)
}

// CommitRequest sends a Storage Commitment Push Model N-ACTION-RQ for refs.
// When waitSameAssoc is true, it negotiates SCP+SCU role selection and synchronously awaits the
// N-EVENT-REPORT-RQ on the same association; otherwise it returns immediately after N-ACTION-RSP.
func (c *Client) CommitRequest(ctx context.Context, txUID string, refs []SOPRef, waitSameAssoc bool) (CommitResult, error) {
	if txUID == "" {
		txUID = dicomdt.NewUUIDDerivedUID()
	}
	var roles []dicomnet.RoleSelectionSpec
	if waitSameAssoc {
		roles = []dicomnet.RoleSelectionSpec{{
			SOPClassUID: dicomnet.SOPStorageCommitmentPushModel,
			SCURole:     true,
			SCPRole:     true,
		}}
	} else {
		roles = []dicomnet.RoleSelectionSpec{{
			SOPClassUID: dicomnet.SOPStorageCommitmentPushModel,
			SCURole:     true,
			SCPRole:     false,
		}}
	}
	assoc, err := dicomnet.AssociateWithRoles(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicomnet.SOPStorageCommitmentPushModel, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, roles, c.maxPDU())
	if err != nil {
		return CommitResult{}, err
	}
	defer func() { _ = assoc.Release() }()

	payload := EncodeCommitRequestBinary(CommitRequest{
		TransactionUID: txUID,
		RetrieveAET:    c.CalledAE,
		ReferencedSOPs: refs,
	})
	if _, err := dicomnet.NAction(
		ctx, assoc,
		dicomnet.SOPStorageCommitmentPushModel,
		dicomnet.SOPStorageCommitmentPushModelInstance,
		StorageCommitActionRequest,
		payload,
	); err != nil {
		return CommitResult{}, err
	}
	if !waitSameAssoc {
		return CommitResult{TransactionUID: txUID, RetrieveAET: c.CalledAE}, nil
	}
	ev, err := dicomnet.ReceiveNEventReport(ctx, assoc)
	if err != nil {
		return CommitResult{}, err
	}
	return DecodeCommitResult(ev.Dataset, ev.EventTypeID)
}

// MPPSCreate opens an MPPS instance via DIMSE N-CREATE-RQ (IN PROGRESS) and returns the AffectedSOPInstanceUID.
func (c *Client) MPPSCreate(ctx context.Context, sopInstanceUID string, dataset []byte) (string, error) {
	if sopInstanceUID == "" {
		sopInstanceUID = dicomdt.NewUUIDDerivedUID()
	}
	doc, err := DecodeDatasetDocument(dataset, dicomnet.TSExplicitVRLE)
	if err != nil {
		return "", err
	}
	wire := EncodeDocumentExplicitLE(doc)
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicomnet.SOPMPPS, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return "", err
	}
	defer func() { _ = assoc.Release() }()

	resp, err := dicomnet.NCreate(ctx, assoc, dicomnet.SOPMPPS, sopInstanceUID, wire)
	if err != nil {
		return "", err
	}
	if resp.AffectedSOPInstanceUID != "" {
		return resp.AffectedSOPInstanceUID, nil
	}
	return sopInstanceUID, nil
}

// MPPSSet updates an existing MPPS instance (e.g. COMPLETED or DISCONTINUED + dose attributes) via DIMSE N-SET-RQ.
func (c *Client) MPPSSet(ctx context.Context, sopInstanceUID string, dataset []byte) error {
	doc, err := DecodeDatasetDocument(dataset, dicomnet.TSExplicitVRLE)
	if err != nil {
		return err
	}
	wire := EncodeDocumentExplicitLE(doc)
	assoc, err := dicomnet.Associate(ctx, c.Dial, c.Addr, c.CallingAE, c.CalledAE, []dicomnet.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicomnet.SOPMPPS, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}},
	}, c.maxPDU())
	if err != nil {
		return err
	}
	defer func() { _ = assoc.Release() }()

	_, err = dicomnet.NSet(ctx, assoc, dicomnet.SOPMPPS, sopInstanceUID, wire)
	return err
}
