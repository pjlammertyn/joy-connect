// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const defaultMaxReverseCommitWorkers = 16

// ReceivedObject describes a DICOM SOP instance accepted by SCP.
type ReceivedObject struct {
	CallingAE      string
	CalledAE       string
	SOPClassUID    string
	SOPInstanceUID string
	RawDataset     []byte
	BlobRef        *blob.Ref
	Document       *dicomdt.Document
}

// SCPConfig configures a DICOM Storage/Verification/Q-R/MWL/Commit/MPPS SCP listener.
type SCPConfig struct {
	CalledAEs               []string
	AllowedCallingAEs       []string
	TLSConfig               *tls.Config
	MaxPDU                  uint32
	MaxReverseCommitWorkers int
	SupportedSOPs           map[string][]string
	WorklistProvider        bool
	WorklistStore           *WorklistStore
	WorklistFlowID          string
	WorklistMaxRes          int
	StorageCommitment       bool
	CommitStore             *StorageCommitmentStore
	CommitFlowID            string
	CommitVerifier          CommitVerifier
	ReverseAEResolver       ReverseAEResolver
	Dial                    dicomnet.DialFunc
	OnCommitReport          func(context.Context, CommitResult)
	MPPSProvider            bool
	MPPSStore               *MPPSStore
	MPPSFlowID              string
	OnMPPSEvent             func(context.Context, MPPSEvent)
}

// SCP accepts incoming DICOM associations and dispatches DIMSE services.
type SCP struct {
	cfg    SCPConfig
	blobs  *blob.Store
	revSem chan struct{}
}

// NewSCP creates a DICOM SCP instance.
func NewSCP(cfg SCPConfig, blobs *blob.Store) *SCP {
	if cfg.MaxPDU == 0 {
		cfg.MaxPDU = dicomnet.DefaultMaxPDU
	}
	if cfg.MaxReverseCommitWorkers <= 0 {
		cfg.MaxReverseCommitWorkers = defaultMaxReverseCommitWorkers
	}
	if len(cfg.SupportedSOPs) == 0 {
		cfg.SupportedSOPs = map[string][]string{
			dicomnet.SOPVerification:   {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
			dicomnet.SOPCTImageStorage: {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
			dicomnet.SOPStudyRootFind:  {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
			dicomnet.SOPStudyRootMove:  {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
			dicomnet.SOPStudyRootGet:   {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
		}
	}
	if cfg.WorklistProvider {
		if _, exists := cfg.SupportedSOPs[dicomnet.SOPModalityWorklistFind]; !exists {
			cfg.SupportedSOPs[dicomnet.SOPModalityWorklistFind] = []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}
		}
	}
	if cfg.StorageCommitment {
		if _, exists := cfg.SupportedSOPs[dicomnet.SOPStorageCommitmentPushModel]; !exists {
			cfg.SupportedSOPs[dicomnet.SOPStorageCommitmentPushModel] = []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}
		}
	}
	if cfg.MPPSProvider {
		if _, exists := cfg.SupportedSOPs[dicomnet.SOPMPPS]; !exists {
			cfg.SupportedSOPs[dicomnet.SOPMPPS] = []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE}
		}
	}
	return &SCP{
		cfg:    cfg,
		blobs:  blobs,
		revSem: make(chan struct{}, cfg.MaxReverseCommitWorkers),
	}
}

// ServeConn handles a single accepted DICOM transport connection until release or error.
func (s *SCP) ServeConn(ctx context.Context, conn net.Conn, onStore func(context.Context, ReceivedObject) error, customHandlers *dicomnet.Handlers) error {
	defer func() { _ = conn.Close() }()
	if s.cfg.TLSConfig != nil {
		tlsConn := tls.Server(conn, s.cfg.TLSConfig)
		hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			return err
		}
		conn = tlsConn
	}
	assoc, err := dicomnet.Accept(ctx, conn, s.cfg.CalledAEs, s.cfg.SupportedSOPs, s.cfg.MaxPDU)
	if err != nil {
		return err
	}
	if err := dicomnet.ValidateAETitle(assoc.CallingAE); err != nil {
		_ = assoc.Abort(2)
		return err
	}
	if err := dicomnet.ValidateAETitle(assoc.CalledAE); err != nil {
		_ = assoc.Abort(2)
		return err
	}
	if len(s.cfg.AllowedCallingAEs) > 0 && !slices.Contains(s.cfg.AllowedCallingAEs, assoc.CallingAE) {
		_ = assoc.Abort(2)
		return errs.New(errs.KindForbidden, "dicom.calling_ae_denied", fmt.Sprintf("calling AE %q not allowed", assoc.CallingAE))
	}

	var h dicomnet.Handlers
	if customHandlers != nil {
		h = *customHandlers
	}
	if h.Blobs == nil {
		h.Blobs = s.blobs
	}
	if h.OnWorklistFind == nil && s.cfg.WorklistProvider && s.cfg.WorklistStore != nil {
		h.OnWorklistFind = func(ctx context.Context, query []byte) ([][]byte, bool, error) {
			qDoc, err := dicomdt.ParseJSON(query)
			if err != nil {
				qDoc = dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
			}
			docs, unsup, err := s.cfg.WorklistStore.Query(ctx, s.cfg.WorklistFlowID, qDoc, s.cfg.WorklistMaxRes)
			if err != nil {
				return nil, unsup, err
			}
			out := make([][]byte, 0, len(docs))
			for _, d := range docs {
				if b, serr := d.Serialize(); serr == nil {
					out = append(out, b)
				}
			}
			return out, unsup, nil
		}
	}
	if h.OnStore == nil && (onStore != nil || (s.cfg.StorageCommitment && s.cfg.CommitStore != nil)) {
		h.OnStore = func(ctx context.Context, callingAE, sopClass, sopInst string, ds []byte, ref *blob.Ref) error {
			if s.cfg.StorageCommitment && s.cfg.CommitStore != nil {
				sha := ""
				if ref != nil {
					sha = ref.Hex()
				}
				if err := s.cfg.CommitStore.RecordStoredInstance(ctx, s.cfg.CommitFlowID, sopClass, sopInst, sha, "", assoc.CalledAE); err != nil {
					return err
				}
			}
			if onStore == nil {
				return nil
			}
			doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
			_ = doc.Set("SOPClassUID", sopClass)
			_ = doc.Set("SOPInstanceUID", sopInst)
			if ref != nil {
				_ = doc.SetBulk("PixelData", ref.String(), "OB")
			}
			return onStore(ctx, ReceivedObject{
				CallingAE:      callingAE,
				CalledAE:       assoc.CalledAE,
				SOPClassUID:    sopClass,
				SOPInstanceUID: sopInst,
				RawDataset:     ds,
				BlobRef:        ref,
				Document:       doc,
			})
		}
	}
	if h.OnNAction == nil && s.cfg.StorageCommitment && s.cfg.CommitStore != nil {
		h.OnNAction = func(ctx context.Context, assoc *dicomnet.Association, req dicomnet.NActionRequest) (dicomnet.NResponse, func(), error) {
			if req.RequestedSOPClassUID != dicomnet.SOPStorageCommitmentPushModel {
				return dicomnet.NResponse{Status: dicomnet.StatusNoSuchSOPInstance}, nil, nil
			}
			if req.ActionTypeID != StorageCommitActionRequest {
				return dicomnet.NResponse{Status: dicomnet.StatusNoSuchActionType}, nil, nil
			}
			commitReq, err := DecodeCommitRequest(req.Dataset)
			if err != nil {
				return dicomnet.NResponse{Status: dicomnet.StatusInvalidAttributeValue}, nil, err
			}

			var revEndpoint ReverseEndpoint
			hasReverse := false
			reportMode := "same_association"
			if s.cfg.ReverseAEResolver != nil {
				if ep, ok := s.cfg.ReverseAEResolver(ctx, req.CallingAE); ok && ep.Addr != "" {
					revEndpoint = ep
					hasReverse = true
					reportMode = "reverse_association"
				}
			}

			res, err := s.cfg.CommitStore.EvaluateAndPersist(
				ctx, s.cfg.CommitFlowID, req.CallingAE, assoc.CalledAE, reportMode, commitReq, s.cfg.CommitVerifier,
			)
			if err != nil {
				return dicomnet.NResponse{Status: dicomnet.StatusProcessingFailure}, nil, err
			}

			evDS := EncodeCommitResultBinary(res)
			after := func() {
				if s.cfg.OnCommitReport != nil {
					s.cfg.OnCommitReport(ctx, res)
				}
				if hasReverse {
					select {
					case s.revSem <- struct{}{}:
					default:
						return
					}
					go func(ep ReverseEndpoint, result CommitResult, ds []byte) {
						defer func() { <-s.revSem }()
						revCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
						defer cancel()
						callingAE := ep.CallingAE
						if callingAE == "" {
							callingAE = assoc.CalledAE
						}
						calledAE := ep.CalledAE
						if calledAE == "" {
							calledAE = req.CallingAE
						}
						revAssoc, aErr := dicomnet.AssociateWithRoles(
							revCtx, s.cfg.Dial, ep.Addr, callingAE, calledAE,
							[]dicomnet.PresentationContextSpec{{
								ID:               1,
								AbstractSyntax:   dicomnet.SOPStorageCommitmentPushModel,
								TransferSyntaxes: []string{dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
							}},
							[]dicomnet.RoleSelectionSpec{{
								SOPClassUID: dicomnet.SOPStorageCommitmentPushModel,
								SCURole:     false,
								SCPRole:     true,
							}},
							s.cfg.MaxPDU,
						)
						if aErr != nil {
							return
						}
						defer func() { _ = revAssoc.Release() }()
						_, _ = dicomnet.NEventReport(
							revCtx, revAssoc,
							dicomnet.SOPStorageCommitmentPushModel,
							dicomnet.SOPStorageCommitmentPushModelInstance,
							result.EventTypeID, ds,
						)
					}(revEndpoint, res, evDS)
					return
				}
				_, _ = dicomnet.NEventReport(
					ctx, assoc,
					dicomnet.SOPStorageCommitmentPushModel,
					dicomnet.SOPStorageCommitmentPushModelInstance,
					res.EventTypeID, evDS,
				)
			}

			return dicomnet.NResponse{
				Status:                 dicomnet.StatusSuccess,
				AffectedSOPClassUID:    req.RequestedSOPClassUID,
				AffectedSOPInstanceUID: req.RequestedSOPInstanceUID,
				ActionTypeID:           req.ActionTypeID,
			}, after, nil
		}
	}
	if h.OnNCreate == nil && s.cfg.MPPSProvider && s.cfg.MPPSStore != nil {
		h.OnNCreate = func(ctx context.Context, _ *dicomnet.Association, req dicomnet.NCreateRequest) (dicomnet.NResponse, error) {
			ev, status, err := s.cfg.MPPSStore.HandleCreate(ctx, s.cfg.MPPSFlowID, req.CallingAE, req.AffectedSOPInstanceUID, req.Dataset)
			if err != nil {
				return dicomnet.NResponse{
					Status:                 status,
					AffectedSOPClassUID:    dicomnet.SOPMPPS,
					AffectedSOPInstanceUID: req.AffectedSOPInstanceUID,
				}, nil
			}
			if s.cfg.OnMPPSEvent != nil {
				s.cfg.OnMPPSEvent(ctx, ev)
			}
			return dicomnet.NResponse{
				Status:                 dicomnet.StatusSuccess,
				AffectedSOPClassUID:    dicomnet.SOPMPPS,
				AffectedSOPInstanceUID: ev.SOPInstanceUID,
			}, nil
		}
	}
	if h.OnNSet == nil && s.cfg.MPPSProvider && s.cfg.MPPSStore != nil {
		h.OnNSet = func(ctx context.Context, _ *dicomnet.Association, req dicomnet.NSetRequest) (dicomnet.NResponse, error) {
			ev, status, err := s.cfg.MPPSStore.HandleSet(ctx, s.cfg.MPPSFlowID, req.CallingAE, req.RequestedSOPInstanceUID, req.Dataset)
			if err != nil {
				return dicomnet.NResponse{
					Status:                 status,
					AffectedSOPClassUID:    dicomnet.SOPMPPS,
					AffectedSOPInstanceUID: req.RequestedSOPInstanceUID,
				}, nil
			}
			if s.cfg.OnMPPSEvent != nil {
				s.cfg.OnMPPSEvent(ctx, ev)
			}
			return dicomnet.NResponse{
				Status:                 dicomnet.StatusSuccess,
				AffectedSOPClassUID:    dicomnet.SOPMPPS,
				AffectedSOPInstanceUID: ev.SOPInstanceUID,
			}, nil
		}
	}
	return dicomnet.ServeDIMSE(ctx, assoc, h)
}
