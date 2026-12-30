// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	fhirconn "github.com/pjlammertyn/joy-connect/internal/connector/fhir"
	flowconn "github.com/pjlammertyn/joy-connect/internal/connector/flow"
	httpconn "github.com/pjlammertyn/joy-connect/internal/connector/http"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	scriptconn "github.com/pjlammertyn/joy-connect/internal/connector/script"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	fhirdoc "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
)

// SubmitResult summarizes synchronous SubmitMessage execution.
type SubmitResult struct {
	FlowID    string `json:"flow_id"`
	MessageID int64  `json:"message_id"`
	Accepted  bool   `json:"accepted"`
	Status    string `json:"status"`
}

// MessageNodeEvent describes metadata-only per-node execution status emitted over SSE (no payload bytes).
type MessageNodeEvent struct {
	NodeID   string            `json:"node_id"`
	NodeKind string            `json:"node_kind"`
	NodeSeq  int               `json:"node_seq"`
	Status   string            `json:"status"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// MessageProcessedEvent is emitted on `message.processed` SSE updates with metadata only (zero PHI payloads).
type MessageProcessedEvent struct {
	FlowID       string             `json:"flow_id"`
	MessageID    int64              `json:"message_id"`
	TsNs         int64              `json:"ts_ns"`
	SourceNodeID string             `json:"source_node_id"`
	MessageType  string             `json:"message_type,omitempty"`
	Status       string             `json:"status"`
	Nodes        []MessageNodeEvent `json:"nodes,omitempty"`
}

func messageStatusPriority(status string) int {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case livestore.StatusError:
		return 6
	case livestore.StatusQueued:
		return 5
	case livestore.StatusSent:
		return 4
	case livestore.StatusFiltered:
		return 3
	case livestore.StatusTransformed:
		return 2
	case livestore.StatusReceived:
		return 1
	default:
		return 0
	}
}

func computeEnvelopeStatus(sourceStatus string, nodes []MessageNodeEvent) string {
	best := sourceStatus
	bestPrio := messageStatusPriority(best)
	for _, nd := range nodes {
		if p := messageStatusPriority(nd.Status); p > bestPrio {
			best = nd.Status
			bestPrio = p
		}
	}
	if best == "" {
		return livestore.StatusReceived
	}
	return best
}

func buildMessageProcessedEvent(flowID string, msgID, tsNs int64, sourceNodeID, msgType, sourceStatus string, sourceMeta map[string]string, children []livestore.NodeOutcome, updatedNodeStatus map[string]string) MessageProcessedEvent {
	nodes := make([]MessageNodeEvent, 0, 1+len(children))
	nodes = append(nodes, MessageNodeEvent{
		NodeID:   sourceNodeID,
		NodeKind: "input",
		NodeSeq:  0,
		Status:   sourceStatus,
		Metadata: cloneStrMap(sourceMeta),
	})
	for _, ch := range children {
		st := ch.Status
		if upd, ok := updatedNodeStatus[ch.NodeID]; ok && upd != "" {
			st = upd
		}
		nodes = append(nodes, MessageNodeEvent{
			NodeID:   ch.NodeID,
			NodeKind: ch.NodeKind,
			NodeSeq:  ch.NodeSeq,
			Status:   st,
			Metadata: cloneStrMap(ch.Metadata),
		})
	}
	return MessageProcessedEvent{
		FlowID:       flowID,
		MessageID:    msgID,
		TsNs:         tsNs,
		SourceNodeID: sourceNodeID,
		MessageType:  msgType,
		Status:       computeEnvelopeStatus(sourceStatus, nodes),
		Nodes:        nodes,
	}
}

// SubmitMessage injects a raw payload into a deployed flow's first (or matching) input node and awaits DAG completion.
func (m *Manager) SubmitMessage(ctx context.Context, flowID, inputNodeID string, raw []byte, sourceMap map[string]string) (SubmitResult, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()
	if df == nil {
		return SubmitResult{}, errs.New(errs.KindNotFound, "flow_not_deployed", fmt.Sprintf("flow %q is not deployed", flowID))
	}
	if len(df.inputs) == 0 {
		return SubmitResult{}, errs.New(errs.KindValidation, "no_input_node", "flow has no enabled input nodes")
	}
	inNode := df.inputs[0]
	if inputNodeID != "" {
		found := false
		for _, candidate := range df.inputs {
			if candidate.ID == inputNodeID {
				inNode = candidate
				found = true
				break
			}
		}
		if !found {
			return SubmitResult{}, errs.New(errs.KindNotFound, "input_node_not_found", fmt.Sprintf("input node %q not found", inputNodeID))
		}
	}

	msgID, waitCh, err := m.enqueueInbound(ctx, df, inNode, raw, sourceMap, "AFTER_ALL_DESTINATIONS")
	if err != nil {
		return SubmitResult{}, err
	}

	var notice completionNotice
	select {
	case notice = <-waitCh:
	case <-ctx.Done():
		return SubmitResult{}, ctx.Err()
	}

	det, err := m.live.GetMessageDetail(ctx, flowID, msgID, false)
	st := livestore.StatusTransformed
	if err == nil {
		st = det.Envelope.Status
	}
	return SubmitResult{
		FlowID:    flowID,
		MessageID: msgID,
		Accepted:  notice.accepted,
		Status:    st,
	}, notice.err
}

// ReprocessMessage loads stored RAW content (from live SQLite, falling back to Parquet archive)
// and executes the Flow DAG cleanly as a new message ID.
func (m *Manager) ReprocessMessage(ctx context.Context, flowID string, origMessageID int64) (SubmitResult, error) {
	srcNode, raw, srcMap, err := m.live.LoadRawForReprocess(ctx, flowID, origMessageID)
	if err != nil && errs.HasKind(err, errs.KindNotFound) {
		m.mu.RLock()
		loader := m.archiveLoader
		m.mu.RUnlock()
		if loader != nil {
			det, aErr := loader.GetMessageDetail(ctx, flowID, origMessageID, true)
			if aErr != nil {
				return SubmitResult{}, aErr
			}
			srcNode = det.Envelope.SourceNodeID
			var rawFound bool
			for _, nd := range det.Nodes {
				if nd.NodeID == srcNode || srcNode == "" {
					if dto, ok := nd.Content["RAW"]; ok {
						srcNode = nd.NodeID
						raw = []byte(dto.Payload)
						rawFound = true
						srcMap = extractStringSourceMap(nd.Maps)
						break
					}
				}
			}
			if !rawFound {
				for _, nd := range det.Nodes {
					if dto, ok := nd.Content["RAW"]; ok {
						srcNode = nd.NodeID
						raw = []byte(dto.Payload)
						rawFound = true
						srcMap = extractStringSourceMap(nd.Maps)
						break
					}
				}
			}
			if !rawFound {
				return SubmitResult{}, errs.New(errs.KindNotFound, "raw_content_not_found", fmt.Sprintf("RAW payload for message %d not stored", origMessageID))
			}
			err = nil
		}
	}
	if err != nil {
		return SubmitResult{}, err
	}
	return m.SubmitMessage(ctx, flowID, srcNode, raw, srcMap)
}

func extractStringSourceMap(mapsByScope map[string]map[string]any) map[string]string {
	out := make(map[string]string)
	src, ok := mapsByScope["source"]
	if !ok {
		return out
	}
	for k, v := range src {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			out[k] = s
		} else {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

func (m *Manager) enqueueInbound(ctx context.Context, df *deployedFlow, inputNode flows.Node, raw []byte, sourceMap map[string]string, ackPolicy string) (int64, chan completionNotice, error) {
	if m.telemetry != nil && m.telemetry.Enabled() {
		if !telemetry.SpanContextFromContext(ctx).Valid && m.telemetry.PropagateHL7() && len(sourceMap) > 0 {
			ctx = telemetry.ExtractMap(ctx, sourceMap)
		}
		var ingestSpan *telemetry.Span
		ctx, ingestSpan = m.telemetry.StartSpan(ctx, "flow.ingest", telemetry.SpanKindConsumer,
			telemetry.AttrString("flow.id", df.flow.ID),
			telemetry.AttrString("flow.name", df.flow.Name),
			telemetry.AttrString("node.id", inputNode.ID),
			telemetry.AttrString("connector.type", inputNode.Type),
		)
		defer func() { ingestSpan.End() }()
		if m.telemetry.PropagateHL7() {
			if sourceMap == nil {
				sourceMap = make(map[string]string)
			}
			telemetry.InjectMap(ctx, sourceMap)
		}
	}

	var (
		msgID  int64
		err    error
		t2Wait chan struct{}
		t2Done chan struct{}
	)
	if df.hasOrderingKeys {
		df.t2ChainMu.Lock()
		msgID, err = m.live.NextMessageID(ctx, df.flow.ID)
		if err != nil {
			df.t2ChainMu.Unlock()
			return 0, nil, err
		}
		t2Wait = df.t2Tail
		t2Done = make(chan struct{})
		df.t2Tail = t2Done
		df.t2ChainMu.Unlock()
	} else {
		msgID, err = m.live.NextMessageID(ctx, df.flow.ID)
		if err != nil {
			return 0, nil, err
		}
	}
	inboundType := datatype.NormalizeType(inputNode.InboundType)
	if inboundType == "" {
		inboundType = datatype.TypeHL7v2
	}

	var msgType string
	if inboundType == datatype.TypeHL7v2 {
		if parsed, pErr := hl7v2.Parse(raw, hl7v2.ParseOptions{}); pErr == nil {
			info := parsed.Info()
			if info.MessageType != "" {
				if info.TriggerEvent != "" {
					msgType = info.MessageType + "^" + info.TriggerEvent
				} else {
					msgType = info.MessageType
				}
			}
		}
	}

	if err := m.live.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID:       df.flow.ID,
		MessageID:    msgID,
		SourceNodeID: inputNode.ID,
		ReceivedAtNs: m.clk.Now().UnixNano(),
		MessageType:  msgType,
		InboundType:  inboundType,
		RawPayload:   raw,
		SourceMap:    sourceMap,
		Preset:       df.preset,
	}); err != nil {
		if t2Done != nil {
			close(t2Done)
		}
		return 0, nil, err
	}

	m.logger().Debug("message ingested",
		"flow_id", df.flow.ID,
		"message_id", msgID,
		"source_node", inputNode.ID,
		"message_type", msgType,
	)

	var waitCh chan completionNotice
	if ackPolicy != "ON_RECEIPT_STORED" {
		waitCh = make(chan completionNotice, 1)
		df.waitMu.Lock()
		df.waiters[msgID] = waitCh
		df.waitMu.Unlock()
	}

	procCtx := context.Background()
	if sc := telemetry.SpanContextFromContext(ctx); sc.Valid {
		procCtx = telemetry.ContextWithSpanContext(procCtx, sc)
	}
	go m.processMessage(procCtx, df, inputNode, msgID, msgType, raw, sourceMap, ackPolicy, t2Wait, t2Done)
	return msgID, waitCh, nil
}

func (df *deployedFlow) notifyWaiter(msgID int64, n completionNotice) {
	df.waitMu.Lock()
	ch := df.waiters[msgID]
	if ch != nil {
		delete(df.waiters, msgID)
	}
	df.waitMu.Unlock()
	if ch != nil {
		select {
		case ch <- n:
		default:
		}
	}
}

func (m *Manager) processMessage(ctx context.Context, df *deployedFlow, inputNode flows.Node, msgID int64, msgType string, raw []byte, sourceMap map[string]string, ackPolicy string, t2Wait, t2Done chan struct{}) {
	releaseT2 := func() {
		if t2Done != nil {
			close(t2Done)
			t2Done = nil
		}
	}
	defer releaseT2()
	waitT2 := func() {
		if t2Wait != nil {
			<-t2Wait
			t2Wait = nil
		}
	}
	if m.telemetry != nil && m.telemetry.Enabled() {
		var procSpan *telemetry.Span
		ctx, procSpan = m.telemetry.StartSpan(ctx, "flow.process", telemetry.SpanKindInternal,
			telemetry.AttrString("flow.id", df.flow.ID),
			telemetry.AttrString("flow.name", df.flow.Name),
			telemetry.AttrInt("message.id", msgID),
		)
		defer func() { procSpan.End() }()
	}
	now := m.clk.Now()
	srcAnyMap := make(map[string]any, len(sourceMap))
	for k, v := range sourceMap {
		srcAnyMap[k] = v
	}

	// Step 1: preprocess
	procRaw := raw
	var sourceContent []livestore.ContentItem
	gm, disableGM := m.effectiveGlobalMap()
	if df.preprocess != nil {
		out, err := m.script.Run(ctx, df.preprocess, script.Input{
			MessageID:        msgID,
			FlowID:           df.flow.ID,
			FlowName:         df.flow.Name,
			ConnectorName:    inputNode.ID,
			ReceivedAt:       now,
			RawString:        string(raw),
			SourceMap:        srcAnyMap,
			GlobalFlowMap:    df.globalMap,
			GlobalMap:        gm,
			DisableGlobalMap: disableGM,
		})
		if err != nil {
			m.logger().Warn("message script error", "flow_id", df.flow.ID, "message_id", msgID, "node_id", inputNode.ID, "stage", "preprocess", "err", err)
			waitT2()
			m.failSource(ctx, df, inputNode, msgID, msgType, err)
			return
		}
		if out.HasRawString {
			procRaw = []byte(out.RawString)
			sourceContent = append(sourceContent, livestore.ContentItem{
				Stage:    livestore.StageProcessedRaw,
				DataType: inputNode.InboundType,
				Payload:  procRaw,
			})
		}
	}

	// Step 2: Parse inbound payload
	inboundType := datatype.NormalizeType(inputNode.InboundType)
	if inboundType == "" {
		inboundType = datatype.TypeHL7v2
	}
	doc, parseErr := parsePayloadWithProps(inboundType, procRaw, inputNode.InboundProperties)
	if parseErr != nil {
		waitT2()
		m.failSource(ctx, df, inputNode, msgID, msgType, parseErr)
		return
	}

	// Default / rule-based metadata extraction before input filter/transformer
	metaMap := extractNodeMetadata(doc, inboundType, inputNode.MetadataExtract)
	flowMap := make(map[string]any)
	ns := df.nodeScripts[inputNode.ID]

	// Step 3: input filter
	if ns != nil && ns.filter != nil {
		out, err := m.script.Run(ctx, ns.filter, script.Input{
			MessageID:        msgID,
			FlowID:           df.flow.ID,
			FlowName:         df.flow.Name,
			ConnectorName:    inputNode.ID,
			ReceivedAt:       now,
			InboundType:      inboundType,
			Document:         doc.Clone(),
			SourceMap:        srcAnyMap,
			FlowMap:          flowMap,
			GlobalFlowMap:    df.globalMap,
			GlobalMap:        gm,
			DisableGlobalMap: disableGM,
			MetadataSchema:   df.schema,
		})
		if err != nil {
			m.logger().Warn("message script error", "flow_id", df.flow.ID, "message_id", msgID, "node_id", inputNode.ID, "stage", "filter", "err", err)
			waitT2()
			m.failSource(ctx, df, inputNode, msgID, msgType, err)
			return
		}
		if len(out.Metadata) > 0 {
			mergeMeta(metaMap, out.Metadata)
		}
		maps.Copy(flowMap, out.FlowMap)
		if !out.Accepted {
			waitT2()
			_ = m.live.CommitFanoutT2(ctx, livestore.FanoutInput{
				FlowID:      df.flow.ID,
				MessageID:   msgID,
				MessageType: msgType,
				Preset:      df.preset,
				Source: livestore.NodeOutcome{
					NodeID:   inputNode.ID,
					NodeKind: "input",
					NodeSeq:  0,
					Status:   livestore.StatusFiltered,
					Metadata: metaMap,
					Maps:     map[string]map[string]any{"flow": flowMap},
					Content:  sourceContent,
				},
			})
			releaseT2()
			df.notifyWaiter(msgID, completionNotice{accepted: true})
			m.runPostprocess(ctx, df, msgID, srcAnyMap, flowMap)
			return
		}
	}

	// Step 4: input transformer
	outboundType := datatype.NormalizeType(inputNode.OutboundType)
	if outboundType == "" {
		outboundType = inboundType
	}
	if ns != nil && ns.transformer != nil {
		out, err := m.script.Run(ctx, ns.transformer, script.Input{
			MessageID:        msgID,
			FlowID:           df.flow.ID,
			FlowName:         df.flow.Name,
			ConnectorName:    inputNode.ID,
			ReceivedAt:       now,
			InboundType:      inboundType,
			OutboundType:     outboundType,
			Document:         doc,
			SourceMap:        srcAnyMap,
			FlowMap:          flowMap,
			GlobalFlowMap:    df.globalMap,
			GlobalMap:        gm,
			DisableGlobalMap: disableGM,
			MetadataSchema:   df.schema,
		})
		if err != nil {
			m.logger().Warn("message script error", "flow_id", df.flow.ID, "message_id", msgID, "node_id", inputNode.ID, "stage", "transformer", "err", err)
			waitT2()
			m.failSource(ctx, df, inputNode, msgID, msgType, err)
			return
		}
		if d, ok := out.Document.(datatype.Document); ok && d != nil {
			doc = d
		}
		if len(out.RawOutput) > 0 {
			sourceContent = append(sourceContent, livestore.ContentItem{
				Stage:    livestore.StageTransformed,
				DataType: outboundType,
				Payload:  out.RawOutput,
			})
		}
		mergeMeta(metaMap, out.Metadata)
		maps.Copy(flowMap, out.FlowMap)
	}

	// Step 5: traverse DAG branches with cloned Documents & branch-isolated metadata/flowMap
	var children []livestore.NodeOutcome
	type branchState struct {
		fromID   string
		nodeID   string
		doc      datatype.Document
		dataType string
		meta     map[string]string
		flowMap  map[string]any
	}
	var queue []branchState
	for _, nextID := range df.adj[inputNode.ID] {
		queue = append(queue, branchState{
			fromID:   inputNode.ID,
			nodeID:   nextID,
			doc:      doc.Clone(),
			dataType: outboundType,
			meta:     cloneStrMap(metaMap),
			flowMap:  cloneAnyMap(flowMap),
		})
	}

	syncOutputs := make(map[string]flows.Node)
	childWaitPrev := make(map[string]bool)
	var failMessageErr error
	seq := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		node, ok := df.nodeByID[cur.nodeID]
		if !ok {
			continue
		}
		edgeCfg := df.edgeMeta[edgeScriptKey(cur.fromID, node.ID)]
		seq++

		switch node.Kind {
		case flows.NodeInternal:
			outcome, nextDoc, nextDT, stopBranch := m.execInternalNode(ctx, df, cur.fromID, node, seq, msgID, now, cur.doc, cur.dataType, cur.meta, cur.flowMap, srcAnyMap)
			children = append(children, outcome)
			if outcome.Status == livestore.StatusError && strings.EqualFold(edgeCfg.ErrorAction, "fail_message") {
				failMessageErr = errors.New(outcome.ErrorText)
				queue = nil
				break
			}
			if !stopBranch {
				for _, childID := range df.adj[node.ID] {
					queue = append(queue, branchState{
						fromID:   node.ID,
						nodeID:   childID,
						doc:      nextDoc.Clone(),
						dataType: nextDT,
						meta:     cloneStrMap(outcome.Metadata),
						flowMap:  cloneAnyMap(cur.flowMap),
					})
				}
			}

		case flows.NodeOutput:
			outcome, syncNeeded := m.execOutputTransform(ctx, df, cur.fromID, node, seq, msgID, now, cur.doc, cur.dataType, cur.meta, cur.flowMap, srcAnyMap)
			if outcome.Status == livestore.StatusError && strings.EqualFold(edgeCfg.ErrorAction, "fail_message") {
				children = append(children, outcome)
				failMessageErr = errors.New(outcome.ErrorText)
				queue = nil
				break
			}
			if edgeCfg.WaitForPrevious {
				childWaitPrev[node.ID] = true
			}
			children = append(children, outcome)
			if syncNeeded {
				syncOutputs[node.ID] = node
			}
		}
	}
	if failMessageErr != nil {
		// Prevent queued output workers from picking up earlier sibling deliveries when error_action=fail_message.
		syncOutputs = map[string]flows.Node{}
		for i := range children {
			if children[i].NodeKind == string(flows.NodeOutput) && children[i].QueueState == livestore.QueueReady {
				children[i].QueueState = ""
				children[i].Status = livestore.StatusError
				children[i].ErrorText = "aborted by sibling edge error_action=fail_message"
			}
		}
	}

	// Step 6: Atomic T2 commit
	waitT2()
	err := m.live.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID:      df.flow.ID,
		MessageID:   msgID,
		MessageType: msgType,
		Preset:      df.preset,
		Source: livestore.NodeOutcome{
			NodeID:   inputNode.ID,
			NodeKind: "input",
			NodeSeq:  0,
			Status:   livestore.StatusTransformed,
			Metadata: metaMap,
			Maps:     map[string]map[string]any{"flow": flowMap},
			Content:  sourceContent,
		},
		Children: children,
	})
	releaseT2()
	if err != nil {
		df.notifyWaiter(msgID, completionNotice{err: err})
		return
	}

	if failMessageErr != nil {
		df.notifyWaiter(msgID, completionNotice{accepted: false, err: failMessageErr})
		m.runPostprocess(ctx, df, msgID, srcAnyMap, flowMap)
		m.publish("message.processed", buildMessageProcessedEvent(
			df.flow.ID, msgID, now.UnixNano(), inputNode.ID, msgType,
			livestore.StatusTransformed, metaMap, children, nil,
		))
		m.publishFlowStatus(ctx, df, false)
		return
	}

	if ackPolicy == "AFTER_SOURCE_PROCESSING" {
		df.notifyWaiter(msgID, completionNotice{accepted: true})
	}

	// Wake async output queue workers
	for _, ch := range children {
		if ch.NodeKind == string(flows.NodeOutput) && ch.QueueState == livestore.QueueReady {
			if wch, ok := df.wakeCh[ch.NodeID]; ok {
				select {
				case wch <- struct{}{}:
				default:
				}
			}
		}
	}

	// Step 7: Execute synchronous output deliveries if configured (queue_mode == "never" / "queue_on_failure")
	updatedNodeStatus := make(map[string]string)
	if len(syncOutputs) > 0 || ackPolicy == "AFTER_ALL_DESTINATIONS" {
		var prevOutputID string
		var lastSyncAck []byte
		for _, ch := range children {
			if ch.NodeKind != string(flows.NodeOutput) {
				continue
			}
			if n, isSync := syncOutputs[ch.NodeID]; isSync {
				if childWaitPrev[ch.NodeID] && prevOutputID != "" {
					m.awaitOutputNode(ctx, df, msgID, prevOutputID)
				}
				var payload []byte
				for _, ci := range ch.Content {
					if ci.Stage == livestore.StageEncoded {
						payload = ci.Payload
						break
					}
				}
				ack, finalSt := m.executeSendAttemptWithStatus(ctx, df, n, livestore.QueuedItem{
					FlowID:       df.flow.ID,
					MessageID:    msgID,
					NodeID:       n.ID,
					LeaseToken:   ch.LeaseToken,
					SendAttempts: 1,
					DataType:     n.OutboundType,
					Payload:      payload,
				})
				if len(ack) > 0 {
					lastSyncAck = ack
				}
				if finalSt != "" {
					updatedNodeStatus[n.ID] = finalSt
				}
			}
			prevOutputID = ch.NodeID
		}
		if ackPolicy == "AFTER_ALL_DESTINATIONS" {
			// Wait briefly for any async queued destinations if present
			m.awaitAllOutputs(ctx, df, msgID, lastSyncAck)
		}
	}

	m.runPostprocess(ctx, df, msgID, srcAnyMap, flowMap)
	m.publish("message.processed", buildMessageProcessedEvent(
		df.flow.ID, msgID, now.UnixNano(), inputNode.ID, msgType,
		livestore.StatusTransformed, metaMap, children, updatedNodeStatus,
	))
	m.publishFlowStatus(ctx, df, false)
}

func (m *Manager) failSource(ctx context.Context, df *deployedFlow, inputNode flows.Node, msgID int64, msgType string, err error) {
	_ = m.live.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID:      df.flow.ID,
		MessageID:   msgID,
		MessageType: msgType,
		Preset:      df.preset,
		Source: livestore.NodeOutcome{
			NodeID:    inputNode.ID,
			NodeKind:  "input",
			NodeSeq:   0,
			Status:    livestore.StatusError,
			ErrorText: err.Error(),
		},
	})
	m.publishFlowStatus(ctx, df, false)
	df.notifyWaiter(msgID, completionNotice{err: err})
}

func (m *Manager) resolveEdgeSteps(df *deployedFlow, fromID, toID string) ([]compiledFilterStep, []compiledTransformerStep) {
	key := edgeScriptKey(fromID, toID)
	edge := df.edgeMeta[key]
	ns := df.nodeScripts[toID]
	es := df.edgeScripts[key]

	var filters []compiledFilterStep
	hasEdgeFilterDef := len(edge.Filters) > 0 || (edge.Filter != nil && strings.TrimSpace(edge.Filter.Script) != "")
	if es != nil && len(es.filters) > 0 {
		filters = es.filters
	} else if !hasEdgeFilterDef && ns != nil && ns.filter != nil {
		filters = []compiledFilterStep{{operator: "AND", script: ns.filter}}
	}

	var transformers []compiledTransformerStep
	hasEdgeXformDef := len(edge.Transformers) > 0 || (edge.Transformer != nil && strings.TrimSpace(edge.Transformer.Script) != "")
	if es != nil && len(es.transformers) > 0 {
		transformers = es.transformers
	} else if !hasEdgeXformDef && ns != nil && ns.transformer != nil {
		transformers = []compiledTransformerStep{{script: ns.transformer}}
	}
	return filters, transformers
}

func (m *Manager) runFilterSteps(
	ctx context.Context,
	df *deployedFlow,
	nodeID string,
	msgID int64,
	now time.Time,
	inDT string,
	doc datatype.Document,
	steps []compiledFilterStep,
	outMeta map[string]string,
	flowMap, srcMap, connMap map[string]any,
	gm *script.SharedMap,
	disableGM bool,
) (bool, error) {
	accepted := true
	for idx, step := range steps {
		if idx > 0 {
			if step.operator == "OR" {
				if accepted {
					continue
				}
			} else if !accepted {
				continue
			}
		}
		res, err := m.script.Run(ctx, step.script, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: nodeID,
			ReceivedAt: now, InboundType: inDT, Document: doc.Clone(),
			SourceMap: srcMap, FlowMap: flowMap, ConnectorMap: connMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return false, err
		}
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
		if connMap != nil {
			maps.Copy(connMap, res.ConnectorMap)
		}
		accepted = res.Accepted
	}
	return accepted, nil
}

func (m *Manager) runTransformerSteps(
	ctx context.Context,
	df *deployedFlow,
	nodeID string,
	msgID int64,
	now time.Time,
	inDT, outDT string,
	doc datatype.Document,
	steps []compiledTransformerStep,
	outMeta map[string]string,
	flowMap, srcMap, connMap map[string]any,
	gm *script.SharedMap,
	disableGM bool,
) (datatype.Document, []byte, error) {
	var rawOut []byte
	for _, step := range steps {
		res, err := m.script.Run(ctx, step.script, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: nodeID,
			ReceivedAt: now, InboundType: inDT, OutboundType: outDT, Document: doc,
			SourceMap: srcMap, FlowMap: flowMap, ConnectorMap: connMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return doc, nil, err
		}
		if d, ok := res.Document.(datatype.Document); ok && d != nil {
			doc = d
		}
		rawOut = res.RawOutput
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
		if connMap != nil {
			maps.Copy(connMap, res.ConnectorMap)
		}
	}
	return doc, rawOut, nil
}

func (m *Manager) execInternalNode(ctx context.Context, df *deployedFlow, fromID string, node flows.Node, seq int, msgID int64, now time.Time, doc datatype.Document, inDT string, meta map[string]string, flowMap, srcMap map[string]any) (livestore.NodeOutcome, datatype.Document, string, bool) {
	if m.telemetry != nil && m.telemetry.Enabled() {
		var nodeSpan *telemetry.Span
		ctx, nodeSpan = m.telemetry.StartSpan(ctx, "node.execute", telemetry.SpanKindInternal,
			telemetry.AttrString("flow.id", df.flow.ID),
			telemetry.AttrString("node.id", node.ID),
			telemetry.AttrString("node.type", string(node.Kind)),
			telemetry.AttrInt("message.id", msgID),
		)
		defer func() { nodeSpan.End() }()
	}
	outMeta := cloneStrMap(meta)
	filterSteps, xformSteps := m.resolveEdgeSteps(df, fromID, node.ID)
	outDT := datatype.NormalizeType(node.OutboundType)
	if outDT == "" {
		outDT = inDT
	}

	gm, disableGM := m.effectiveGlobalMap()
	if len(filterSteps) > 0 {
		accepted, err := m.runFilterSteps(ctx, df, node.ID, msgID, now, inDT, doc, filterSteps, outMeta, flowMap, srcMap, nil, gm, disableGM)
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, doc, outDT, true
		}
		if !accepted {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusFiltered, Metadata: outMeta}, doc, outDT, true
		}
	}

	var content []livestore.ContentItem
	if len(xformSteps) > 0 {
		var rawOut []byte
		var err error
		doc, rawOut, err = m.runTransformerSteps(ctx, df, node.ID, msgID, now, inDT, outDT, doc, xformSteps, outMeta, flowMap, srcMap, nil, gm, disableGM)
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, doc, outDT, true
		}
		if len(rawOut) > 0 {
			content = append(content, livestore.ContentItem{Stage: livestore.StageTransformed, DataType: outDT, Payload: rawOut})
		}
	}
	return livestore.NodeOutcome{
		NodeID:   node.ID,
		NodeKind: "internal",
		NodeSeq:  seq,
		Status:   livestore.StatusTransformed,
		Metadata: outMeta,
		Maps:     map[string]map[string]any{"flow": cloneAnyMap(flowMap)},
		Content:  content,
	}, doc, outDT, false
}

func (m *Manager) execOutputTransform(ctx context.Context, df *deployedFlow, fromID string, node flows.Node, seq int, msgID int64, now time.Time, doc datatype.Document, inDT string, meta map[string]string, flowMap, srcMap map[string]any) (livestore.NodeOutcome, bool) {
	outMeta := cloneStrMap(meta)
	connMap := make(map[string]any)
	filterSteps, xformSteps := m.resolveEdgeSteps(df, fromID, node.ID)
	outDT := datatype.NormalizeType(node.OutboundType)
	if outDT == "" {
		outDT = inDT
	}

	gm, disableGM := m.effectiveGlobalMap()
	if len(filterSteps) > 0 {
		accepted, err := m.runFilterSteps(ctx, df, node.ID, msgID, now, inDT, doc, filterSteps, outMeta, flowMap, srcMap, connMap, gm, disableGM)
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
		if !accepted {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusFiltered, Metadata: outMeta}, false
		}
	}

	var encoded []byte
	if len(xformSteps) > 0 {
		var err error
		doc, encoded, err = m.runTransformerSteps(ctx, df, node.ID, msgID, now, inDT, outDT, doc, xformSteps, outMeta, flowMap, srcMap, connMap, gm, disableGM)
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
	}
	if len(encoded) == 0 {
		var err error
		encoded, err = serializeDocumentWithProps(doc, outDT, node.OutboundProperties)
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
	}

	if tmpl := strings.TrimSpace(node.Template); !isDefaultPayloadTemplate(tmpl) {
		encoded = []byte(renderConnectorTemplate(tmpl, string(encoded), msgID, outMeta, flowMap))
	}

	mode := "queue_always"
	if node.Queue != nil && node.Queue.Mode != "" {
		mode = strings.ToLower(node.Queue.Mode)
	}
	ordKey := extractOrderingKey(node, doc, outMeta, flowMap, srcMap)

	outcome := livestore.NodeOutcome{
		NodeID:        node.ID,
		NodeKind:      "output",
		NodeSeq:       seq,
		Status:        livestore.StatusQueued,
		OrderingKey:   ordKey,
		NextAttemptNs: now.UnixNano(),
		Metadata:      outMeta,
		Maps: map[string]map[string]any{
			"flow":      cloneAnyMap(flowMap),
			"connector": connMap,
		},
		Content: []livestore.ContentItem{{Stage: livestore.StageEncoded, DataType: outDT, Payload: encoded}},
	}

	// Ordered queues always route through SQLite head-of-line leasing so FIFO per key holds across workers.
	if ordKey == "" && (mode == "never" || mode == "queue_on_failure") {
		tok := fmt.Sprintf("sync-%d-%s", msgID, node.ID)
		outcome.QueueState = livestore.QueueSending
		outcome.LeaseToken = tok
		outcome.LeaseUntilNs = now.Add(90 * time.Second).UnixNano()
		return outcome, true
	}
	outcome.QueueState = livestore.QueueReady
	return outcome, false
}

func extractOrderingKey(node flows.Node, doc datatype.Document, meta map[string]string, flowMap, srcMap map[string]any) string {
	if node.Queue == nil {
		return ""
	}
	if col := strings.TrimSpace(node.Queue.OrderingKeyColumn); col != "" {
		return strings.TrimSpace(meta[col])
	}
	expr := strings.TrimSpace(node.Queue.OrderingKeyExpr)
	if expr == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(expr, "meta:"):
		return strings.TrimSpace(meta[strings.TrimSpace(strings.TrimPrefix(expr, "meta:"))])
	case strings.HasPrefix(expr, "flow_map:"):
		if v, ok := flowMap[strings.TrimSpace(strings.TrimPrefix(expr, "flow_map:"))]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	case strings.HasPrefix(expr, "source_map:"):
		if v, ok := srcMap[strings.TrimSpace(strings.TrimPrefix(expr, "source_map:"))]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	default:
		if doc == nil {
			return ""
		}
		v, ok := doc.Get(expr)
		if !ok {
			return ""
		}
		return strings.TrimSpace(v)
	}
}

func (m *Manager) workerLoop(runCtx context.Context, df *deployedFlow, node flows.Node) {
	ch := df.wakeCh[node.ID]
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	claimLimit := 8
	if node.Queue != nil && (strings.TrimSpace(node.Queue.OrderingKeyColumn) != "" || strings.TrimSpace(node.Queue.OrderingKeyExpr) != "") {
		claimLimit = 1
	}

	for {
		if runCtx.Err() != nil {
			return
		}
		if !df.paused.Load() {
			for {
				if runCtx.Err() != nil || df.paused.Load() {
					break
				}
				items, err := m.live.ClaimReady(runCtx, df.flow.ID, node.ID, m.clk.Now(), 90*time.Second, claimLimit)
				if err != nil || len(items) == 0 {
					break
				}
				for _, item := range items {
					if runCtx.Err() != nil {
						return
					}
					_, finalSt := m.executeSendAttemptWithStatus(runCtx, df, node, item)
					if finalSt != "" {
						m.publish("message.processed", MessageProcessedEvent{
							FlowID:       df.flow.ID,
							MessageID:    item.MessageID,
							TsNs:         m.clk.Now().UnixNano(),
							SourceNodeID: "",
							Status:       finalSt,
							Nodes: []MessageNodeEvent{{
								NodeID:   node.ID,
								NodeKind: "output",
								Status:   finalSt,
							}},
						})
					}
				}
			}
		}

		select {
		case <-runCtx.Done():
			return
		case <-ch:
		case <-ticker.C:
		}
	}
}

func (m *Manager) executeSendAttempt(ctx context.Context, df *deployedFlow, node flows.Node, item livestore.QueuedItem) []byte {
	ack, _ := m.executeSendAttemptWithStatus(ctx, df, node, item)
	return ack
}

func (m *Manager) executeSendAttemptWithStatus(ctx context.Context, df *deployedFlow, node flows.Node, item livestore.QueuedItem) ([]byte, string) {
	var ackBytes []byte
	var ackCode, ackText string
	var retryable bool
	var sendErr error

	if m.telemetry != nil && m.telemetry.Enabled() {
		var sendSpan *telemetry.Span
		ctx, sendSpan = m.telemetry.StartSpan(ctx, "connector.send", telemetry.SpanKindClient,
			telemetry.AttrString("flow.id", df.flow.ID),
			telemetry.AttrString("node.id", node.ID),
			telemetry.AttrString("connector.type", node.Type),
			telemetry.AttrInt("message.id", item.MessageID),
			telemetry.AttrInt("retry.attempt", int64(item.SendAttempts)),
		)
		defer func() {
			if sendErr != nil {
				sendSpan.RecordError(sendErr)
			} else {
				sendSpan.SetStatus(telemetry.StatusOK, "")
			}
			sendSpan.End()
		}()
	}

	df.mu.RLock()
	snd := df.senders[node.ID]
	fw := df.fileWriters[node.ID]
	dbw := df.dbWriters[node.ID]
	docw := df.docWriters[node.ID]
	smtps := df.smtpSenders[node.ID]
	df.mu.RUnlock()

	msgVars := map[string]string{
		"flow_id":    df.flow.ID,
		"node_id":    node.ID,
		"message_id": fmt.Sprintf("%d", item.MessageID),
	}

	switch {
	case fw != nil:
		writtenPath, rErr, wErr := fw.Write(ctx, item.Payload, msgVars)
		retryable = rErr
		sendErr = wErr
		if wErr == nil {
			ackCode = "AA"
			ackText = writtenPath
		}
	case dbw != nil:
		affected, rErr, wErr := dbw.Execute(ctx, item.Payload, msgVars)
		retryable = rErr
		sendErr = wErr
		if wErr == nil {
			ackCode = "AA"
			ackText = fmt.Sprintf("rows_affected:%d", affected)
		}
	case smtps != nil:
		rErr, sErr := smtps.Send(ctx, item.Payload, msgVars)
		retryable = rErr
		sendErr = sErr
		if sErr == nil {
			ackCode = "AA"
		}
	case docw != nil:
		docBytes, writtenPath, rErr, wErr := docw.Write(ctx, item.Payload, msgVars)
		ackBytes = docBytes
		retryable = rErr
		sendErr = wErr
		if wErr == nil {
			ackCode = "AA"
			ackText = writtenPath
		}
	case snd != nil:
		res, err := snd.Send(ctx, mllp.OutboundMessage{Payload: item.Payload})
		ackBytes = res.ACKRaw
		ackCode = res.AckCode
		ackText = res.AckText
		if err != nil {
			sendErr = err
			var se *mllp.SendError
			if errors.As(err, &se) {
				retryable = se.Retryable
			}
		}
	case node.Type == "http" || node.Type == "http-sender":
		var props struct {
			URL               string `json:"url"`
			Method            string `json:"method"`
			ContentType       string `json:"content_type"`
			SendTimeoutMs     int    `json:"send_timeout_ms"`
			IdempotencyHeader string `json:"idempotency_header"`
			QueryParams       any    `json:"query_params"`
			Headers           any    `json:"headers"`
			SuccessCodes      string `json:"success_codes"`
			RetryOnCodes      string `json:"retry_on_codes"`
			UseProxy          bool   `json:"use_proxy"`
			ProxyURL          string `json:"proxy_url"`
			AuthType          string `json:"auth_type"`
			Username          string `json:"username"`
			PasswordRef       string `json:"password_ref"`
			TokenRef          string `json:"token_ref"`
			APIKeyHeader      string `json:"api_key_header"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.URL != "" {
			targetURL := appendQueryParams(props.URL, parseKVConfig(props.QueryParams))
			hdrs := parseKVConfig(props.Headers)
			hc, err := m.buildOutboundHTTPClient(ctx, df, node.ID, targetURL, props.SendTimeoutMs, props.UseProxy, props.ProxyURL, props.AuthType, props.Username, props.PasswordRef, props.TokenRef, props.APIKeyHeader)
			if err != nil {
				sendErr = err
				break
			}
			hs := httpconn.NewSender(hc, m.blobs, httpconn.SenderConfig{
				Method:            props.Method,
				URL:               targetURL,
				Headers:           hdrs,
				ContentType:       props.ContentType,
				IdempotencyHeader: props.IdempotencyHeader,
				SuccessCodes:      parseIntCSV(props.SuccessCodes),
				RetryOnCodes:      parseIntCSV(props.RetryOnCodes),
			})
			res, err := hs.Send(ctx, item.Payload, fmt.Sprintf("%s:%d:%s", df.flow.ID, item.MessageID, node.ID))
			ackBytes = res.Body
			retryable = res.Retryable
			sendErr = err
			if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "soap-sender":
		var props struct {
			URL              string `json:"url"`
			SOAPVersion      string `json:"soap_version"`
			SOAPAction       string `json:"soap_action"`
			EnvelopeMode     string `json:"envelope_mode"`
			EnvelopeTemplate string `json:"envelope_template"`
			SendTimeoutMs    int    `json:"send_timeout_ms"`
			Headers          any    `json:"headers"`
			AuthType         string `json:"auth_type"`
			Username         string `json:"username"`
			PasswordRef      string `json:"password_ref"`
			WSPasswordType   string `json:"ws_password_type"`
			WSTimestampTTLS  int    `json:"ws_timestamp_ttl_s"`
			WSAddressing     bool   `json:"ws_addressing"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.URL != "" {
			authType := strings.ToLower(strings.TrimSpace(props.AuthType))
			httpAuthType := ""
			if authType == "basic" {
				httpAuthType = "basic"
			}
			hc, err := m.buildOutboundHTTPClient(ctx, df, node.ID, props.URL, props.SendTimeoutMs, false, "", httpAuthType, props.Username, props.PasswordRef, "", "")
			if err != nil {
				sendErr = err
				break
			}
			opts := httpconn.SOAPOptions{
				EnvelopeMode: props.EnvelopeMode,
				Clock:        m.clk,
			}
			if authType == "ws_security" && strings.TrimSpace(props.Username) != "" {
				pw, err := m.resolveSecretValue(ctx, props.PasswordRef)
				if err != nil {
					sendErr = err
					break
				}
				opts.WSSecurity = &httpconn.WSSecurityConfig{
					Username:     strings.TrimSpace(props.Username),
					Password:     pw,
					PasswordType: defaultStr(props.WSPasswordType, "digest"),
					TimestampTTL: time.Duration(props.WSTimestampTTLS) * time.Second,
				}
			}
			if props.WSAddressing {
				opts.WSAddressing = &httpconn.WSAddressingConfig{
					Enabled: true,
					To:      props.URL,
					Action:  props.SOAPAction,
				}
			}
			bodyBytes := item.Payload
			if tpl := strings.TrimSpace(props.EnvelopeTemplate); tpl != "" {
				bodyBytes = []byte(strings.ReplaceAll(tpl, "${message.toString()}", string(item.Payload)))
			}
			sc := httpconn.NewSOAPClient(hc, props.URL, strings.TrimSpace(props.SOAPVersion) == "1.2").WithOptions(opts)
			respXML, err := sc.Call(ctx, props.SOAPAction, bodyBytes)
			ackBytes = respXML
			retryable = errs.HasKind(err, errs.KindBusy)
			sendErr = err
			if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "fhir" || node.Type == "fhir-sender":
		var props struct {
			BaseURL     string `json:"base_url"`
			Version     string `json:"version"`
			Format      string `json:"format"`
			Prefer      string `json:"prefer"`
			IfNoneExist string `json:"if_none_exist"`
			AuthType    string `json:"auth_type"`
			TokenRef    string `json:"token_ref"`
			Username    string `json:"username"`
			PasswordRef string `json:"password_ref"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.BaseURL != "" {
			hc, err := m.buildOutboundHTTPClient(ctx, df, node.ID, props.BaseURL, 0, false, "", props.AuthType, props.Username, props.PasswordRef, props.TokenRef, "")
			if err != nil {
				sendErr = err
				break
			}
			fs := fhirconn.NewSender(hc, fhirconn.SenderConfig{BaseURL: props.BaseURL, Version: fhirdoc.Version(props.Version), Prefer: props.Prefer, Format: props.Format})
			res, err := fs.Send(ctx, item.Payload, props.IfNoneExist)
			ackBytes = res.Body
			retryable = res.Retryable
			sendErr = err
			if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case (node.Type == "flow" || node.Type == "flow-writer") && m.flowRouter != nil:
		var props struct {
			TargetFlowID string `json:"target_flow_id"`
			TargetNodeID string `json:"target_node_id"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		var handoffChain []string
		if det, dErr := m.live.GetMessageDetail(ctx, df.flow.ID, item.MessageID, false); dErr == nil && det != nil {
			for _, nd := range det.Nodes {
				if nd.NodeID == det.Envelope.SourceNodeID {
					if rawChain, ok := nd.Maps["source"]["handoff_chain"].(string); ok && strings.TrimSpace(rawChain) != "" {
						for _, part := range strings.Split(rawChain, ",") {
							if p := strings.TrimSpace(part); p != "" {
								handoffChain = append(handoffChain, p)
							}
						}
					}
					break
				}
			}
		}
		res, err := m.flowRouter.Handoff(ctx, flowconn.HandoffRequest{
			SourceFlowID:   df.flow.ID,
			TargetFlowID:   props.TargetFlowID,
			TargetNodeID:   props.TargetNodeID,
			IdempotencyKey: fmt.Sprintf("%s:%d:%s", df.flow.ID, item.MessageID, node.ID),
			Chain:          handoffChain,
			Payload:        item.Payload,
		})
		sendErr = err
		if err == nil {
			ackCode = "AA"
			ackText = fmt.Sprintf("handoff:%d", res.TargetMessageID)
		}
	case node.Type == "script" || node.Type == "script-dest":
		var props struct {
			Language string `json:"language"`
			Code     string `json:"code"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.Code != "" {
			sd := scriptconn.NewDestination(df.flow.ID, m.modReg)
			sd.SetLanguage(effectiveScriptLang(df.def.ScriptLanguage, props.Language))
			if libs, err := m.publishedLibraries(ctx); err == nil {
				sd.SetLibraries(libs)
			}
			out, err := sd.Send(ctx, props.Code, item.Payload, nil)
			if out.Response != "" {
				ackBytes = []byte(out.Response)
			}
			sendErr = err
			if err == nil && out.Status == "ERROR" {
				sendErr = errors.New(defaultStr(out.Message, "script destination error"))
			} else if err == nil && out.Status == "QUEUED" {
				retryable = true
				sendErr = errors.New(defaultStr(out.Message, "script destination queued"))
			} else if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "dicom-worklist" && m.db != nil:
		var props struct {
			Operation string `json:"operation"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		wd := &dicomconn.WorklistDestination{
			Store:     dicomconn.NewWorklistStore(m.db, m.clk),
			FlowID:    df.flow.ID,
			Operation: props.Operation,
		}
		ackBytes, sendErr = wd.Handle(ctx, item.Payload, props.Operation)
		if sendErr == nil {
			ackCode = "AA"
		}
	case node.Type == "dicomweb" || node.Type == "dicomweb-sender":
		var props struct {
			BaseURL   string `json:"base_url"`
			StudyUID  string `json:"study_uid"`
			PartialOK bool   `json:"partial_ok"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.BaseURL != "" {
			hc := df.getOrCreateHTTPClient(node.ID, props.BaseURL, m.httpTransport, m.clk)
			dw := dicomconn.NewDICOMwebClient(props.BaseURL, hc, m.blobs)
			res, err := dw.STOW(ctx, props.StudyUID, [][]byte{item.Payload}, props.PartialOK)
			ackBytes, _ = json.Marshal(res)
			retryable = errs.HasKind(err, errs.KindBusy)
			sendErr = err
			if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "dicom" || node.Type == "dicom-sender":
		var props struct {
			CallingAE   string `json:"calling_ae"`
			CalledAE    string `json:"called_ae"`
			Addr        string `json:"addr"`
			RemoteHost  string `json:"remote_host"`
			RemotePort  int    `json:"remote_port"`
			MaxPDU      uint32 `json:"max_pdu"`
			SOPClassUID string `json:"sop_class_uid"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		addr := strings.TrimSpace(props.Addr)
		if addr == "" && strings.TrimSpace(props.RemoteHost) != "" && props.RemotePort > 0 {
			addr = fmt.Sprintf("%s:%d", strings.TrimSpace(props.RemoteHost), props.RemotePort)
		}
		if addr != "" && props.CalledAE != "" {
			ds := dicomconn.NewSender(dicomconn.SenderConfig{
				CallingAE: props.CallingAE,
				CalledAE:  props.CalledAE,
				Addr:      addr,
				MaxPDU:    props.MaxPDU,
				Dial:      m.dicomDial,
			}, m.blobs)
			sendErr = ds.SendRaw(ctx, props.SOPClassUID, dicomdt.NewUUIDDerivedUID(), item.Payload)
			if sendErr == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "dicom-commit":
		var props struct {
			CallingAE     string `json:"calling_ae"`
			CalledAE      string `json:"called_ae"`
			Addr          string `json:"addr"`
			WaitSameAssoc *bool  `json:"wait_same_assoc"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.Addr != "" && props.CalledAE != "" {
			calling := props.CallingAE
			if calling == "" {
				calling = "JOY_CONNECT"
			}
			waitSame := true
			if props.WaitSameAssoc != nil {
				waitSame = *props.WaitSameAssoc
			}
			req, decErr := dicomconn.DecodeCommitRequest(item.Payload)
			if decErr != nil {
				sendErr = decErr
				break
			}
			cli := &dicomconn.Client{
				CallingAE: calling,
				CalledAE:  props.CalledAE,
				Addr:      props.Addr,
				Dial:      m.dicomDial,
				DB:        m.db,
				FlowID:    df.flow.ID,
			}
			res, err := cli.CommitRequest(ctx, req.TransactionUID, req.ReferencedSOPs, waitSame)
			ackBytes, _ = json.Marshal(res)
			sendErr = err
			if err == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case node.Type == "dicom-mpps":
		var props struct {
			CallingAE      string `json:"calling_ae"`
			CalledAE       string `json:"called_ae"`
			Addr           string `json:"addr"`
			Action         string `json:"action"` // "create" | "set" (default inferred from status)
			SOPInstanceUID string `json:"sop_instance_uid"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.Addr != "" && props.CalledAE != "" {
			calling := props.CallingAE
			if calling == "" {
				calling = "JOY_CONNECT"
			}
			cli := &dicomconn.Client{
				CallingAE: calling,
				CalledAE:  props.CalledAE,
				Addr:      props.Addr,
				Dial:      m.dicomDial,
				DB:        m.db,
				FlowID:    df.flow.ID,
			}
			action := strings.ToLower(strings.TrimSpace(props.Action))
			uid := strings.TrimSpace(props.SOPInstanceUID)
			if doc, perr := dicomconn.DecodeDatasetDocument(item.Payload, ""); perr == nil {
				if uid == "" {
					if v, ok := doc.Get("SOPInstanceUID"); ok {
						uid = strings.TrimSpace(v)
					}
				}
				if action == "" {
					if st, ok := doc.Get("PerformedProcedureStepStatus"); ok {
						up := strings.ToUpper(strings.TrimSpace(st))
						if up == dicomconn.MPPSStatusCompleted || up == dicomconn.MPPSStatusDiscontinued {
							action = "set"
						}
					}
					if action == "" {
						action = "create"
					}
				}
			}
			switch action {
			case "set", "n-set":
				sendErr = cli.MPPSSet(ctx, uid, item.Payload)
				ackBytes, _ = json.Marshal(map[string]string{"action": "N-SET", "sop_instance_uid": uid})
			default:
				var outUID string
				outUID, sendErr = cli.MPPSCreate(ctx, uid, item.Payload)
				ackBytes, _ = json.Marshal(map[string]string{"action": "N-CREATE", "sop_instance_uid": outUID})
			}
			if sendErr == nil {
				ackCode = "AA"
			}
		} else {
			ackCode = "AA"
		}
	case m.memSend != nil:
		ackBytes, retryable, sendErr = m.memSend(ctx, df.flow.ID, node.ID, item.Payload)
		if sendErr == nil {
			ackCode = "AA"
		}
	default:
		ackCode = "AA"
	}

	var content []livestore.ContentItem
	if len(ackBytes) > 0 {
		content = append(content, livestore.ContentItem{
			Stage:    livestore.StageResponse,
			DataType: item.DataType,
			Payload:  ackBytes,
		})
	}

	finalStatus := livestore.StatusSent
	var errText string
	if sendErr != nil {
		errText = sendErr.Error()
		finalStatus = livestore.StatusError
	}

	// Response transformer override if configured
	ns := df.nodeScripts[node.ID]
	if ns != nil && ns.respXform != nil && sendErr == nil {
		respDoc, _ := parsePayload(item.DataType, ackBytes)
		gm, disableGM := m.effectiveGlobalMap()
		rOut, rErr := m.script.Run(ctx, ns.respXform, script.Input{
			MessageID:        item.MessageID,
			FlowID:           df.flow.ID,
			FlowName:         df.flow.Name,
			ConnectorName:    node.ID,
			ReceivedAt:       m.clk.Now(),
			Document:         respDoc,
			RespStatus:       ackCode,
			RespText:         ackText,
			GlobalFlowMap:    df.globalMap,
			GlobalMap:        gm,
			DisableGlobalMap: disableGM,
		})
		if rErr != nil {
			m.logger().Warn("message script error", "flow_id", df.flow.ID, "message_id", item.MessageID, "node_id", node.ID, "stage", "response_transformer", "err", rErr)
			finalStatus = livestore.StatusError
			retryable = false
			errText = rErr.Error()
		} else if rOut.ResponseStatus != "" {
			switch rOut.ResponseStatus {
			case "SENT":
				finalStatus = livestore.StatusSent
			case "QUEUED":
				finalStatus = livestore.StatusError
				retryable = true
			case "ERROR":
				finalStatus = livestore.StatusError
				retryable = false
			}
		}
	}

	poisonPolicy := flows.PoisonPauseKey
	if node.Queue != nil && node.Queue.PoisonPolicy != "" {
		poisonPolicy = strings.ToLower(strings.TrimSpace(node.Queue.PoisonPolicy))
	}

	if finalStatus == livestore.StatusSent {
		content = append(content, livestore.ContentItem{Stage: livestore.StageSent, DataType: item.DataType, Payload: item.Payload})
		_, _ = m.live.RecordOutcome(ctx, livestore.OutcomeInput{
			FlowID:       df.flow.ID,
			MessageID:    item.MessageID,
			NodeID:       node.ID,
			OrderingKey:  item.OrderingKey,
			PoisonPolicy: poisonPolicy,
			LeaseToken:   item.LeaseToken,
			Status:       livestore.StatusSent,
			Preset:       df.preset,
			Content:      content,
		})
		m.logger().Debug("message node dispatched",
			"flow_id", df.flow.ID,
			"message_id", item.MessageID,
			"node_id", node.ID,
			"status", livestore.StatusSent,
			"attempt", item.SendAttempts,
		)
		m.publishFlowStatus(ctx, df, false)
		if item.OrderingKey != "" {
			if wch := df.wakeCh[node.ID]; wch != nil {
				select {
				case wch <- struct{}{}:
				default:
				}
			}
		}
		return ackBytes, livestore.StatusSent
	}

	// Retry calculation
	mode := "queue_always"
	maxAttempts := 0
	initialDelay := 5 * time.Second
	maxDelay := 5 * time.Minute
	if node.Queue != nil {
		if node.Queue.Mode != "" {
			mode = strings.ToLower(node.Queue.Mode)
		}
		if node.Queue.Retry != nil {
			if v, ok := asInt(node.Queue.Retry["max_attempts"]); ok {
				maxAttempts = v
			}
			if v, ok := asInt(node.Queue.Retry["initial_delay_ms"]); ok && v > 0 {
				initialDelay = time.Duration(v) * time.Millisecond
			}
			if v, ok := asInt(node.Queue.Retry["max_delay_ms"]); ok && v > 0 {
				maxDelay = time.Duration(v) * time.Millisecond
			}
		}
	}

	canRetry := retryable && mode != "never" && (maxAttempts == 0 || item.SendAttempts < maxAttempts)
	if canRetry {
		delay := time.Duration(float64(initialDelay) * math.Pow(2, float64(max(0, item.SendAttempts-1))))
		if delay > maxDelay {
			delay = maxDelay
		}
		_, _ = m.live.RecordOutcome(ctx, livestore.OutcomeInput{
			FlowID:        df.flow.ID,
			MessageID:     item.MessageID,
			NodeID:        node.ID,
			OrderingKey:   item.OrderingKey,
			PoisonPolicy:  poisonPolicy,
			LeaseToken:    item.LeaseToken,
			Status:        livestore.StatusQueued,
			NextAttemptNs: m.clk.Now().Add(delay).UnixNano(),
			ErrorText:     errText,
			Preset:        df.preset,
			Content:       content,
		})
		m.logger().Warn("message delivery failed",
			"flow_id", df.flow.ID,
			"message_id", item.MessageID,
			"node_id", node.ID,
			"attempt", item.SendAttempts,
			"retryable", true,
			"err", errText,
		)
		m.publishFlowStatus(ctx, df, false)
		return ackBytes, livestore.StatusQueued
	}

	_, _ = m.live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID:       df.flow.ID,
		MessageID:    item.MessageID,
		NodeID:       node.ID,
		OrderingKey:  item.OrderingKey,
		PoisonPolicy: poisonPolicy,
		LeaseToken:   item.LeaseToken,
		Status:       livestore.StatusError,
		ErrorText:    errText,
		Preset:       df.preset,
		Content:      content,
	})
	m.logger().Warn("message delivery failed",
		"flow_id", df.flow.ID,
		"message_id", item.MessageID,
		"node_id", node.ID,
		"attempt", item.SendAttempts,
		"retryable", false,
		"err", errText,
	)
	m.publishFlowStatus(ctx, df, false)
	if item.OrderingKey != "" {
		if wch := df.wakeCh[node.ID]; wch != nil {
			select {
			case wch <- struct{}{}:
			default:
			}
		}
	}
	return ackBytes, livestore.StatusError
}

func (m *Manager) awaitAllOutputs(ctx context.Context, df *deployedFlow, msgID int64, syncAck []byte) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		det, err := m.live.GetMessageDetail(ctx, df.flow.ID, msgID, false)
		if err == nil && det.Envelope.Status != livestore.StatusReceived && det.Envelope.Status != livestore.StatusQueued {
			var firstErr error
			if det.Envelope.Status == livestore.StatusError {
				firstErr = errors.New(det.Envelope.ErrorSummary)
			}
			ackBytes := syncAck
			if len(ackBytes) == 0 {
				if detFull, fErr := m.live.GetMessageDetail(ctx, df.flow.ID, msgID, true); fErr == nil {
					for _, nd := range detFull.Nodes {
						if nd.NodeKind == string(flows.NodeOutput) {
							if resp, ok := nd.Content[livestore.StageResponse]; ok && resp.Payload != "" {
								ackBytes = []byte(resp.Payload)
								break
							}
						}
					}
				}
			}
			df.notifyWaiter(msgID, completionNotice{accepted: firstErr == nil, ackBytes: ackBytes, err: firstErr})
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			df.notifyWaiter(msgID, completionNotice{accepted: true, ackBytes: syncAck})
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *Manager) runPostprocess(ctx context.Context, df *deployedFlow, msgID int64, srcMap, flowMap map[string]any) {
	if df.postprocess == nil {
		return
	}
	gm, disableGM := m.effectiveGlobalMap()
	_, _ = m.script.Run(ctx, df.postprocess, script.Input{
		MessageID:        msgID,
		FlowID:           df.flow.ID,
		FlowName:         df.flow.Name,
		ReceivedAt:       m.clk.Now(),
		SourceMap:        srcMap,
		FlowMap:          flowMap,
		GlobalFlowMap:    df.globalMap,
		GlobalMap:        gm,
		DisableGlobalMap: disableGM,
	})
}

// DryRunRequest executes an isolated script test (`POST /api/v1/scripts/test`).
type DryRunRequest struct {
	Kind         script.Kind           `json:"kind"`
	Language     string                `json:"language,omitempty"`
	Code         string                `json:"code"`
	InboundType  string                `json:"inbound_type"`
	OutboundType string                `json:"outbound_type"`
	Payload      string                `json:"payload"`
	Schema       script.MetadataSchema `json:"metadata_schema,omitempty"`
}

// DryRunResponse returns lint findings, transformed payload, metadata, maps, and logs.
type DryRunResponse struct {
	LintFindings   []script.LintFinding `json:"lint_findings,omitempty"`
	Accepted       bool                 `json:"accepted,omitempty"`
	Output         string               `json:"output,omitempty"`
	ResponseStatus string               `json:"response_status,omitempty"`
	Metadata       map[string]any       `json:"metadata,omitempty"`
	FlowMap        map[string]any       `json:"flow_map,omitempty"`
	Logs           []script.LogEntry    `json:"logs,omitempty"`
	Error          string               `json:"error,omitempty"`
}

// DryRunScript lints and runs a script in an isolated sandbox VM with zero side effects on live messages.
func (m *Manager) DryRunScript(ctx context.Context, req DryRunRequest) (DryRunResponse, error) {
	_ = m.ReloadLookups(ctx)
	libs, _ := m.publishedLibraries(ctx)

	findings := script.LintWithLanguage(req.Kind, req.Language, req.Code, req.Schema)
	comp, err := m.script.Compile(ctx, script.Source{
		Name:      "dry_run",
		Kind:      req.Kind,
		Language:  req.Language,
		Code:      req.Code,
		Libraries: libs,
	})
	if err != nil {
		return DryRunResponse{LintFindings: findings, Error: err.Error()}, err
	}
	defer comp.Close()

	inDT := datatype.NormalizeType(req.InboundType)
	if inDT == "" {
		inDT = datatype.TypeHL7v2
	}
	outDT := datatype.NormalizeType(req.OutboundType)
	if outDT == "" {
		outDT = inDT
	}
	doc, pErr := parsePayload(inDT, []byte(req.Payload))
	if pErr != nil {
		return DryRunResponse{LintFindings: findings, Error: pErr.Error()}, pErr
	}

	out, runErr := m.script.Run(ctx, comp, script.Input{
		MessageID:      1,
		FlowID:         "dry_run",
		FlowName:       "dry_run",
		ConnectorName:  "dry_run",
		ReceivedAt:     m.clk.Now(),
		InboundType:    inDT,
		OutboundType:   outDT,
		Document:       doc,
		RawString:      req.Payload,
		DryRun:         true,
		MetadataSchema: req.Schema,
	})
	if runErr != nil {
		return DryRunResponse{LintFindings: findings, Error: runErr.Error()}, runErr
	}
	resStr := string(out.RawOutput)
	if out.HasRawString {
		resStr = out.RawString
	}
	return DryRunResponse{
		LintFindings:   findings,
		Accepted:       out.Accepted,
		Output:         resStr,
		ResponseStatus: out.ResponseStatus,
		Metadata:       out.Metadata,
		FlowMap:        out.FlowMap,
		Logs:           out.Logs,
	}, nil
}

type hl7DataTypeProps struct {
	ConvertLineBreaks *bool  `json:"convert_line_breaks"`
	SegmentDelimiter  string `json:"segment_delimiter"`
	MaxSizeBytes      int    `json:"max_size_bytes"`
	MaxSegments       int    `json:"max_segments"`
}

type xmlDataTypeProps struct {
	StripNamespaces bool `json:"strip_namespaces"`
	MaxSizeBytes    int  `json:"max_size_bytes"`
	MaxDepth        int  `json:"max_depth"`
}

type jsonDataTypeProps struct {
	MaxSizeBytes int  `json:"max_size_bytes"`
	MaxDepth     int  `json:"max_depth"`
	PrettyPrint  bool `json:"pretty_print"`
}

type fhirDataTypeProps struct {
	FHIRVersion       string `json:"fhir_version"`
	WireFormat        string `json:"wire_format"`
	ValidateStructure bool   `json:"validate_structure"`
	MaxSizeBytes      int    `json:"max_size_bytes"`
	MaxDepth          int    `json:"max_depth"`
}

type dicomDataTypeProps struct {
	StrictVR            *bool  `json:"strict_vr"`
	TransferSyntaxUID   string `json:"transfer_syntax_uid"`
	InlineLimitBytes    int    `json:"inline_limit_bytes"`
	MaxInlineValueBytes int    `json:"max_inline_value_bytes"`
	StripPrivateTags    bool   `json:"strip_private_tags"`
}

type rawDataTypeProps struct {
	MaxSizeBytes int `json:"max_size_bytes"`
}

func decodeSegmentDelimiter(s string) string {
	switch s {
	case "", `\r`, "\r":
		return "\r"
	case `\n`, "\n":
		return "\n"
	case `\r\n`, "\r\n":
		return "\r\n"
	default:
		return s
	}
}

func parsePayload(dataType string, raw []byte) (datatype.Document, error) {
	return parsePayloadWithProps(dataType, raw, nil)
}

func parsePayloadWithProps(dataType string, raw []byte, rawProps json.RawMessage) (datatype.Document, error) {
	switch datatype.NormalizeType(dataType) {
	case datatype.TypeHL7v2, "":
		var p hl7DataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		strict := p.ConvertLineBreaks != nil && !*p.ConvertLineBreaks && bytes.IndexByte(raw, '\n') >= 0
		msg, err := hl7v2.Parse(raw, hl7v2.ParseOptions{
			MaxSize:     p.MaxSizeBytes,
			MaxSegments: p.MaxSegments,
			Strict:      strict,
		})
		if err != nil {
			return nil, err
		}
		return msg.AsDocument(), nil
	case datatype.TypeJSON:
		var p jsonDataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		return jdoc.Parse(raw, datatype.ParseOptions{
			MaxSize:  p.MaxSizeBytes,
			MaxDepth: p.MaxDepth,
		})
	case datatype.TypeXML:
		var p xmlDataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		return xml.Parse(raw, datatype.ParseOptions{
			MaxSize:         p.MaxSizeBytes,
			MaxDepth:        p.MaxDepth,
			StripNamespaces: p.StripNamespaces,
		})
	case datatype.TypeFHIR:
		var p fhirDataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		ver := fhirdoc.Version(strings.TrimSpace(p.FHIRVersion))
		wf := strings.ToLower(strings.TrimSpace(p.WireFormat))
		isXML := wf == "xml" || (wf == "" && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")))
		var (
			doc *fhirdoc.Document
			err error
		)
		if isXML {
			doc, err = fhirdoc.FromXML(raw, ver)
		} else {
			doc, err = fhirdoc.Parse(raw, fhirdoc.ParseOptions{
				Version:  ver,
				MaxSize:  p.MaxSizeBytes,
				MaxDepth: p.MaxDepth,
			})
		}
		if err != nil {
			return nil, err
		}
		if p.ValidateStructure {
			oo := doc.Validate()
			for _, iss := range oo.Issue {
				if iss.Severity == "fatal" || iss.Severity == "error" {
					return nil, fmt.Errorf("fhir validation failed: %s", iss.Diagnostics)
				}
			}
		}
		return doc, nil
	case datatype.TypeDICOM:
		var p dicomDataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		var (
			doc *dicomdt.Document
			err error
		)
		if len(raw) >= 132 && string(raw[128:132]) == "DICM" {
			doc, _, err = dicomdt.ParsePart10(context.Background(), bytes.NewReader(raw), nil, dicomdt.Part10Options{
				InlineLimit:         p.InlineLimitBytes,
				MaxInlineValueBytes: p.MaxInlineValueBytes,
			})
		} else {
			doc, err = dicomdt.ParseJSON(raw)
		}
		if err != nil {
			return nil, err
		}
		if p.StrictVR != nil {
			doc.Strict = *p.StrictVR
		}
		if strings.TrimSpace(p.TransferSyntaxUID) != "" {
			doc.TransferSyntaxUID = strings.TrimSpace(p.TransferSyntaxUID)
		}
		if p.StripPrivateTags {
			doc.RemovePrivate(nil)
		}
		return doc, nil
	default:
		var p rawDataTypeProps
		if len(rawProps) > 0 {
			_ = json.Unmarshal(rawProps, &p)
		}
		return datatype.RawType{}.Parse(raw, datatype.ParseOptions{MaxSize: p.MaxSizeBytes})
	}
}

func serializeDocumentWithProps(doc datatype.Document, dataType string, rawProps json.RawMessage) ([]byte, error) {
	if len(rawProps) > 0 {
		switch datatype.NormalizeType(dataType) {
		case datatype.TypeHL7v2, "":
			var p hl7DataTypeProps
			if json.Unmarshal(rawProps, &p) == nil && p.SegmentDelimiter != "" {
				if u, ok := doc.(interface{ Unwrap() *hl7v2.Message }); ok && u.Unwrap() != nil {
					return u.Unwrap().SerializeWithOptions(hl7v2.SerializeOptions{
						Terminator: decodeSegmentDelimiter(p.SegmentDelimiter),
					}), nil
				}
			}
		case datatype.TypeXML:
			var p xmlDataTypeProps
			if json.Unmarshal(rawProps, &p) == nil && p.StripNamespaces {
				if d, ok := doc.(*xml.Document); ok {
					cloned := d.Clone().(*xml.Document)
					cloned.StripNamespaces()
					return cloned.Serialize()
				}
			}
		case datatype.TypeJSON:
			var p jsonDataTypeProps
			if json.Unmarshal(rawProps, &p) == nil && p.PrettyPrint {
				if d, ok := doc.(*jdoc.Document); ok {
					return d.SerializeIndent("  ")
				}
			}
		case datatype.TypeFHIR:
			var p fhirDataTypeProps
			if json.Unmarshal(rawProps, &p) == nil && strings.EqualFold(strings.TrimSpace(p.WireFormat), "xml") {
				if d, ok := doc.(*fhirdoc.Document); ok {
					return fhirdoc.ToXML(d)
				}
			}
		case datatype.TypeDICOM:
			var p dicomDataTypeProps
			if json.Unmarshal(rawProps, &p) == nil && p.StripPrivateTags {
				if d, ok := doc.(*dicomdt.Document); ok {
					cloned := d.Clone().(*dicomdt.Document)
					cloned.RemovePrivate(nil)
					return cloned.Serialize()
				}
			}
		}
	}
	return doc.Serialize()
}

func extractNodeMetadata(doc datatype.Document, dataType string, custom map[string][]string) map[string]string {
	out := make(map[string]string)
	if dataType == datatype.TypeHL7v2 {
		type hl7Unwrapper interface{ Unwrap() *hl7v2.Message }
		if u, ok := doc.(hl7Unwrapper); ok {
			for k, v := range hl7v2.ExtractDefaultMetadata(u.Unwrap()) {
				out[k] = v
			}
		}
	}
	for col, paths := range custom {
		for _, p := range paths {
			if v, ok := doc.Get(p); ok && v != "" {
				out[col] = v
				break
			}
		}
	}
	return out
}

func mergeMeta(dst map[string]string, src map[string]any) {
	for k, v := range src {
		if v == nil {
			delete(dst, k)
		} else {
			dst[k] = fmt.Sprint(v)
		}
	}
}

func cloneStrMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneAnyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func isDefaultPayloadTemplate(tmpl string) bool {
	trimmed := strings.TrimSpace(tmpl)
	return trimmed == "" || trimmed == "${message.toString()}"
}

func renderConnectorTemplate(tmpl, encoded string, msgID int64, meta map[string]string, flowMap map[string]any) string {
	r := strings.NewReplacer(
		"${message.toString()}", encoded,
		"${message.id}", fmt.Sprintf("%d", msgID),
	)
	s := r.Replace(tmpl)
	// Support ${meta.X} and ${flow_map.X}
	for k, v := range meta {
		s = strings.ReplaceAll(s, "${meta."+k+"}", v)
	}
	for k, v := range flowMap {
		s = strings.ReplaceAll(s, "${flow_map."+k+"}", fmt.Sprint(v))
	}
	return s
}

func (m *Manager) awaitOutputNode(ctx context.Context, df *deployedFlow, msgID int64, nodeID string) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		det, err := m.live.GetMessageDetail(ctx, df.flow.ID, msgID, false)
		if err == nil {
			found := false
			for _, nd := range det.Nodes {
				if nd.NodeID == nodeID {
					found = true
					if nd.Status != livestore.StatusQueued && nd.Status != livestore.StatusReceived {
						return
					}
					break
				}
			}
			if !found {
				return
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *Manager) buildOutboundHTTPClient(ctx context.Context, df *deployedFlow, nodeID, baseURL string, timeoutMs int, useProxy bool, proxyURL, authType, username, passwordRef, tokenRef, apiKeyHeader string) (*httpx.Client, error) {
	at := strings.ToLower(strings.TrimSpace(authType))
	if timeoutMs <= 0 && !useProxy && (at == "" || at == "none") {
		return df.getOrCreateHTTPClient(nodeID, baseURL, m.httpTransport, m.clk), nil
	}
	authCfg := httpx.AuthConfig{Clock: m.clk}
	switch at {
	case "basic":
		pw, err := m.resolveSecretValue(ctx, passwordRef)
		if err != nil {
			return nil, err
		}
		authCfg.Type = httpx.AuthBasic
		authCfg.Username = username
		authCfg.Password = pw
	case "bearer":
		tok, err := m.resolveSecretValue(ctx, tokenRef)
		if err != nil {
			return nil, err
		}
		authCfg.Type = httpx.AuthBearer
		authCfg.Token = tok
	case "api_key":
		tok, err := m.resolveSecretValue(ctx, tokenRef)
		if err != nil {
			return nil, err
		}
		authCfg.Type = httpx.AuthAPIKey
		authCfg.In = "header"
		authCfg.Name = defaultStr(apiKeyHeader, "X-API-Key")
		authCfg.Token = tok
	}
	tr := m.httpTransport
	if tr == nil && useProxy && strings.TrimSpace(proxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(proxyURL))
		if err != nil {
			return nil, fmt.Errorf("invalid proxy_url: %w", err)
		}
		egress := httpx.EgressPolicy{BaseURL: baseURL, AllowAnyPublic: true}
		tr = &http.Transport{
			Proxy:       http.ProxyURL(pu),
			DialContext: egress.DialContext,
		}
	}
	var timeout time.Duration
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	return httpx.NewClient(httpx.ClientOptions{
		Egress:    httpx.EgressPolicy{BaseURL: baseURL, AllowAnyPublic: true},
		Auth:      authCfg,
		Timeout:   timeout,
		Transport: tr,
		Clock:     m.clk,
	}), nil
}

func parseKVConfig(raw any) map[string]string {
	out := make(map[string]string)
	switch v := raw.(type) {
	case map[string]any:
		for k, val := range v {
			ks := strings.TrimSpace(k)
			if ks != "" {
				out[ks] = fmt.Sprint(val)
			}
		}
	case string:
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			k, val, ok := strings.Cut(line, ":")
			if !ok {
				k, val, ok = strings.Cut(line, "=")
			}
			if ok && strings.TrimSpace(k) != "" {
				out[strings.TrimSpace(k)] = strings.TrimSpace(val)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseIntCSV(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []int
	for _, tok := range strings.Split(raw, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

func appendQueryParams(rawURL string, params map[string]string) string {
	if len(params) == 0 {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	default:
		return 0, false
	}
}
