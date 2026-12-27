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

// ReprocessMessage loads stored RAW content and executes the Flow DAG cleanly as a new message ID.
func (m *Manager) ReprocessMessage(ctx context.Context, flowID string, origMessageID int64) (SubmitResult, error) {
	srcNode, raw, srcMap, err := m.live.LoadRawForReprocess(ctx, flowID, origMessageID)
	if err != nil {
		return SubmitResult{}, err
	}
	return m.SubmitMessage(ctx, flowID, srcNode, raw, srcMap)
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

	msgID, err := m.live.NextMessageID(ctx, df.flow.ID)
	if err != nil {
		return 0, nil, err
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
		return 0, nil, err
	}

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
	go m.processMessage(procCtx, df, inputNode, msgID, msgType, raw, sourceMap, ackPolicy)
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

func (m *Manager) processMessage(ctx context.Context, df *deployedFlow, inputNode flows.Node, msgID int64, msgType string, raw []byte, sourceMap map[string]string, ackPolicy string) {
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
	doc, parseErr := parsePayload(inboundType, procRaw)
	if parseErr != nil {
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
			m.failSource(ctx, df, inputNode, msgID, msgType, err)
			return
		}
		if len(out.Metadata) > 0 {
			mergeMeta(metaMap, out.Metadata)
		}
		maps.Copy(flowMap, out.FlowMap)
		if !out.Accepted {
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
		nodeID   string
		doc      datatype.Document
		dataType string
		meta     map[string]string
		flowMap  map[string]any
	}
	var queue []branchState
	for _, nextID := range df.adj[inputNode.ID] {
		queue = append(queue, branchState{
			nodeID:   nextID,
			doc:      doc.Clone(),
			dataType: outboundType,
			meta:     cloneStrMap(metaMap),
			flowMap:  cloneAnyMap(flowMap),
		})
	}

	syncOutputs := make(map[string]flows.Node)
	seq := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		node, ok := df.nodeByID[cur.nodeID]
		if !ok {
			continue
		}
		seq++

		switch node.Kind {
		case flows.NodeInternal:
			outcome, nextDoc, nextDT, stopBranch := m.execInternalNode(ctx, df, node, seq, msgID, now, cur.doc, cur.dataType, cur.meta, cur.flowMap, srcAnyMap)
			children = append(children, outcome)
			if !stopBranch {
				for _, childID := range df.adj[node.ID] {
					queue = append(queue, branchState{
						nodeID:   childID,
						doc:      nextDoc.Clone(),
						dataType: nextDT,
						meta:     cloneStrMap(outcome.Metadata),
						flowMap:  cloneAnyMap(cur.flowMap),
					})
				}
			}

		case flows.NodeOutput:
			outcome, syncNeeded := m.execOutputTransform(ctx, df, node, seq, msgID, now, cur.doc, cur.dataType, cur.meta, cur.flowMap, srcAnyMap)
			children = append(children, outcome)
			if syncNeeded {
				syncOutputs[node.ID] = node
			}
		}
	}

	// Step 6: Atomic T2 commit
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
	if err != nil {
		df.notifyWaiter(msgID, completionNotice{err: err})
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
	if len(syncOutputs) > 0 || ackPolicy == "AFTER_ALL_DESTINATIONS" {
		for _, ch := range children {
			if n, isSync := syncOutputs[ch.NodeID]; isSync {
				var payload []byte
				for _, ci := range ch.Content {
					if ci.Stage == livestore.StageEncoded {
						payload = ci.Payload
						break
					}
				}
				m.executeSendAttempt(ctx, df, n, livestore.QueuedItem{
					FlowID:       df.flow.ID,
					MessageID:    msgID,
					NodeID:       n.ID,
					LeaseToken:   ch.LeaseToken,
					SendAttempts: 1,
					DataType:     n.OutboundType,
					Payload:      payload,
				})
			}
		}
		if ackPolicy == "AFTER_ALL_DESTINATIONS" {
			// Wait briefly for any async queued destinations if present
			m.awaitAllOutputs(ctx, df, msgID)
		}
	}

	m.runPostprocess(ctx, df, msgID, srcAnyMap, flowMap)
	m.publish("message.processed", map[string]any{"flow_id": df.flow.ID, "message_id": msgID})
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
	df.notifyWaiter(msgID, completionNotice{err: err})
}

func (m *Manager) execInternalNode(ctx context.Context, df *deployedFlow, node flows.Node, seq int, msgID int64, now time.Time, doc datatype.Document, inDT string, meta map[string]string, flowMap, srcMap map[string]any) (livestore.NodeOutcome, datatype.Document, string, bool) {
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
	ns := df.nodeScripts[node.ID]
	outDT := datatype.NormalizeType(node.OutboundType)
	if outDT == "" {
		outDT = inDT
	}

	gm, disableGM := m.effectiveGlobalMap()
	if ns != nil && ns.filter != nil {
		res, err := m.script.Run(ctx, ns.filter, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: node.ID,
			ReceivedAt: now, InboundType: inDT, Document: doc.Clone(),
			SourceMap: srcMap, FlowMap: flowMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, doc, outDT, true
		}
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
		if !res.Accepted {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusFiltered, Metadata: outMeta}, doc, outDT, true
		}
	}

	var content []livestore.ContentItem
	if ns != nil && ns.transformer != nil {
		res, err := m.script.Run(ctx, ns.transformer, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: node.ID,
			ReceivedAt: now, InboundType: inDT, OutboundType: outDT, Document: doc,
			SourceMap: srcMap, FlowMap: flowMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "internal", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, doc, outDT, true
		}
		if d, ok := res.Document.(datatype.Document); ok && d != nil {
			doc = d
		}
		if len(res.RawOutput) > 0 {
			content = append(content, livestore.ContentItem{Stage: livestore.StageTransformed, DataType: outDT, Payload: res.RawOutput})
		}
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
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

func (m *Manager) execOutputTransform(ctx context.Context, df *deployedFlow, node flows.Node, seq int, msgID int64, now time.Time, doc datatype.Document, inDT string, meta map[string]string, flowMap, srcMap map[string]any) (livestore.NodeOutcome, bool) {
	outMeta := cloneStrMap(meta)
	connMap := make(map[string]any)
	ns := df.nodeScripts[node.ID]
	outDT := datatype.NormalizeType(node.OutboundType)
	if outDT == "" {
		outDT = inDT
	}

	gm, disableGM := m.effectiveGlobalMap()
	if ns != nil && ns.filter != nil {
		res, err := m.script.Run(ctx, ns.filter, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: node.ID,
			ReceivedAt: now, InboundType: inDT, Document: doc.Clone(),
			SourceMap: srcMap, FlowMap: flowMap, ConnectorMap: connMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
		maps.Copy(connMap, res.ConnectorMap)
		if !res.Accepted {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusFiltered, Metadata: outMeta}, false
		}
	}

	var encoded []byte
	if ns != nil && ns.transformer != nil {
		res, err := m.script.Run(ctx, ns.transformer, script.Input{
			MessageID: msgID, FlowID: df.flow.ID, FlowName: df.flow.Name, ConnectorName: node.ID,
			ReceivedAt: now, InboundType: inDT, OutboundType: outDT, Document: doc,
			SourceMap: srcMap, FlowMap: flowMap, ConnectorMap: connMap, GlobalFlowMap: df.globalMap, GlobalMap: gm, DisableGlobalMap: disableGM, MetadataSchema: df.schema,
		})
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
		encoded = res.RawOutput
		mergeMeta(outMeta, res.Metadata)
		maps.Copy(flowMap, res.FlowMap)
		maps.Copy(connMap, res.ConnectorMap)
	} else {
		var err error
		encoded, err = doc.Serialize()
		if err != nil {
			return livestore.NodeOutcome{NodeID: node.ID, NodeKind: "output", NodeSeq: seq, Status: livestore.StatusError, ErrorText: err.Error(), Metadata: outMeta}, false
		}
	}

	if tmpl := strings.TrimSpace(node.Template); tmpl != "" && tmpl != "${message.encoded}" {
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
					m.executeSendAttempt(runCtx, df, node, item)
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

func (m *Manager) executeSendAttempt(ctx context.Context, df *deployedFlow, node flows.Node, item livestore.QueuedItem) {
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
	df.mu.RUnlock()

	switch {
	case fw != nil:
		writtenPath, rErr, wErr := fw.Write(ctx, item.Payload, map[string]string{
			"flow_id":    df.flow.ID,
			"node_id":    node.ID,
			"message_id": fmt.Sprintf("%d", item.MessageID),
		})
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
			URL         string `json:"url"`
			Method      string `json:"method"`
			ContentType string `json:"content_type"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.URL != "" {
			hc := df.getOrCreateHTTPClient(node.ID, props.URL, m.httpTransport, m.clk)
			hs := httpconn.NewSender(hc, m.blobs, httpconn.SenderConfig{Method: props.Method, URL: props.URL, ContentType: props.ContentType})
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
	case node.Type == "fhir" || node.Type == "fhir-sender":
		var props struct {
			BaseURL     string `json:"base_url"`
			Version     string `json:"version"`
			Format      string `json:"format"`
			IfNoneExist string `json:"if_none_exist"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.BaseURL != "" {
			hc := df.getOrCreateHTTPClient(node.ID, props.BaseURL, m.httpTransport, m.clk)
			fs := fhirconn.NewSender(hc, fhirconn.SenderConfig{BaseURL: props.BaseURL, Version: fhirdoc.Version(props.Version), Format: props.Format})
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
			Code string `json:"code"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.Code != "" {
			sd := scriptconn.NewDestination(df.flow.ID, m.modReg)
			out, err := sd.Send(ctx, props.Code, item.Payload, nil)
			sendErr = err
			if err == nil && out.Status == "ERROR" {
				sendErr = errors.New(out.Message)
			} else if err == nil && out.Status == "QUEUED" {
				retryable = true
				sendErr = errors.New(out.Message)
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
			SOPClassUID string `json:"sop_class_uid"`
		}
		_ = json.Unmarshal(node.Properties, &props)
		if props.Addr != "" && props.CalledAE != "" {
			ds := dicomconn.NewSender(dicomconn.SenderConfig{
				CallingAE: props.CallingAE,
				CalledAE:  props.CalledAE,
				Addr:      props.Addr,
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
		if item.OrderingKey != "" {
			if wch := df.wakeCh[node.ID]; wch != nil {
				select {
				case wch <- struct{}{}:
				default:
				}
			}
		}
		return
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
		return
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
	if item.OrderingKey != "" {
		if wch := df.wakeCh[node.ID]; wch != nil {
			select {
			case wch <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Manager) awaitAllOutputs(ctx context.Context, df *deployedFlow, msgID int64) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		det, err := m.live.GetMessageDetail(ctx, df.flow.ID, msgID, false)
		if err == nil && det.Envelope.Status != livestore.StatusReceived && det.Envelope.Status != livestore.StatusQueued {
			var firstErr error
			if det.Envelope.Status == livestore.StatusError {
				firstErr = errors.New(det.Envelope.ErrorSummary)
			}
			df.notifyWaiter(msgID, completionNotice{accepted: firstErr == nil, err: firstErr})
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			df.notifyWaiter(msgID, completionNotice{accepted: true})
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
	libs, _ := m.live.PublishedLibrarySources(ctx)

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

func parsePayload(dataType string, raw []byte) (datatype.Document, error) {
	switch datatype.NormalizeType(dataType) {
	case datatype.TypeHL7v2, "":
		msg, err := hl7v2.Parse(raw, hl7v2.ParseOptions{})
		if err != nil {
			return nil, err
		}
		return msg.AsDocument(), nil
	case datatype.TypeJSON:
		return jdoc.Parse(raw, datatype.ParseOptions{})
	case datatype.TypeXML:
		return xml.Parse(raw, datatype.ParseOptions{})
	case datatype.TypeFHIR:
		return fhirdoc.Parse(raw, fhirdoc.ParseOptions{})
	case datatype.TypeDICOM:
		if len(raw) >= 132 && string(raw[128:132]) == "DICM" {
			doc, _, err := dicomdt.ParsePart10(context.Background(), bytes.NewReader(raw), nil, dicomdt.Part10Options{})
			return doc, err
		}
		return dicomdt.ParseJSON(raw)
	default:
		return datatype.NewRaw(raw), nil
	}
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

func renderConnectorTemplate(tmpl, encoded string, msgID int64, meta map[string]string, flowMap map[string]any) string {
	r := strings.NewReplacer(
		"${message.encoded}", encoded,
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
