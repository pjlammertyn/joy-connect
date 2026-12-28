// SPDX-License-Identifier: MPL-2.0

package mirthimport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/flows"
)

const sampleADTChannelXML = `<?xml version="1.0" encoding="UTF-8"?>
<channel version="4.4.0">
  <id>ch-adt-1</id>
  <name>ADT Router</name>
  <description>Routes ADT A01/A08 messages</description>
  <enabled>true</enabled>
  <exportData>
    <metadata>
      <enabled>true</enabled>
      <tags>
        <string>hl7</string>
        <string>adt</string>
      </tags>
    </metadata>
  </exportData>
  <sourceConnector>
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <transportName>TCP Listener</transportName>
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties">
      <listenerConnectorProperties>
        <host>0.0.0.0</host>
        <port>6661</port>
      </listenerConnectorProperties>
      <sourceConnectorProperties>
        <respondAfterProcessing>1</respondAfterProcessing>
      </sourceConnectorProperties>
    </properties>
    <filter>
      <elements>
        <com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>
          <name>Only ADT</name>
          <operator>NONE</operator>
          <field>MSH.9.1</field>
          <condition>EQUALS</condition>
          <values><string>ADT</string></values>
        </com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>
      </elements>
    </filter>
    <transformer>
      <inboundDataType>HL7V2</inboundDataType>
      <outboundDataType>HL7V2</outboundDataType>
      <elements>
        <com.mirth.connect.plugins.mapper.MapperStep>
          <name>MRN</name>
          <variable>patientMRN</variable>
          <mapping>msg['PID']['PID.3.1']</mapping>
          <scope>CHANNEL</scope>
        </com.mirth.connect.plugins.mapper.MapperStep>
        <com.mirth.connect.plugins.messagebuilder.MessageBuilderStep>
          <name>Normalize Facility</name>
          <messageSegment>MSH.4.1</messageSegment>
          <mapping>'JOY_HOSP'</mapping>
        </com.mirth.connect.plugins.messagebuilder.MessageBuilderStep>
      </elements>
    </transformer>
  </sourceConnector>
  <destinationConnectors>
    <connector>
      <metaDataId>1</metaDataId>
      <name>RIS MLLP</name>
      <transportName>TCP Sender</transportName>
      <properties class="com.mirth.connect.connectors.tcp.TcpDispatcherProperties">
        <remoteAddress>10.0.10.20</remoteAddress>
        <remotePort>7001</remotePort>
        <queueConnectorProperties>
          <queueEnabled>true</queueEnabled>
          <threadCount>2</threadCount>
          <retryCount>5</retryCount>
          <retryIntervalMillis>3000</retryIntervalMillis>
        </queueConnectorProperties>
      </properties>
      <filter>
        <elements>
          <com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>
            <name>Dest Only A01</name>
            <operator>NONE</operator>
            <field>MSH.9.2</field>
            <condition>EQUALS</condition>
            <values><string>A01</string></values>
          </com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>
        </elements>
      </filter>
      <transformer>
        <inboundDataType>HL7V2</inboundDataType>
        <outboundDataType>HL7V2</outboundDataType>
        <elements>
          <com.mirth.connect.plugins.messagebuilder.MessageBuilderStep>
            <name>Tag Dest</name>
            <messageSegment>MSH.5.1</messageSegment>
            <mapping>'RIS'</mapping>
          </com.mirth.connect.plugins.messagebuilder.MessageBuilderStep>
        </elements>
      </transformer>
      <responseTransformer>
        <inboundDataType>HL7V2</inboundDataType>
        <outboundDataType>HL7V2</outboundDataType>
        <elements>
          <com.mirth.connect.plugins.javascriptstep.JavaScriptStep>
            <name>Log ACK</name>
            <script>logger.info($c('status'));</script>
          </com.mirth.connect.plugins.javascriptstep.JavaScriptStep>
        </elements>
      </responseTransformer>
    </connector>
  </destinationConnectors>
  <preprocessingScript>logger.info('pre');</preprocessingScript>
  <postprocessingScript>return;</postprocessingScript>
  <properties>
    <metaDataColumns>
      <metaDataColumn>
        <name>patientMRN</name>
        <type>STRING</type>
        <mappingName>patientMRN</mappingName>
      </metaDataColumn>
    </metaDataColumns>
  </properties>
  <codeTemplateLibraries>
    <codeTemplateLibrary>
      <id>lib-1</id>
      <name>Clinical Helpers</name>
      <codeTemplates>
        <codeTemplate>
          <name>trimMRN</name>
          <type>FUNCTION</type>
          <properties><code>function trimMRN(v) { return v.trim(); }</code></properties>
        </codeTemplate>
      </codeTemplates>
    </codeTemplateLibrary>
  </codeTemplateLibraries>
</channel>`

func TestConvertMirthADTChannelJSAndWriteResult(t *testing.T) {
	res, err := Convert([]byte(sampleADTChannelXML), ConvertOptions{
		TargetLanguage: "js",
		ExtractScripts: true,
	})
	if err != nil {
		t.Fatalf("Convert failed: %v", err)
	}
	if res.Input.Name != "ADT Router" || res.Input.Definition.ScriptLanguage != "js" {
		t.Fatalf("unexpected converted metadata: %+v", res.Input)
	}
	if len(res.Input.Definition.Storage.MetadataColumns) != 1 || res.Input.Definition.Storage.MetadataColumns[0].Name != "patient_mrn" {
		t.Fatalf("unexpected metadata columns: %+v", res.Input.Definition.Storage.MetadataColumns)
	}
	if res.Input.Definition.Nodes[0].Type != "mllp" || res.Input.Definition.Nodes[1].Type != "mllp" {
		t.Fatalf("unexpected node types: %+v", res.Input.Definition.Nodes)
	}
	if !strings.Contains(res.Input.Definition.Nodes[0].Filter.Script, `msg.get("MSH.9.1")`) {
		t.Fatalf("expected converted JS filter, got %q", res.Input.Definition.Nodes[0].Filter.Script)
	}
	// Destination filter/transformer must land on the incoming edge, while response_transformer stays on the node.
	if res.Input.Definition.Nodes[1].Filter != nil || res.Input.Definition.Nodes[1].Transformer != nil {
		t.Fatalf("expected destination filter/transformer moved to edge, got node=%+v", res.Input.Definition.Nodes[1])
	}
	if res.Input.Definition.Nodes[1].ResponseTransformer == nil {
		t.Fatal("expected destination response_transformer to stay on node")
	}
	if res.Input.Definition.Edges[0].Filter == nil || !strings.Contains(res.Input.Definition.Edges[0].Filter.Script, `msg.get("MSH.9.2")`) {
		t.Fatalf("expected destination filter on edge, got %+v", res.Input.Definition.Edges[0].Filter)
	}
	if res.Input.Definition.Edges[0].Transformer == nil || !strings.Contains(res.Input.Definition.Edges[0].Transformer.Script, `msg.set("MSH.5.1"`) {
		t.Fatalf("expected destination transformer on edge, got %+v", res.Input.Definition.Edges[0].Transformer)
	}
	if res.Input.Definition.Scripts.Postprocess != nil {
		t.Fatal("expected trivial 'return;' postprocess script to be omitted")
	}
	if res.Input.Definition.Scripts.Preprocess == nil || !strings.Contains(res.Input.Definition.Scripts.Preprocess.Script, "ctx.log.info") {
		t.Fatalf("unexpected preprocess script: %+v", res.Input.Definition.Scripts.Preprocess)
	}
	if len(res.Libraries) != 1 || !strings.Contains(res.Libraries[0].Path, "clinical_helpers.js") {
		t.Fatalf("unexpected extracted libraries: %+v", res.Libraries)
	}

	outDir := t.TempDir()
	if err := WriteResult(res, outDir); err != nil {
		t.Fatalf("WriteResult failed: %v", err)
	}
	ymlRaw, err := os.ReadFile(filepath.Join(outDir, "adt_router.yaml"))
	if err != nil {
		t.Fatalf("read written yaml: %v", err)
	}
	roundTrip, err := flows.ImportYAMLFromDir(ymlRaw, outDir)
	if err != nil {
		t.Fatalf("ImportYAMLFromDir roundtrip failed: %v\nYAML:\n%s", err, string(ymlRaw))
	}
	if roundTrip.Definition.Nodes[0].Transformer == nil || !strings.Contains(roundTrip.Definition.Nodes[0].Transformer.Script, "ctx.flow_map.set") {
		t.Fatalf("roundtrip transformer missing resolved script: %+v", roundTrip.Definition.Nodes[0].Transformer)
	}
	if roundTrip.Definition.Edges[0].Filter == nil || !strings.Contains(roundTrip.Definition.Edges[0].Filter.Script, `msg.get("MSH.9.2")`) {
		t.Fatalf("roundtrip edge filter missing resolved script: %+v", roundTrip.Definition.Edges[0].Filter)
	}
	if roundTrip.Definition.Edges[0].Transformer == nil || !strings.Contains(roundTrip.Definition.Edges[0].Transformer.Script, `msg.set("MSH.5.1"`) {
		t.Fatalf("roundtrip edge transformer missing resolved script: %+v", roundTrip.Definition.Edges[0].Transformer)
	}
	if _, err := os.Stat(filepath.Join(outDir, "migration-report.json")); err != nil {
		t.Fatalf("expected migration-report.json: %v", err)
	}
}

func TestConvertMirthFileHTTPDatabaseChannelWriterAndLuaHints(t *testing.T) {
	xmlInput := `<?xml version="1.0" encoding="UTF-8"?>
<channel>
  <id>ch-oru-2</id>
  <name>ORU Bridge</name>
  <sourceConnector>
    <name>SFTP Source</name>
    <transportName>File Reader</transportName>
    <properties class="com.mirth.connect.connectors.file.FileReceiverProperties">
      <scheme>SFTP</scheme>
      <host>sftp.hosp.local</host>
      <port>22</port>
      <username>svc</username>
      <password>PlaintextPassword123!</password>
      <fileFilter>*.hl7</fileFilter>
    </properties>
    <transformer>
      <inboundDataType>HL7V2</inboundDataType>
      <outboundDataType>JSON</outboundDataType>
      <elements>
        <com.mirth.connect.plugins.javascriptstep.JavaScriptStep>
          <name>To JSON</name>
          <script>logger.info(msg['OBR']['OBR.4']);</script>
        </com.mirth.connect.plugins.javascriptstep.JavaScriptStep>
      </elements>
    </transformer>
  </sourceConnector>
  <destinationConnectors>
    <connector>
      <name>HTTP Out</name>
      <transportName>HTTP Sender</transportName>
      <properties class="com.mirth.connect.connectors.http.HttpDispatcherProperties">
        <url>https://api.example/oru</url>
        <method>POST</method>
        <contentType>application/json</contentType>
        <password>ApiPass!</password>
      </properties>
    </connector>
    <connector>
      <name>DB Sink</name>
      <transportName>Database Writer</transportName>
      <properties class="com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties">
        <driver>org.postgresql.Driver</driver>
        <url>jdbc:postgresql://db/ehr</url>
        <password>DbPass!</password>
        <update>INSERT INTO obs VALUES (?)</update>
      </properties>
    </connector>
    <connector>
      <name>Downstream Flow</name>
      <transportName>Channel Writer</transportName>
      <properties class="com.mirth.connect.connectors.vm.VmDispatcherProperties">
        <channelId>downstream-flow-uuid</channelId>
      </properties>
    </connector>
  </destinationConnectors>
</channel>`

	res, err := Convert([]byte(xmlInput), ConvertOptions{TargetLanguage: "lua", ExtractScripts: false})
	if err != nil {
		t.Fatalf("Convert lua target failed: %v", err)
	}
	if strings.Contains(res.YAMLString, "PlaintextPassword123!") || strings.Contains(res.YAMLString, "ApiPass!") || strings.Contains(res.YAMLString, "DbPass!") {
		t.Fatalf("plaintext password leaked into YAML:\n%s", res.YAMLString)
	}
	if !strings.Contains(res.YAMLString, "${secret:mirth_oru_bridge_source_password}") {
		t.Fatalf("expected redacted SFTP secret placeholder in YAML:\n%s", res.YAMLString)
	}
	if res.Report.Counts[string(StatusManualActionRequired)] < 2 {
		t.Fatalf("expected manual_action_required count >= 2 for DB + Channel Writer, got %+v", res.Report.Counts)
	}
	if !strings.Contains(res.Input.Definition.Nodes[0].Transformer.Script, "Converted Mirth JS") {
		t.Fatalf("expected JS-to-Lua hint comment in Lua mode, got %q", res.Input.Definition.Nodes[0].Transformer.Script)
	}
	if res.Input.Definition.Nodes[1].Type != "http-sender" || res.Input.Definition.Nodes[2].Type != "script-dest" || res.Input.Definition.Nodes[3].Type != "flow-writer" {
		t.Fatalf("unexpected destination connector types: %+v", res.Input.Definition.Nodes)
	}
}

func TestConvertMirthChannelInitialState(t *testing.T) {
	stoppedXML := []byte(`<channel version="4.5.0">
  <name>Stopped Bridge</name>
  <sourceConnector><name>source</name><transportName>Channel Reader</transportName><mode>SOURCE</mode></sourceConnector>
  <destinationConnectors/>
  <properties><initialState>STOPPED</initialState></properties>
</channel>`)
	res, err := Convert(stoppedXML, ConvertOptions{})
	if err != nil {
		t.Fatalf("Convert stopped: %v", err)
	}
	if res.Input.Definition.InitialState != flows.InitialStateStopped {
		t.Fatalf("expected InitialState=stopped, got %q", res.Input.Definition.InitialState)
	}

	pausedXML := []byte(`<channel version="4.5.0">
  <name>Paused Bridge</name>
  <sourceConnector><name>source</name><transportName>Channel Reader</transportName><mode>SOURCE</mode></sourceConnector>
  <destinationConnectors/>
  <properties><initialState>PAUSED</initialState></properties>
</channel>`)
	resPaused, err := Convert(pausedXML, ConvertOptions{})
	if err != nil {
		t.Fatalf("Convert paused: %v", err)
	}
	if resPaused.Input.Definition.InitialState != flows.InitialStateStopped {
		t.Fatalf("expected PAUSED mapped to stopped, got %q", resPaused.Input.Definition.InitialState)
	}
	var sawNote bool
	for _, item := range resPaused.Report.Items {
		if item.Area == "initial_state" && item.Status == StatusConvertedWithNotes {
			sawNote = true
		}
	}
	if !sawNote {
		t.Fatalf("expected initial_state converted_with_notes entry, got %+v", resPaused.Report.Items)
	}
}
