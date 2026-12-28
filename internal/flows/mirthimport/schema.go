// SPDX-License-Identifier: MPL-2.0

// Package mirthimport implements a clean-room Mirth Connect XML channel
// importer targeting Joy Connect YAML (`joy-connect/v1`) and Lua/JS scripts
// (SPEC.md §16.1.5).
package mirthimport

import "encoding/xml"

// XMLChannel represents a documented Mirth Connect <channel> export XML document.
type XMLChannel struct {
	XMLName              xml.Name             `xml:"channel"`
	Version              string               `xml:"version,attr"`
	ID                   string               `xml:"id"`
	Name                 string               `xml:"name"`
	Description          string               `xml:"description"`
	Enabled              *bool                `xml:"enabled"`
	SourceConnector      XMLConnector         `xml:"sourceConnector"`
	DestinationList      XMLDestinationList   `xml:"destinationConnectors"`
	PreprocessingScript  string               `xml:"preprocessingScript"`
	PostprocessingScript string               `xml:"postprocessingScript"`
	DeployScript         string               `xml:"deployScript"`
	UndeployScript       string               `xml:"undeployScript"`
	Properties           XMLChannelProperties `xml:"properties"`
	ExportData           *XMLExportData       `xml:"exportData"`
	CodeTemplateLibs     []XMLCodeTemplateLib `xml:"codeTemplateLibraries>codeTemplateLibrary"`
}

type XMLDestinationList struct {
	Items []XMLConnector `xml:"connector"`
}

type XMLExportData struct {
	Metadata struct {
		Enabled bool     `xml:"enabled"`
		Tags    []string `xml:"tags>string"`
	} `xml:"metadata"`
}

type XMLChannelProperties struct {
	InitialState    string              `xml:"initialState"`
	MetaDataColumns []XMLMetaDataColumn `xml:"metaDataColumns>metaDataColumn"`
	AttachmentProps struct {
		Type string `xml:"type"`
	} `xml:"attachmentProperties"`
}

type XMLMetaDataColumn struct {
	Name        string `xml:"name"`
	Type        string `xml:"type"` // STRING | NUMBER | BOOLEAN | TIMESTAMP
	MappingName string `xml:"mappingName"`
}

type XMLConnector struct {
	MetaDataID          int               `xml:"metaDataId"`
	Name                string            `xml:"name"`
	TransportName       string            `xml:"transportName"`
	Mode                string            `xml:"mode"`
	Enabled             *bool             `xml:"enabled"`
	WaitForPrevious     bool              `xml:"waitForPrevious"`
	Properties          XMLConnectorProps `xml:"properties"`
	Filter              *XMLFilter        `xml:"filter"`
	Transformer         *XMLTransformer   `xml:"transformer"`
	ResponseTransformer *XMLTransformer   `xml:"responseTransformer"`
}

type XMLConnectorProps struct {
	Class            string     `xml:"class,attr"`
	Scheme           string     `xml:"scheme"`
	Host             string     `xml:"host"`
	Port             string     `xml:"port"`
	RemoteAddress    string     `xml:"remoteAddress"`
	RemotePort       string     `xml:"remotePort"`
	ListenerHost     string     `xml:"listenerConnectorProperties>host"`
	ListenerPort     string     `xml:"listenerConnectorProperties>port"`
	ContextPath      string     `xml:"contextPath"`
	URL              string     `xml:"url"`
	Method           string     `xml:"method"`
	ContentType      string     `xml:"contentType"`
	Content          string     `xml:"content"`
	Username         string     `xml:"username"`
	Password         string     `xml:"password"`
	Share            string     `xml:"share"`
	Domain           string     `xml:"domain"`
	FileFilter       string     `xml:"fileFilter"`
	OutputPattern    string     `xml:"outputPattern"`
	Template         string     `xml:"template"`
	Directory        string     `xml:"directory"`
	Script           string     `xml:"script"`
	Driver           string     `xml:"driver"`
	SelectQuery      string     `xml:"select"`
	UpdateQuery      string     `xml:"update"`
	ChannelID        string     `xml:"channelId"`
	UseQueue         bool       `xml:"queueConnectorProperties>queueEnabled"`
	QueueThreads     int        `xml:"queueConnectorProperties>threadCount"`
	RespondAfterProc string     `xml:"sourceConnectorProperties>respondAfterProcessing"`
	Binary           bool       `xml:"binary"`
	CheckFileSize    bool       `xml:"checkFileSize"`
	UseTemporaryFile bool       `xml:"temporary"`
	MaxRetryCount    int        `xml:"queueConnectorProperties>retryCount"`
	RetryIntervalMs  int        `xml:"queueConnectorProperties>retryIntervalMillis"`
	HostKeyChecking  string     `xml:"hostKeyChecking"`
	HeadersEntries   []XMLEntry `xml:"headers>entry"`
}

type XMLEntry struct {
	Strings []string `xml:"string"`
	Lists   []struct {
		Strings []string `xml:"string"`
	} `xml:"list"`
}

type XMLFilter struct {
	Elements XMLGenericElements `xml:"elements"`
}

type XMLTransformer struct {
	InboundDataType  string             `xml:"inboundDataType"`
	OutboundDataType string             `xml:"outboundDataType"`
	Elements         XMLGenericElements `xml:"elements"`
}

// XMLGenericElements decodes polymorphic Mirth filter rules and transformer steps in order.
type XMLGenericElements struct {
	Steps []XMLStepElement
}

type XMLStepElement struct {
	TagName        string
	Name           string   `xml:"name"`
	SequenceNumber int      `xml:"sequenceNumber"`
	Enabled        *bool    `xml:"enabled"`
	Operator       string   `xml:"operator"`
	Script         string   `xml:"script"`
	Field          string   `xml:"field"`
	Condition      string   `xml:"condition"`
	Values         []string `xml:"values>string"`
	Variable       string   `xml:"variable"`
	Mapping        string   `xml:"mapping"`
	DefaultValue   string   `xml:"defaultValue"`
	MessageSegment string   `xml:"messageSegment"`
	Template       string   `xml:"template"`
	Scope          string   `xml:"scope"`
}

// UnmarshalXML decodes any child element under <elements> regardless of Mirth class tag name.
func (g *XMLGenericElements) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch el := tok.(type) {
		case xml.StartElement:
			var step XMLStepElement
			if err := d.DecodeElement(&step, &el); err != nil {
				return err
			}
			step.TagName = el.Name.Local
			g.Steps = append(g.Steps, step)
		case xml.EndElement:
			if el.Name == start.Name {
				return nil
			}
		}
	}
}

type XMLCodeTemplateLib struct {
	ID          string            `xml:"id"`
	Name        string            `xml:"name"`
	Description string            `xml:"description"`
	Templates   []XMLCodeTemplate `xml:"codeTemplates>codeTemplate"`
}

type XMLCodeTemplate struct {
	ID         string `xml:"id"`
	Name       string `xml:"name"`
	Type       string `xml:"properties>type"`
	Code       string `xml:"properties>code"`
	LegacyCode string `xml:"code"`
}
