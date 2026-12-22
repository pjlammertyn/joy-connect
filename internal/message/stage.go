// SPDX-License-Identifier: MPL-2.0

package message

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// ContentStage identifies one of the seven message payload lifecycle stages (SPEC §3.2).
type ContentStage uint8

const (
	StageRaw ContentStage = iota
	StageProcessedRaw
	StageTransformed
	StageEncoded
	StageSent
	StageResponse
	StageResponseTransformed
)

var stageMeta = [...]struct {
	upper  string
	column string
}{
	StageRaw:                 {"RAW", "raw"},
	StageProcessedRaw:        {"PROCESSED_RAW", "processed_raw"},
	StageTransformed:         {"TRANSFORMED", "transformed"},
	StageEncoded:             {"ENCODED", "encoded"},
	StageSent:                {"SENT", "sent"},
	StageResponse:            {"RESPONSE", "response"},
	StageResponseTransformed: {"RESPONSE_TRANSFORMED", "response_transformed"},
}

// AllContentStages returns all seven content stages in pipeline order.
func AllContentStages() []ContentStage {
	return []ContentStage{
		StageRaw,
		StageProcessedRaw,
		StageTransformed,
		StageEncoded,
		StageSent,
		StageResponse,
		StageResponseTransformed,
	}
}

// Valid reports whether c is a defined content stage.
func (c ContentStage) Valid() bool {
	return int(c) < len(stageMeta)
}

// String returns the canonical uppercase stage name (e.g. "RAW").
func (c ContentStage) String() string {
	if c.Valid() {
		return stageMeta[c].upper
	}
	return fmt.Sprintf("UNKNOWN(%d)", c)
}

// ColumnName returns the lowercase Parquet/catalog column name (e.g. "raw").
func (c ContentStage) ColumnName() string {
	if c.Valid() {
		return stageMeta[c].column
	}
	return ""
}

// ParseContentStage parses a stage name (case-insensitive, e.g. "RAW" or "raw").
func ParseContentStage(raw string) (ContentStage, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	for i, m := range stageMeta {
		if m.upper == upper {
			return ContentStage(i), nil
		}
	}
	return 0, errs.New(errs.KindValidation, "invalid_content_stage", fmt.Sprintf("unknown content stage %q", raw))
}

func (c ContentStage) MarshalJSON() ([]byte, error) {
	if !c.Valid() {
		return nil, fmt.Errorf("invalid content stage %d", c)
	}
	return json.Marshal(c.String())
}

func (c *ContentStage) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed, err := ParseContentStage(raw)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}
