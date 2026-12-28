// SPDX-License-Identifier: MPL-2.0

// Package file implements confined, idempotent file polling sources and atomic
// destinations over internal/vfs conforming to docs/spec/file.md.
package file

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

const (
	BatchNone      = "none"
	BatchHL7v2     = "hl7v2"
	BatchLines     = "lines"
	BatchJSONArray = "json_array"

	PostMove   = "move"
	PostDelete = "delete"
	PostNone   = "none"

	CollisionSuffix    = "suffix"
	CollisionOverwrite = "overwrite"
	CollisionFail      = "fail"

	WriteOverwrite = "overwrite"
	WriteCreate    = "create"
	WriteAppend    = "append"

	DefaultMaxFileSize = int64(64 << 20)
)

// SourceConfig configures one file polling input connector.
type SourceConfig struct {
	VFS               vfs.Config    `json:"vfs" toml:"vfs"`
	Directory         string        `json:"directory" toml:"directory"`
	IncludeGlob       string        `json:"include_glob,omitempty" toml:"include_glob"`
	ExcludeGlob       string        `json:"exclude_glob,omitempty" toml:"exclude_glob"`
	IncludeRegex      string        `json:"include_regex,omitempty" toml:"include_regex"`
	ExcludeRegex      string        `json:"exclude_regex,omitempty" toml:"exclude_regex"`
	PollInterval      time.Duration `json:"poll_interval,omitempty" toml:"poll_interval"`
	QuietPeriod       time.Duration `json:"quiet_period,omitempty" toml:"quiet_period"`
	MaxFileSize       int64         `json:"max_file_size,omitempty" toml:"max_file_size"`
	BatchMode         string        `json:"batch_mode,omitempty" toml:"batch_mode"` // none | hl7v2 | lines | json_array
	MaxBatchItems     int           `json:"max_batch_items,omitempty" toml:"max_batch_items"`
	PostProcess       string        `json:"post_process,omitempty" toml:"post_process"` // move | delete | none
	MoveToDir         string        `json:"move_to_dir,omitempty" toml:"move_to_dir"`
	CollisionPolicy   string        `json:"collision_policy,omitempty" toml:"collision_policy"` // suffix | overwrite | fail
	ErrorDir          string        `json:"error_dir,omitempty" toml:"error_dir"`
	SeenRetentionDays int           `json:"seen_retention_days,omitempty" toml:"seen_retention_days"`
}

// DestConfig configures one atomic file output destination connector.
type DestConfig struct {
	VFS              vfs.Config `json:"vfs" toml:"vfs"`
	Directory        string     `json:"directory" toml:"directory"`
	FilenameTemplate string     `json:"filename_template,omitempty" toml:"filename_template"`
	WriteMode        string     `json:"write_mode,omitempty" toml:"write_mode"` // overwrite | create | append
	AtomicTempSuffix string     `json:"atomic_temp_suffix,omitempty" toml:"atomic_temp_suffix"`
	CreateDirs       *bool      `json:"create_dirs,omitempty" toml:"create_dirs"`
	DefaultExt       string     `json:"default_ext,omitempty" toml:"default_ext"`
}

// ParseSourceConfig decodes raw flow node JSON properties into SourceConfig with defaults.
// Accepts both nested vfs.* and legacy flat scheme, plus poll_interval_ms / quiet_period_ms /
// vfs.connect_timeout_ms / vfs.op_timeout_ms millisecond fields from the Designer schema form.
func ParseSourceConfig(raw json.RawMessage) (SourceConfig, error) {
	var cfg SourceConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return SourceConfig{}, err
		}
		var alias struct {
			Scheme         string `json:"scheme"`
			PollIntervalMs int64  `json:"poll_interval_ms"`
			QuietPeriodMs  int64  `json:"quiet_period_ms"`
			VFS            struct {
				ConnectTimeoutMs int64 `json:"connect_timeout_ms"`
				OpTimeoutMs      int64 `json:"op_timeout_ms"`
			} `json:"vfs"`
		}
		if json.Unmarshal(raw, &alias) == nil {
			if cfg.VFS.Scheme == "" && alias.Scheme != "" {
				cfg.VFS.Scheme = alias.Scheme
			}
			if cfg.PollInterval <= 0 && alias.PollIntervalMs > 0 {
				cfg.PollInterval = time.Duration(alias.PollIntervalMs) * time.Millisecond
			}
			if cfg.QuietPeriod <= 0 && alias.QuietPeriodMs > 0 {
				cfg.QuietPeriod = time.Duration(alias.QuietPeriodMs) * time.Millisecond
			}
			if cfg.VFS.ConnectTimeout <= 0 && alias.VFS.ConnectTimeoutMs > 0 {
				cfg.VFS.ConnectTimeout = time.Duration(alias.VFS.ConnectTimeoutMs) * time.Millisecond
			}
			if cfg.VFS.OpTimeout <= 0 && alias.VFS.OpTimeoutMs > 0 {
				cfg.VFS.OpTimeout = time.Duration(alias.VFS.OpTimeoutMs) * time.Millisecond
			}
		}
	}
	if cfg.VFS.Scheme == "" {
		cfg.VFS.Scheme = "local"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = DefaultMaxFileSize
	}
	if cfg.BatchMode == "" {
		cfg.BatchMode = BatchNone
	}
	if cfg.PostProcess == "" {
		cfg.PostProcess = PostDelete
	}
	if cfg.CollisionPolicy == "" {
		cfg.CollisionPolicy = CollisionSuffix
	}
	if cfg.SeenRetentionDays <= 0 {
		cfg.SeenRetentionDays = 30
	}
	return cfg, nil
}

// ParseDestConfig decodes raw flow node JSON properties into DestConfig with defaults.
// Accepts both nested vfs.* and legacy flat scheme, plus vfs.connect_timeout_ms / vfs.op_timeout_ms.
func ParseDestConfig(raw json.RawMessage) (DestConfig, error) {
	var cfg DestConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return DestConfig{}, err
		}
		var alias struct {
			Scheme string `json:"scheme"`
			VFS    struct {
				ConnectTimeoutMs int64 `json:"connect_timeout_ms"`
				OpTimeoutMs      int64 `json:"op_timeout_ms"`
			} `json:"vfs"`
		}
		if json.Unmarshal(raw, &alias) == nil {
			if cfg.VFS.Scheme == "" && alias.Scheme != "" {
				cfg.VFS.Scheme = alias.Scheme
			}
			if cfg.VFS.ConnectTimeout <= 0 && alias.VFS.ConnectTimeoutMs > 0 {
				cfg.VFS.ConnectTimeout = time.Duration(alias.VFS.ConnectTimeoutMs) * time.Millisecond
			}
			if cfg.VFS.OpTimeout <= 0 && alias.VFS.OpTimeoutMs > 0 {
				cfg.VFS.OpTimeout = time.Duration(alias.VFS.OpTimeoutMs) * time.Millisecond
			}
		}
	}
	if cfg.VFS.Scheme == "" {
		cfg.VFS.Scheme = "local"
	}
	if strings.TrimSpace(cfg.FilenameTemplate) == "" {
		cfg.FilenameTemplate = "{message_id}_{ts}.{ext}"
	}
	if cfg.WriteMode == "" {
		cfg.WriteMode = WriteCreate
	}
	if cfg.AtomicTempSuffix == "" {
		cfg.AtomicTempSuffix = ".tmp"
	}
	if cfg.DefaultExt == "" {
		cfg.DefaultExt = "dat"
	}
	return cfg, nil
}

// ValidateSourceConfig checks SourceConfig constraints.
func ValidateSourceConfig(cfg SourceConfig) []errs.FieldError {
	var fe []errs.FieldError
	switch strings.ToLower(cfg.BatchMode) {
	case "", BatchNone, "single", BatchHL7v2, BatchLines, BatchJSONArray:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: "/batch_mode",
			Code:    "invalid_batch_mode",
			Message: fmt.Sprintf("unsupported batch_mode %q", cfg.BatchMode),
		})
	}
	switch strings.ToLower(cfg.PostProcess) {
	case "", PostMove, PostDelete, PostNone:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: "/post_process",
			Code:    "invalid_post_process",
			Message: fmt.Sprintf("unsupported post_process %q", cfg.PostProcess),
		})
	}
	if strings.EqualFold(cfg.PostProcess, PostMove) && strings.TrimSpace(cfg.MoveToDir) == "" {
		fe = append(fe, errs.FieldError{
			Pointer: "/move_to_dir",
			Code:    "required",
			Message: "move_to_dir is required when post_process=move",
		})
	}
	switch strings.ToLower(cfg.CollisionPolicy) {
	case "", CollisionSuffix, CollisionOverwrite, CollisionFail:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: "/collision_policy",
			Code:    "invalid_collision_policy",
			Message: fmt.Sprintf("unsupported collision_policy %q", cfg.CollisionPolicy),
		})
	}
	if cfg.IncludeRegex != "" {
		if _, err := regexp.Compile(cfg.IncludeRegex); err != nil {
			fe = append(fe, errs.FieldError{Pointer: "/include_regex", Code: "invalid_regex", Message: err.Error()})
		}
	}
	if cfg.ExcludeRegex != "" {
		if _, err := regexp.Compile(cfg.ExcludeRegex); err != nil {
			fe = append(fe, errs.FieldError{Pointer: "/exclude_regex", Code: "invalid_regex", Message: err.Error()})
		}
	}
	if cfg.MaxFileSize < 0 {
		fe = append(fe, errs.FieldError{Pointer: "/max_file_size", Code: "out_of_range", Message: "max_file_size must be >= 0"})
	}
	return fe
}

// ValidateDestConfig checks DestConfig constraints.
func ValidateDestConfig(cfg DestConfig) []errs.FieldError {
	var fe []errs.FieldError
	switch strings.ToLower(cfg.WriteMode) {
	case "", WriteOverwrite, WriteCreate, WriteAppend:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: "/write_mode",
			Code:    "invalid_write_mode",
			Message: fmt.Sprintf("unsupported write_mode %q", cfg.WriteMode),
		})
	}
	if strings.TrimSpace(cfg.FilenameTemplate) == "" {
		fe = append(fe, errs.FieldError{
			Pointer: "/filename_template",
			Code:    "required",
			Message: "filename_template must not be empty",
		})
	}
	if strings.ContainsAny(cfg.AtomicTempSuffix, "/\\") || strings.Contains(cfg.AtomicTempSuffix, "..") {
		fe = append(fe, errs.FieldError{
			Pointer: "/atomic_temp_suffix",
			Code:    "invalid_suffix",
			Message: "atomic_temp_suffix must not contain path separators or '..'",
		})
	}
	return fe
}
