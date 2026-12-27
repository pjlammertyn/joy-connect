// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// LuaDeps configures dependencies for the grant-gated `dicom` Lua module.
type LuaDeps struct {
	Connections *connections.Store
	Blobs       *blob.Store
	DB          *sqlite.Store
	Dial        dicomnet.DialFunc
	Clock       clock.Clock
}

// NewLuaInstaller returns a modules.ExtraInstaller exposing grant-gated `dicom` Lua calls.
func NewLuaInstaller(deps LuaDeps) modules.ExtraInstaller {
	return func(L *lua.LState, env *lua.LTable, flowID string, budget *modules.CallBudget) {
		mod := L.NewTable()

		openClient := func(ctx context.Context, profileName, capName string) (*Client, error) {
			if deps.Connections == nil {
				return nil, fmt.Errorf("connections store not configured")
			}
			if err := budget.Reserve(deps.Clock); err != nil {
				return nil, err
			}
			prof, err := deps.Connections.Authorize(ctx, flowID, profileName, capName)
			if err != nil {
				return nil, err
			}
			if prof.Kind != connections.KindDICOMAE {
				return nil, fmt.Errorf("profile %q is not a dicom_ae profile", profileName)
			}
			aeTitle, _ := prof.Config["ae_title"].(string)
			callingAE, _ := prof.Config["calling_ae"].(string)
			if callingAE == "" {
				callingAE = "JOY_CONNECT"
			}
			host, _ := prof.Config["host"].(string)
			port := 11112
			if p, ok := prof.Config["port"].(float64); ok && p > 0 {
				port = int(p)
			}
			return &Client{
				CallingAE: callingAE,
				CalledAE:  aeTitle,
				Addr:      fmt.Sprintf("%s:%d", host, port),
				Dial:      deps.Dial,
				DB:        deps.DB,
				FlowID:    flowID,
			}, nil
		}

		mod.RawSetString("echo", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			cli, err := openClient(ctx, L.CheckString(1), "c_echo")
			if err != nil {
				L.Push(lua.LFalse)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			if err := cli.Echo(ctx); err != nil {
				L.Push(lua.LFalse)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			L.Push(lua.LTrue)
			return 1
		}))

		mod.RawSetString("find", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			cli, err := openClient(ctx, L.CheckString(1), "c_find")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			qBytes, _ := json.Marshal(L.OptString(2, "{}"))
			matches, err := cli.Find(ctx, dicomnet.SOPStudyRootFind, qBytes)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			tbl := L.NewTable()
			for i, m := range matches {
				tbl.RawSetInt(i+1, lua.LString(m))
			}
			L.Push(tbl)
			return 1
		}))

		mod.RawSetString("uid", L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LString(dicomdt.NewUUIDDerivedUID()))
			return 1
		}))

		mod.RawSetString("deidentify", L.NewFunction(func(L *lua.LState) int {
			rawJSON := L.CheckString(1)
			optsTbl := L.OptTable(2, nil)
			doc, err := dicomdt.ParseJSON([]byte(rawJSON))
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			opts := dicomdt.DeidentifyOptions{Profile: "basic"}
			if optsTbl != nil {
				if v := optsTbl.RawGetString("profile"); v.Type() == lua.LTString {
					opts.Profile = v.String()
				}
				if v := optsTbl.RawGetString("secret"); v.Type() == lua.LTString {
					opts.Secret = []byte(v.String())
				}
				if v := optsTbl.RawGetString("retain_uids"); v == lua.LTrue {
					opts.RetainUIDs = true
				}
				if v := optsTbl.RawGetString("retain_long_modif_dates"); v == lua.LTrue {
					opts.RetainLongModifDates = true
				}
				if v := optsTbl.RawGetString("retain_patient_chars"); v == lua.LTrue {
					opts.RetainPatientChars = true
				}
				if v := optsTbl.RawGetString("retain_device_identity"); v == lua.LTrue {
					opts.RetainDeviceIdentity = true
				}
				if v := optsTbl.RawGetString("date_shift_days"); v.Type() == lua.LTNumber {
					opts.DateShiftDays = int(lua.LVAsNumber(v))
				}
			}
			outDoc, err := dicomdt.Deidentify(doc, opts)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			raw, err := outDoc.Serialize()
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			L.Push(lua.LString(string(raw)))
			return 1
		}))

		mod.RawSetString("worklist", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			cli, err := openClient(ctx, L.CheckString(1), "worklist")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			qBytes := []byte(L.OptString(2, "{}"))
			matches, err := cli.Find(ctx, dicomnet.SOPModalityWorklistFind, qBytes)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			tbl := L.NewTable()
			for i, m := range matches {
				tbl.RawSetInt(i+1, lua.LString(m))
			}
			L.Push(tbl)
			return 1
		}))

		mod.RawSetString("commit_request", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			cli, err := openClient(ctx, L.CheckString(1), "storage_commit")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			refsArg := L.Get(2)
			var refs []SOPRef
			switch refsArg.Type() {
			case lua.LTTable:
				tbl := refsArg.(*lua.LTable)
				tbl.ForEach(func(_, v lua.LValue) {
					if item, ok := v.(*lua.LTable); ok {
						sc := item.RawGetString("sop_class_uid").String()
						si := item.RawGetString("sop_instance_uid").String()
						if sc == "nil" {
							sc = ""
						}
						if si == "nil" {
							si = ""
						}
						if sc != "" || si != "" {
							refs = append(refs, SOPRef{SOPClassUID: sc, SOPInstanceUID: si})
						}
					}
				})
			case lua.LTString:
				_ = json.Unmarshal([]byte(refsArg.String()), &refs)
			}
			txUID := ""
			waitSame := true
			if optsTbl := L.OptTable(3, nil); optsTbl != nil {
				if v := optsTbl.RawGetString("transaction_uid"); v.Type() == lua.LTString {
					txUID = v.String()
				}
				if v := optsTbl.RawGetString("wait"); v.Type() == lua.LTBool {
					waitSame = v == lua.LTrue
				}
			}
			res, err := cli.CommitRequest(ctx, txUID, refs, waitSame)
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			rawRes, _ := json.Marshal(res)
			L.Push(lua.LString(string(rawRes)))
			return 1
		}))

		mod.RawSetString("mpps_event", L.NewFunction(func(L *lua.LState) int {
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			cli, err := openClient(ctx, L.CheckString(1), "mpps")
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
			action := strings.ToLower(strings.TrimSpace(L.CheckString(2)))
			sopInstUID := strings.TrimSpace(L.OptString(3, ""))
			dsBytes := []byte(L.OptString(4, "{}"))
			switch action {
			case "create", "n-create":
				outUID, cerr := cli.MPPSCreate(ctx, sopInstUID, dsBytes)
				if cerr != nil {
					L.Push(lua.LNil)
					L.Push(lua.LString(cerr.Error()))
					return 2
				}
				L.Push(lua.LString(outUID))
				return 1
			case "set", "n-set":
				if serr := cli.MPPSSet(ctx, sopInstUID, dsBytes); serr != nil {
					L.Push(lua.LFalse)
					L.Push(lua.LString(serr.Error()))
					return 2
				}
				L.Push(lua.LTrue)
				return 1
			default:
				L.Push(lua.LNil)
				L.Push(lua.LString(fmt.Sprintf("unsupported mpps action %q (expected create or set)", action)))
				return 2
			}
		}))

		env.RawSetString("dicom", mod)
	}
}
