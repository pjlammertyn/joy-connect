// SPDX-License-Identifier: MPL-2.0

//go:build windows

package hardening

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"syscall"
	"unsafe"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

var (
	modAdvapi32               = syscall.NewLazyDLL("advapi32.dll")
	modKernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetNamedSecurityInfoW = modAdvapi32.NewProc("GetNamedSecurityInfoW")
	procGetAclInformation     = modAdvapi32.NewProc("GetAclInformation")
	procGetAce                = modAdvapi32.NewProc("GetAce")
	procSetErrorMode          = modKernel32.NewProc("SetErrorMode")
	procWerSetFlags           = modKernel32.NewProc("WerSetFlags")
)

const (
	seFileObject            = 1
	daclSecurityInformation = 4
	aclSizeInformationClass = 2
	accessAllowedAceType    = 0
	accessDeniedAceType     = 1
	// Traverse/Synchronize-only bits do not grant file/directory read or write data access.
	traverseOnlyMask = uint32(0x00100000 | 0x00000020)

	semFailCriticalErrors   = 0x0001
	semNoGpFaultErrorBox    = 0x0002
	werFaultReportingNoUI   = 0x0020
	werFaultReportingNoSnap = 0x0002
)

type aclSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type aceHeader struct {
	AceType  uint8
	AceFlags uint8
	AceSize  uint16
	Mask     uint32
}

// DACLEntry represents a single parsed NTFS DACL entry.
type DACLEntry struct {
	AceType uint8
	SID     string
	Mask    uint32
}

// HardenProcess disables Windows crash UI / WER dumps and silences Go tracebacks by default.
func HardenProcess() error {
	_, _, _ = procSetErrorMode.Call(uintptr(semFailCriticalErrors | semNoGpFaultErrorBox))
	_ = procWerSetFlags.Find()
	if procWerSetFlags.Addr() != 0 {
		_, _, _ = procWerSetFlags.Call(uintptr(werFaultReportingNoUI | werFaultReportingNoSnap))
	}
	if os.Getenv("GOTRACEBACK") == "" {
		debug.SetTraceback("none")
	}
	return nil
}

// CheckFilePermissions verifies path exists, matches wantDir, and has a strict NTFS DACL.
func CheckFilePermissions(path string, wantDir bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return errs.Wrap(errs.KindNotFound, "path_not_found", fmt.Sprintf("stat %q", path), err)
	}
	if wantDir && !info.IsDir() {
		return errs.New(errs.KindValidation, "expected_directory", fmt.Sprintf("%q must be a directory", path))
	}
	if !wantDir && !info.Mode().IsRegular() {
		return errs.New(errs.KindValidation, "expected_regular_file", fmt.Sprintf("%q must be a regular file", path))
	}
	return verifyWindowsNTFSACL(path)
}

func verifyWindowsNTFSACL(path string) error {
	pPath, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return errs.Wrap(errs.KindValidation, "invalid_path", fmt.Sprintf("encode path %q", path), err)
	}
	var dacl uintptr
	var secDesc uintptr
	ret, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pPath)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation),
		0,
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&secDesc)),
	)
	if ret != 0 {
		return errs.Wrap(errs.KindInternal, "ntfs_acl_query_failed", fmt.Sprintf("query NTFS ACL for %q", path), syscall.Errno(ret))
	}
	if secDesc != 0 {
		defer func() { _, _ = syscall.LocalFree(syscall.Handle(secDesc)) }()
	}
	if dacl == 0 {
		return errs.New(errs.KindValidation, "insecure_ntfs_acl", fmt.Sprintf("%q has a NULL DACL granting unrestricted access", path))
	}

	var sizeInfo aclSizeInfo
	r1, _, e1 := procGetAclInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&sizeInfo)),
		uintptr(unsafe.Sizeof(sizeInfo)),
		uintptr(aclSizeInformationClass),
	)
	if r1 == 0 {
		return errs.Wrap(errs.KindInternal, "ntfs_acl_info_failed", fmt.Sprintf("inspect NTFS DACL for %q", path), e1)
	}

	curUserSID, err := currentProcessUserSID()
	if err != nil {
		return errs.Wrap(errs.KindInternal, "ntfs_user_sid_failed", "resolve current Windows user SID", err)
	}

	entries := make([]DACLEntry, 0, sizeInfo.AceCount)
	for i := uint32(0); i < sizeInfo.AceCount; i++ {
		var acePtr unsafe.Pointer
		rAce, _, eAce := procGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if rAce == 0 || acePtr == nil {
			return errs.Wrap(errs.KindInternal, "ntfs_ace_failed", fmt.Sprintf("read NTFS ACE %d for %q", i, path), eAce)
		}
		hdr := (*aceHeader)(acePtr)
		if hdr.AceType == accessDeniedAceType {
			continue
		}
		if hdr.AceType != accessAllowedAceType {
			return errs.New(errs.KindValidation, "insecure_ntfs_acl", fmt.Sprintf("%q contains unsupported NTFS ACE type %d (fail-closed)", path, hdr.AceType))
		}
		sid := (*syscall.SID)(unsafe.Add(acePtr, unsafe.Sizeof(aceHeader{})))
		sidStr, sErr := sid.String()
		if sErr != nil {
			return errs.Wrap(errs.KindInternal, "ntfs_sid_decode_failed", fmt.Sprintf("decode SID in ACE %d for %q", i, path), sErr)
		}
		entries = append(entries, DACLEntry{AceType: hdr.AceType, SID: sidStr, Mask: hdr.Mask})
	}
	return ValidateWindowsDACLEntries(path, entries, curUserSID)
}

func currentProcessUserSID() (string, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", err
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer func() { _ = tok.Close() }()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String()
}

// ValidateWindowsDACLEntries ensures only currentUserSID, SYSTEM, and Administrators hold access.
func ValidateWindowsDACLEntries(path string, entries []DACLEntry, currentUserSID string) error {
	for _, e := range entries {
		if e.AceType == accessDeniedAceType {
			continue
		}
		if e.AceType != accessAllowedAceType {
			return errs.New(errs.KindValidation, "insecure_ntfs_acl", fmt.Sprintf("%q has unsupported NTFS ACE type %d (fail-closed)", path, e.AceType))
		}
		if e.Mask&^traverseOnlyMask == 0 {
			continue
		}
		if IsAllowedWindowsSID(e.SID, currentUserSID) {
			continue
		}
		return errs.New(
			errs.KindValidation,
			"insecure_ntfs_acl",
			fmt.Sprintf("%q has overly permissive NTFS ACL entry for SID %s (expected service account, Administrators, or SYSTEM only)", path, e.SID),
		)
	}
	return nil
}

// IsAllowedWindowsSID restricts privileged file/dir ACLs to currentUserSID, SYSTEM, and Administrators.
func IsAllowedWindowsSID(sid, currentUserSID string) bool {
	if currentUserSID != "" && strings.EqualFold(sid, currentUserSID) {
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(sid)) {
	case "S-1-5-18", // NT AUTHORITY\SYSTEM
		"S-1-5-32-544": // BUILTIN\Administrators
		return true
	default:
		return false
	}
}

// NotifyReloadSignals is a no-op on Windows.
func NotifyReloadSignals(_ context.Context, _ func()) {}
