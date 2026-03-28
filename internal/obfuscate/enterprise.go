package obfuscate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
)

const (
	enterpriseCommonFile  = "zz_aurum_enterprise_guard.go"
	enterpriseWindowsFile = "zz_aurum_enterprise_windows.go"
	enterpriseLinuxFile   = "zz_aurum_enterprise_linux.go"
	enterpriseDarwinFile  = "zz_aurum_enterprise_darwin.go"
	enterpriseOtherFile   = "zz_aurum_enterprise_other.go"
)

type EnterpriseSettings struct {
	Enabled             bool
	RuntimeAntiDebug    bool
	RuntimeIntegrity    bool
	AntiDump            bool
	HardFailOnDetection bool
	TargetPlatform      string
}

type EnterpriseSeal struct {
	PayloadSize    int64
	SectionCount   int
	ImportCount    int
	Machine        string
	HeaderSHA256   string
	SectionSHA256  string
	ImportSHA256   string
	TextSHA256     string
	RDataSHA256    string
	EntryPoint     uint32
	SealedSections []string
}

func newEnterpriseReport(settings EnterpriseSettings) *core.EnterpriseReport {
	if !settings.Enabled {
		return nil
	}
	return &core.EnterpriseReport{
		Enabled:             true,
		Injected:            true,
		RuntimeAntiDebug:    settings.RuntimeAntiDebug,
		RuntimeIntegrity:    settings.RuntimeIntegrity,
		AntiDump:            settings.AntiDump,
		HardFailOnDetection: settings.HardFailOnDetection,
		TargetPlatform:      settings.TargetPlatform,
		Capabilities:        enterpriseCapabilities(settings),
		AuthScheme:          "hmac-sha256",
		OverlayRequired:     true,
		SealVersion:         "enterprise-seal/v2",
		GuardOrigin:         "built_guard",
		PeriodicChecks:      false,
		MetadataConsistent:  false,
	}
}

func writeEnterpriseFiles(dir, pkg string, report *core.EnterpriseReport) ([]string, error) {
	if report == nil || !report.Enabled {
		return nil, nil
	}
	files := map[string]string{
		filepath.Join(dir, enterpriseCommonFile):  enterpriseCommonSource(pkg, report),
		filepath.Join(dir, enterpriseWindowsFile): enterpriseWindowsSource(pkg),
		filepath.Join(dir, enterpriseLinuxFile):   enterpriseLinuxSource(pkg),
		filepath.Join(dir, enterpriseDarwinFile):  enterpriseDarwinSource(pkg),
		filepath.Join(dir, enterpriseOtherFile):   enterpriseOtherSource(pkg),
	}
	paths := make([]string, 0, len(files))
	for path, src := range files {
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			return nil, fmt.Errorf("write enterprise guard %s: %w", filepath.Base(path), err)
		}
		paths = append(paths, path)
	}
	return paths, nil
}

func enterpriseCapabilities(settings EnterpriseSettings) []string {
	osName := strings.ToLower(strings.TrimSpace(strings.SplitN(settings.TargetPlatform, "/", 2)[0]))
	var out []string
	if settings.RuntimeIntegrity {
		out = append(out, "runtime_integrity")
	}
	if settings.HardFailOnDetection {
		out = append(out, "hard_fail")
	}
	if settings.AntiDump {
		out = append(out, "anti_dump_requested")
	}
	switch osName {
	case "windows":
		if settings.RuntimeAntiDebug {
			out = append(out, "anti_debug_windows")
		}
	case "linux":
		if settings.RuntimeAntiDebug {
			out = append(out, "anti_debug_linux_best_effort")
		}
	case "darwin":
		if settings.RuntimeAntiDebug {
			out = append(out, "anti_debug_darwin_best_effort")
		}
	default:
		if settings.RuntimeAntiDebug {
			out = append(out, "anti_debug_stub")
		}
	}
	return out
}

func enterpriseCommonSource(pkg string, report *core.EnterpriseReport) string {
	return fmt.Sprintf(`package %s

import (
	"encoding/binary"
	"os"
)

const __aurumEnterpriseRuntimeAntiDebug = %t
const __aurumEnterpriseRuntimeIntegrity = %t
const __aurumEnterpriseAntiDump = %t
const __aurumEnterpriseHardFail = %t
const __aurumEnterpriseSealedPayloadSize uint64 = 0x%016X
const __aurumEnterpriseSealedSectionCount uint16 = 0x%04X
const __aurumEnterpriseSealedImportCount uint16 = 0x%04X
const __aurumEnterpriseSealedMachine uint16 = 0x%04X
const __aurumEnterpriseOverlayMagic = "AURUMOBFv1!"
const __aurumEnterpriseFooterSize = len(__aurumEnterpriseOverlayMagic) + 8 + 32

func init() {
	__aurumEnterpriseGuard()
}

func __aurumEnterpriseGuard() {
	if __aurumEnterpriseAntiDump {
		__aurumEnterpriseApplyAntiDump()
	}
	if __aurumEnterpriseRuntimeIntegrity && !__aurumEnterpriseSelfCheck() {
		__aurumEnterpriseTerminate()
	}
	if __aurumEnterpriseRuntimeAntiDebug && __aurumEnterpriseDebuggerDetected() {
		__aurumEnterpriseTerminate()
	}
}

func __aurumEnterpriseSelfCheck() bool {
	path, err := os.Executable()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	payload := __aurumEnterpriseStripOverlay(data)
	if __aurumEnterpriseSealedPayloadSize != 0 && uint64(len(payload)) != __aurumEnterpriseSealedPayloadSize {
		return false
	}
	return __aurumEnterprisePlatformSelfCheck(payload)
}

func __aurumEnterpriseStripOverlay(data []byte) []byte {
	if len(data) < __aurumEnterpriseFooterSize {
		return data
	}
	footer := data[len(data)-__aurumEnterpriseFooterSize:]
	if string(footer[:len(__aurumEnterpriseOverlayMagic)]) != __aurumEnterpriseOverlayMagic {
		return data
	}
	manifestLen := binary.LittleEndian.Uint64(footer[len(__aurumEnterpriseOverlayMagic) : len(__aurumEnterpriseOverlayMagic)+8])
	if manifestLen == 0 || manifestLen > uint64(len(data)-__aurumEnterpriseFooterSize) {
		return data
	}
	start := len(data) - __aurumEnterpriseFooterSize - int(manifestLen)
	if start < 0 {
		return data
	}
	return data[:start]
}

func __aurumEnterpriseTerminate() {
	os.Exit(173)
}
`, pkg, report.RuntimeAntiDebug, report.RuntimeIntegrity, report.AntiDump, report.HardFailOnDetection, uint64(report.SealedPayloadSize), uint16(report.SealedSectionCount), uint16(report.SealedImportCount), machineCode(report.SealedMachine))
}

func enterpriseWindowsSource(pkg string) string {
	return fmt.Sprintf(`//go:build windows

package %s

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

func __aurumEnterpriseDebuggerDetected() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	isDebuggerPresent := kernel32.NewProc("IsDebuggerPresent")
	checkRemoteDebuggerPresent := kernel32.NewProc("CheckRemoteDebuggerPresent")
	if r, _, _ := isDebuggerPresent.Call(); r != 0 {
		return true
	}
	var present uint32
	_, _, _ = checkRemoteDebuggerPresent.Call(^uintptr(0), uintptr(unsafe.Pointer(&present)))
	return present != 0
}

func __aurumEnterpriseApplyAntiDump() {}

func __aurumEnterprisePlatformSelfCheck(payload []byte) bool {
	if len(payload) < 0x40 || payload[0] != 'M' || payload[1] != 'Z' {
		return false
	}
	peOffset := int(binary.LittleEndian.Uint32(payload[0x3c:0x40]))
	if peOffset < 0 || peOffset+8 > len(payload) {
		return false
	}
	if string(payload[peOffset:peOffset+4]) != "PE\x00\x00" {
		return false
	}
	machine := binary.LittleEndian.Uint16(payload[peOffset+4 : peOffset+6])
	sections := binary.LittleEndian.Uint16(payload[peOffset+6 : peOffset+8])
	if __aurumEnterpriseSealedMachine != 0 && machine != __aurumEnterpriseSealedMachine {
		return false
	}
	if __aurumEnterpriseSealedSectionCount != 0 && sections != __aurumEnterpriseSealedSectionCount {
		return false
	}
	return true
}
`, pkg)
}

func enterpriseLinuxSource(pkg string) string {
	return fmt.Sprintf(`//go:build linux

package %s

import (
	"os"
	"strconv"
	"strings"
)

func __aurumEnterpriseDebuggerDetected() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "TracerPid:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:"))
		pid, err := strconv.Atoi(value)
		return err == nil && pid > 0
	}
	return false
}

func __aurumEnterpriseApplyAntiDump() {}

func __aurumEnterprisePlatformSelfCheck(payload []byte) bool {
	return len(payload) > 0
}
`, pkg)
}

func enterpriseDarwinSource(pkg string) string {
	return fmt.Sprintf(`//go:build darwin

package %s

import "os"

func __aurumEnterpriseDebuggerDetected() bool {
	return os.Getenv("DYLD_INSERT_LIBRARIES") != ""
}

func __aurumEnterpriseApplyAntiDump() {}

func __aurumEnterprisePlatformSelfCheck(payload []byte) bool {
	return len(payload) > 0
}
`, pkg)
}

func enterpriseOtherSource(pkg string) string {
	return fmt.Sprintf(`//go:build !windows && !linux && !darwin

package %s

func __aurumEnterpriseDebuggerDetected() bool {
	return false
}

func __aurumEnterpriseApplyAntiDump() {}

func __aurumEnterprisePlatformSelfCheck(payload []byte) bool {
	return len(payload) > 0
}
`, pkg)
}

func machineCode(machine string) uint16 {
	switch strings.ToLower(strings.TrimSpace(machine)) {
	case "amd64":
		return 0x8664
	case "386":
		return 0x14c
	case "arm64":
		return 0xAA64
	default:
		return 0
	}
}
