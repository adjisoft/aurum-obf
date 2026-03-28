package core

import "errors"

const (
	ExitSuccess        = 0
	ExitUsage          = 1
	ExitProtectFailure = 2
	ExitVerifyFailure  = 3
)

const (
	ProfileCompat     = "compat"
	ProfileBalanced   = "balanced"
	ProfileMax        = "max"
	ProfileEnterprise = "enterprise"
)

const (
	StringObfuscationOff      = "off"
	StringObfuscationTargeted = "targeted"
)

const (
	SecretPolicyOnlyListed = "only_listed"
)

type BuildRequest struct {
	OutputPath string
	Target     string
	SourceFile string
	WorkDir    string
	ConfigPath string
	Profile    string
	GoBinary   string
}

type ProtectRequest struct {
	InputPath         string
	OutputPath        string
	ConfigPath        string
	Profile           string
	InPlace           bool
	StringObfuscation *StringObfuscationReport
	Enterprise        *EnterpriseReport
}

type SectionSummary struct {
	Name            string `json:"name"`
	VirtualSize     uint32 `json:"virtual_size"`
	RawSize         uint32 `json:"raw_size"`
	Characteristics uint32 `json:"characteristics"`
}

type PassResult struct {
	Name   string `json:"name"`
	Stage  string `json:"stage"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type ConfigSummary struct {
	TargetPlatform       string `json:"target_platform"`
	Profile              string `json:"profile"`
	SensitivePackages    int    `json:"sensitive_packages"`
	SensitiveStrings     int    `json:"sensitive_strings"`
	AntiDebug            bool   `json:"anti_debug"`
	Integrity            bool   `json:"integrity"`
	ImportHiding         bool   `json:"import_hiding"`
	SectionRandomization bool   `json:"section_randomization"`
	StringObfuscation    string `json:"string_obfuscation,omitempty"`
	AutoProtectURLs      bool   `json:"auto_protect_urls,omitempty"`
	SecretPolicy         string `json:"secret_policy,omitempty"`
	RuntimeAntiDebug     bool   `json:"runtime_anti_debug,omitempty"`
	RuntimeIntegrity     bool   `json:"runtime_integrity,omitempty"`
	AntiDump             bool   `json:"anti_dump,omitempty"`
	HardFailOnDetection  bool   `json:"hard_fail_on_detection,omitempty"`
	ManifestSecretEnv    string `json:"manifest_secret_env,omitempty"`
}

type StringObfuscationReport struct {
	Mode              string `json:"mode,omitempty"`
	ScannedLiterals   int    `json:"scanned_literals,omitempty"`
	RewrittenLiterals int    `json:"rewritten_literals,omitempty"`
	URLProtected      int    `json:"url_protected,omitempty"`
	SecretProtected   int    `json:"secret_protected,omitempty"`
	Verified          bool   `json:"verified,omitempty"`
}

type EnterpriseReport struct {
	Enabled             bool     `json:"enabled,omitempty"`
	Injected            bool     `json:"injected,omitempty"`
	RuntimeAntiDebug    bool     `json:"runtime_anti_debug,omitempty"`
	RuntimeIntegrity    bool     `json:"runtime_integrity,omitempty"`
	AntiDump            bool     `json:"anti_dump,omitempty"`
	HardFailOnDetection bool     `json:"hard_fail_on_detection,omitempty"`
	TargetPlatform      string   `json:"target_platform,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	AuthScheme          string   `json:"auth_scheme,omitempty"`
	AuthKeyEnv          string   `json:"auth_key_env,omitempty"`
	AuthDigest          string   `json:"auth_digest,omitempty"`
	AuthStatus          string   `json:"auth_status,omitempty"`
	OverlayRequired     bool     `json:"overlay_required,omitempty"`
	SealVersion         string   `json:"seal_version,omitempty"`
	GuardOrigin         string   `json:"guard_origin,omitempty"`
	PatchedByProtect    bool     `json:"patched_by_protect,omitempty"`
	PeriodicChecks      bool     `json:"periodic_checks,omitempty"`
	SealedSections      []string `json:"sealed_sections,omitempty"`
	SealedPayloadSize   int64    `json:"sealed_payload_size,omitempty"`
	SealedSectionCount  int      `json:"sealed_section_count,omitempty"`
	SealedImportCount   int      `json:"sealed_import_count,omitempty"`
	SealedMachine       string   `json:"sealed_machine,omitempty"`
	SealedHeaderSHA256  string   `json:"sealed_header_sha256,omitempty"`
	SealedSectionSHA256 string   `json:"sealed_section_table_sha256,omitempty"`
	SealedImportSHA256  string   `json:"sealed_import_table_sha256,omitempty"`
	SealedTextSHA256    string   `json:"sealed_text_sha256,omitempty"`
	SealedRDataSHA256   string   `json:"sealed_rdata_sha256,omitempty"`
	SealedEntryPoint    uint32   `json:"sealed_entry_point,omitempty"`
	MetadataConsistent  bool     `json:"metadata_consistent,omitempty"`
}

type OperationReport struct {
	Command             string                   `json:"command"`
	File                string                   `json:"file,omitempty"`
	Output              string                   `json:"output,omitempty"`
	Format              string                   `json:"format,omitempty"`
	Protected           bool                     `json:"protected"`
	Profile             string                   `json:"profile,omitempty"`
	AppliedProtections  []string                 `json:"applied_protections,omitempty"`
	Passes              []PassResult             `json:"passes,omitempty"`
	Warnings            []string                 `json:"warnings,omitempty"`
	UnsupportedRequests []string                 `json:"unsupported_requests,omitempty"`
	StringObfuscation   *StringObfuscationReport `json:"string_obfuscation,omitempty"`
	Enterprise          *EnterpriseReport        `json:"enterprise,omitempty"`
}

type InspectReport struct {
	File                string                   `json:"file"`
	Format              string                   `json:"format"`
	Protected           bool                     `json:"protected"`
	Machine             string                   `json:"machine,omitempty"`
	EntryPoint          uint32                   `json:"entry_point,omitempty"`
	Sections            []SectionSummary         `json:"sections,omitempty"`
	Imports             []string                 `json:"imports,omitempty"`
	Manifest            any                      `json:"manifest,omitempty"`
	AppliedProtections  []string                 `json:"applied_protections,omitempty"`
	Warnings            []string                 `json:"warnings,omitempty"`
	UnsupportedRequests []string                 `json:"unsupported_requests,omitempty"`
	StringObfuscation   *StringObfuscationReport `json:"string_obfuscation,omitempty"`
	Enterprise          *EnterpriseReport        `json:"enterprise,omitempty"`
}

type VerifyReport struct {
	File       string            `json:"file"`
	Format     string            `json:"format"`
	Protected  bool              `json:"protected"`
	Valid      bool              `json:"valid"`
	Issues     []string          `json:"issues,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
	Enterprise *EnterpriseReport `json:"enterprise,omitempty"`
}

type CLIError struct {
	Code int
	Err  error
}

func (e *CLIError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *CLIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func WrapCLI(code int, err error) error {
	if err == nil {
		return nil
	}
	var cliErr *CLIError
	if errors.As(err, &cliErr) {
		return err
	}
	return &CLIError{Code: code, Err: err}
}

func ExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}
	var cliErr *CLIError
	if errors.As(err, &cliErr) && cliErr.Code != 0 {
		return cliErr.Code
	}
	return ExitProtectFailure
}

func NormalizeProfile(profile string) (string, error) {
	switch profile {
	case "", ProfileMax:
		return ProfileMax, nil
	case ProfileCompat, ProfileBalanced, ProfileEnterprise:
		return profile, nil
	default:
		return "", &CLIError{Code: ExitUsage, Err: errors.New("profile must be one of compat, balanced, max, or enterprise")}
	}
}

func NormalizeStringObfuscation(mode string) (string, error) {
	switch mode {
	case "", StringObfuscationTargeted:
		return StringObfuscationTargeted, nil
	case StringObfuscationOff:
		return StringObfuscationOff, nil
	default:
		return "", &CLIError{Code: ExitUsage, Err: errors.New("string_obfuscation must be one of off or targeted")}
	}
}

func NormalizeSecretPolicy(policy string) (string, error) {
	switch policy {
	case "", SecretPolicyOnlyListed:
		return SecretPolicyOnlyListed, nil
	default:
		return "", &CLIError{Code: ExitUsage, Err: errors.New("secret_policy must be only_listed")}
	}
}
