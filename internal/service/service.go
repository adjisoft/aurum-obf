package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/adjisoft/aurum-obf/internal/config"
	"github.com/adjisoft/aurum-obf/internal/core"
	"github.com/adjisoft/aurum-obf/internal/engine"
	"github.com/adjisoft/aurum-obf/internal/manifest"
	"github.com/adjisoft/aurum-obf/internal/obfuscate"
	"github.com/adjisoft/aurum-obf/internal/passes"
)

const (
	enterpriseAuthVerified      = "verified"
	enterpriseAuthMissingSecret = "missing_secret"
	enterpriseAuthMismatch      = "mismatch"
	enterpriseAuthNotApplicable = "not_applicable"
)

type commandOutputKey struct{}

type CommandOutput struct {
	Stdout io.Writer
	Stderr io.Writer
}

func WithCommandOutput(ctx context.Context, output CommandOutput) context.Context {
	return context.WithValue(ctx, commandOutputKey{}, output)
}

func Build(ctx context.Context, req core.BuildRequest, toolVersion string) (*core.OperationReport, error) {
	cfg, err := config.LoadOptional(req.ConfigPath)
	if err != nil {
		return nil, core.WrapCLI(core.ExitUsage, err)
	}
	profile, err := cfg.EffectiveProfile(req.Profile)
	if err != nil {
		return nil, err
	}
	obfuscationMode, err := cfg.EffectiveStringObfuscation()
	if err != nil {
		return nil, err
	}
	if _, err := cfg.EffectiveSecretPolicy(); err != nil {
		return nil, err
	}
	enterpriseSettings, authKey, err := requireEnterpriseProtection(profile, cfg)
	if err != nil {
		return nil, err
	}

	if _, err := resolveBuildInput(req); err != nil {
		return nil, err
	}

	outputPath := req.OutputPath
	if outputPath == "" {
		outputPath = defaultBuildOutput(req.Target, req.SourceFile)
	}

	goBinary := req.GoBinary
	if goBinary == "" {
		goBinary = "go"
	}

	workDir := req.WorkDir
	if workDir == "" {
		workDir = "."
	}
	workspace, err := obfuscate.PrepareWorkspace(ctx, workDir, req.Target, req.SourceFile, obfuscate.Settings{
		Mode:             obfuscationMode,
		SensitiveStrings: cfg.SensitiveStrings,
		AutoProtectURLs:  cfg.AutoProtectURLs,
		SecretPolicy:     cfg.SecretPolicy,
		GoBinary:         goBinary,
		Enterprise: obfuscate.EnterpriseSettings{
			Enabled:             enterpriseSettings.Enabled,
			RuntimeAntiDebug:    enterpriseSettings.RuntimeAntiDebug,
			RuntimeIntegrity:    enterpriseSettings.RuntimeIntegrity,
			AntiDump:            enterpriseSettings.AntiDump,
			HardFailOnDetection: enterpriseSettings.HardFailOnDetection,
			TargetPlatform:      cfg.TargetPlatform,
		},
	})
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}
	if workspace.TempRoot != "" {
		defer os.RemoveAll(workspace.TempRoot)
	}
	if workspace.Enterprise != nil {
		applyEnterpriseMetadataDefaults(workspace.Enterprise, enterpriseSettings, false)
	}

	buildTempDir, err := os.MkdirTemp("", "aurum-obf-build-*")
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("create build temp directory: %w", err))
	}
	defer os.RemoveAll(buildTempDir)

	rawOutput := filepath.Join(buildTempDir, filepath.Base(outputPath))
	if err := runGoBuild(ctx, goBinary, workspace.TempWorkDir, rawOutput, workspace.BuildInputs); err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}

	if workspace.Enterprise != nil && workspace.Enterprise.Enabled {
		seal, err := inspectEnterpriseSeal(rawOutput)
		if err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		if err := obfuscate.SealEnterpriseWorkspace(workspace, seal); err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("seal enterprise workspace: %w", err))
		}
		if err := runGoBuild(ctx, goBinary, workspace.TempWorkDir, rawOutput, workspace.BuildInputs); err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		payload, err := os.ReadFile(rawOutput)
		if err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("read rebuilt enterprise payload: %w", err))
		}
		peInfo, err := engine.InspectPEBytes(payload)
		if err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		finalSeal, err := inspectEnterpriseSeal(rawOutput)
		if err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		applyEnterpriseSeal(workspace.Enterprise, finalSeal)
		if err := validateEnterpriseSeal(workspace.Enterprise, payload, peInfo); err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		workspace.Enterprise.MetadataConsistent = true
	}

	if workspace.StringObfuscation != nil && workspace.StringObfuscation.RewrittenLiterals > 0 {
		if err := verifyPlaintextAbsence(rawOutput, workspace.VerifyLiterals); err != nil {
			return nil, core.WrapCLI(core.ExitProtectFailure, err)
		}
		workspace.StringObfuscation.Verified = true
	}

	protectReport, err := Protect(ctx, core.ProtectRequest{
		InputPath:         rawOutput,
		OutputPath:        outputPath,
		ConfigPath:        req.ConfigPath,
		Profile:           profile,
		InPlace:           true,
		StringObfuscation: workspace.StringObfuscation,
		Enterprise:        workspace.Enterprise,
	}, toolVersion)
	if err != nil {
		return nil, err
	}

	protectReport.Command = "build"
	protectReport.Output = outputPath
	protectReport.StringObfuscation = workspace.StringObfuscation
	protectReport.Enterprise = workspace.Enterprise
	if protectReport.Enterprise != nil && len(authKey) > 0 {
		protectReport.Enterprise.AuthStatus = enterpriseAuthVerified
	}
	return protectReport, nil
}

func Protect(_ context.Context, req core.ProtectRequest, toolVersion string) (*core.OperationReport, error) {
	cfg, err := config.LoadOptional(req.ConfigPath)
	if err != nil {
		return nil, core.WrapCLI(core.ExitUsage, err)
	}
	profile, err := cfg.EffectiveProfile(req.Profile)
	if err != nil {
		return nil, err
	}
	enterpriseSettings, authKey, err := requireEnterpriseProtection(profile, cfg)
	if err != nil {
		return nil, err
	}

	if req.InputPath == "" {
		return nil, core.WrapCLI(core.ExitUsage, fmt.Errorf("protect requires an input executable"))
	}

	outputPath := req.OutputPath
	if outputPath == "" {
		outputPath = req.InputPath
	}

	data, err := os.ReadFile(req.InputPath)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("read input: %w", err))
	}

	extracted, err := manifest.Extract(data)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("read Aurum manifest: %w", err))
	}

	peInfo, err := engine.InspectPEBytes(extracted.Payload)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}

	enterpriseReport := cloneEnterpriseReport(req.Enterprise)
	if enterpriseReport == nil {
		enterpriseReport = cloneEnterpriseReport(extracted.Metadata.Enterprise)
	}
	if profile == core.ProfileEnterprise {
		if enterpriseReport == nil || !enterpriseReport.Enabled {
			return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("enterprise protect requires a build-produced or already-enterprise-protected binary; PE section injection is not available in this build"))
		}
		applyEnterpriseMetadataDefaults(enterpriseReport, enterpriseSettings, !req.InPlace)
		if !enterpriseReport.Injected {
			return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("enterprise protect requires existing runtime guard metadata"))
		}
	}

	manifestData := manifest.Metadata{
		ToolVersion:       toolVersion,
		CreatedAt:         time.Now().UTC().Format(time.RFC3339),
		Profile:           profile,
		TargetPlatform:    cfg.TargetPlatform,
		Machine:           peInfo.Machine,
		SectionCount:      peInfo.NumberOfSections,
		ImportCount:       len(peInfo.Imports),
		Config:            cfg.Summary(profile),
		StringObfuscation: req.StringObfuscation,
		Enterprise:        enterpriseReport,
	}

	mode := "protect"
	if req.InPlace {
		mode = "build"
	}

	passCtx := &passes.Context{
		Mode:     mode,
		Config:   cfg,
		Profile:  profile,
		PEInfo:   peInfo,
		Manifest: &manifestData,
	}
	passResults := passes.NewDefaultRegistry().Execute(passCtx)
	manifestData.Passes = passResults

	protectedBytes, stampedManifest, err := manifest.Attach(extracted.Payload, manifestData, manifest.AttachOptions{AuthKey: authKey})
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}
	if stampedManifest.Enterprise != nil && stampedManifest.Enterprise.Enabled && len(authKey) > 0 {
		stampedManifest.Enterprise.AuthStatus = enterpriseAuthVerified
	}

	if err := writeBinary(outputPath, protectedBytes); err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}

	warnings := append([]string{}, stampedManifest.Warnings...)
	if extracted.Found {
		warnings = append(warnings, "existing Aurum overlay was replaced with a fresh manifest")
	}

	return &core.OperationReport{
		Command:             "protect",
		File:                req.InputPath,
		Output:              outputPath,
		Format:              peInfo.Format,
		Protected:           true,
		Profile:             profile,
		AppliedProtections:  dedupe(stampedManifest.AppliedProtections),
		Passes:              passResults,
		Warnings:            dedupe(warnings),
		UnsupportedRequests: dedupe(stampedManifest.UnsupportedRequests),
		StringObfuscation:   stampedManifest.StringObfuscation,
		Enterprise:          stampedManifest.Enterprise,
	}, nil
}

func Inspect(path string) (*core.InspectReport, error) {
	if path == "" {
		return nil, core.WrapCLI(core.ExitUsage, fmt.Errorf("inspect requires an input executable"))
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, fmt.Errorf("read input: %w", err))
	}

	extracted, err := manifest.Extract(data)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}

	peInfo, err := engine.InspectPEBytes(extracted.Payload)
	if err != nil {
		return nil, core.WrapCLI(core.ExitProtectFailure, err)
	}

	report := &core.InspectReport{
		File:       path,
		Format:     peInfo.Format,
		Protected:  extracted.Found,
		Machine:    peInfo.Machine,
		EntryPoint: peInfo.EntryPoint,
		Sections:   peInfo.Sections,
		Imports:    peInfo.Imports,
	}

	if extracted.Found {
		report.Manifest = extracted.Metadata
		report.AppliedProtections = dedupe(extracted.Metadata.AppliedProtections)
		report.Warnings = dedupe(extracted.Metadata.Warnings)
		report.UnsupportedRequests = dedupe(extracted.Metadata.UnsupportedRequests)
		report.StringObfuscation = extracted.Metadata.StringObfuscation
		report.Enterprise = cloneEnterpriseReport(extracted.Metadata.Enterprise)
		if report.Enterprise != nil && report.Enterprise.Enabled {
			report.Enterprise.AuthStatus = inspectEnterpriseAuthStatus(extracted.Metadata)
		}
	}
	return report, nil
}

func Verify(path string) (*core.VerifyReport, error) {
	if path == "" {
		return nil, core.WrapCLI(core.ExitUsage, fmt.Errorf("verify requires an input executable"))
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, core.WrapCLI(core.ExitVerifyFailure, fmt.Errorf("read input: %w", err))
	}

	extracted, err := manifest.Extract(data)
	if err != nil {
		return nil, core.WrapCLI(core.ExitVerifyFailure, err)
	}

	report := &core.VerifyReport{
		File:       path,
		Format:     "unknown",
		Protected:  extracted.Found,
		Valid:      true,
		Enterprise: cloneEnterpriseReport(extracted.Metadata.Enterprise),
	}

	peInfo, err := engine.InspectPEBytes(extracted.Payload)
	if err != nil {
		report.Valid = false
		report.Issues = append(report.Issues, err.Error())
		return report, core.WrapCLI(core.ExitVerifyFailure, errors.New(strings.Join(report.Issues, "; ")))
	}

	report.Format = peInfo.Format
	if !extracted.Found {
		report.Valid = false
		report.Issues = append(report.Issues, "Aurum manifest not found")
		return report, core.WrapCLI(core.ExitVerifyFailure, errors.New(strings.Join(report.Issues, "; ")))
	}

	if extracted.Metadata.PayloadSHA256 != hash(extracted.Payload) {
		report.Valid = false
		report.Issues = append(report.Issues, "payload SHA-256 in manifest does not match the executable payload")
	}
	if extracted.Metadata.PayloadSize != int64(len(extracted.Payload)) {
		report.Valid = false
		report.Issues = append(report.Issues, "payload size in manifest does not match the executable payload")
	}
	if extracted.Metadata.SectionCount != peInfo.NumberOfSections {
		report.Valid = false
		report.Issues = append(report.Issues, "section count changed after protection")
	}
	if extracted.Metadata.ImportCount != len(peInfo.Imports) {
		report.Valid = false
		report.Issues = append(report.Issues, "import count changed after protection")
	}
	if extracted.Metadata.Machine != "" && extracted.Metadata.Machine != peInfo.Machine {
		report.Valid = false
		report.Issues = append(report.Issues, "machine type changed after protection")
	}
	if report.Enterprise != nil && report.Enterprise.Enabled {
		report.Enterprise.AuthStatus = inspectEnterpriseAuthStatus(extracted.Metadata)
		if report.Enterprise.AuthStatus == enterpriseAuthMissingSecret {
			report.Valid = false
			report.Issues = append(report.Issues, fmt.Sprintf("enterprise manifest secret %q is not available", report.Enterprise.AuthKeyEnv))
		}
		if report.Enterprise.AuthStatus == enterpriseAuthMismatch {
			report.Valid = false
			report.Issues = append(report.Issues, "enterprise manifest HMAC does not match the executable metadata")
		}
		if report.Enterprise.OverlayRequired && !extracted.Found {
			report.Valid = false
			report.Issues = append(report.Issues, "enterprise artifact requires the Aurum overlay")
		}
	}
	if err := validateEnterpriseRuntimeMetadata(extracted.Metadata.Enterprise, extracted.Payload, peInfo); err != nil {
		report.Valid = false
		report.Issues = append(report.Issues, err.Error())
	}

	report.Warnings = append(report.Warnings, extracted.Metadata.Warnings...)
	report.Warnings = append(report.Warnings, extracted.Metadata.UnsupportedRequests...)
	report.Warnings = dedupe(report.Warnings)
	if !report.Valid {
		return report, core.WrapCLI(core.ExitVerifyFailure, errors.New(strings.Join(report.Issues, "; ")))
	}
	return report, nil
}

func FormatJSON(v any) (string, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func resolveBuildInput(req core.BuildRequest) (string, error) {
	sourceFile := strings.TrimSpace(req.SourceFile)
	target := strings.TrimSpace(req.Target)

	if sourceFile != "" {
		if target != "" && target != "." {
			return "", core.WrapCLI(core.ExitUsage, fmt.Errorf("build accepts either a package target or --file, not both"))
		}
		return sourceFile, nil
	}
	if target == "" {
		return ".", nil
	}
	return target, nil
}

func defaultBuildOutput(target, sourceFile string) string {
	base := "aurum-output"
	if sourceFile != "" {
		base = filepath.Base(sourceFile)
		if filepath.Ext(base) == ".go" {
			base = strings.TrimSuffix(base, filepath.Ext(base))
		}
	} else if target != "" && target != "." {
		base = filepath.Base(target)
	}
	if filepath.Ext(base) != ".exe" {
		base += ".exe"
	}
	return base
}

func writeBinary(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "aurum-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp output: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp output: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp output: %w", err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("replace existing output: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("finalize output: %w", err)
	}
	return nil
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifyPlaintextAbsence(path string, literals []string) error {
	if len(literals) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read build output for verification: %w", err)
	}
	for _, literal := range literals {
		if literal == "" {
			continue
		}
		if bytes.Contains(data, []byte(literal)) {
			return fmt.Errorf("plaintext literal %q is still present in the build output", literal)
		}
	}
	return nil
}

func runGoBuild(ctx context.Context, goBinary, workDir, outputPath string, buildInputs []string) error {
	args := []string{
		"build",
		"-trimpath",
		"-ldflags",
		"-s -w -buildid=",
		"-o",
		outputPath,
	}
	args = append(args, buildInputs...)
	cmd := exec.CommandContext(ctx, goBinary, args...)
	cmd.Dir = workDir

	stdoutWriter := io.Writer(os.Stdout)
	stderrWriter := io.Writer(os.Stderr)
	if output, ok := ctx.Value(commandOutputKey{}).(CommandOutput); ok {
		if output.Stdout != nil {
			stdoutWriter = output.Stdout
		}
		if output.Stderr != nil {
			stderrWriter = output.Stderr
		}
	}

	var stdoutBuf bytes.Buffer
	var stderrBuf bytes.Buffer
	cmd.Stdout = io.MultiWriter(stdoutWriter, &stdoutBuf)
	cmd.Stderr = io.MultiWriter(stderrWriter, &stderrBuf)
	if err := cmd.Run(); err != nil {
		combined := strings.TrimSpace(stdoutBuf.String() + "\n" + stderrBuf.String())
		if combined != "" {
			return fmt.Errorf("go build failed: %w\n%s", err, combined)
		}
		return fmt.Errorf("go build failed: %w", err)
	}
	return nil
}

func inspectEnterpriseSeal(path string) (obfuscate.EnterpriseSeal, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return obfuscate.EnterpriseSeal{}, fmt.Errorf("read enterprise payload: %w", err)
	}
	peInfo, err := engine.InspectPEBytes(data)
	if err != nil {
		return obfuscate.EnterpriseSeal{}, err
	}
	seal, err := engine.BuildIntegritySeal(data)
	if err != nil {
		return obfuscate.EnterpriseSeal{}, err
	}
	return obfuscate.EnterpriseSeal{
		PayloadSize:    int64(len(data)),
		SectionCount:   peInfo.NumberOfSections,
		ImportCount:    len(peInfo.Imports),
		Machine:        peInfo.Machine,
		HeaderSHA256:   seal.HeaderSHA256,
		SectionSHA256:  seal.SectionTableSHA256,
		ImportSHA256:   seal.ImportTableSHA256,
		TextSHA256:     seal.TextSHA256,
		RDataSHA256:    seal.RDataSHA256,
		EntryPoint:     seal.EntryPoint,
		SealedSections: append([]string{}, seal.SealedSections...),
	}, nil
}

func validateEnterpriseRuntimeMetadata(report *core.EnterpriseReport, payload []byte, peInfo engine.PEInfo) error {
	if err := validateEnterpriseSeal(report, payload, peInfo); err != nil {
		return err
	}
	if report == nil || !report.Enabled {
		return nil
	}
	if !report.MetadataConsistent {
		return fmt.Errorf("enterprise runtime metadata was not sealed consistently")
	}
	return nil
}

func validateEnterpriseSeal(report *core.EnterpriseReport, payload []byte, peInfo engine.PEInfo) error {
	if report == nil || !report.Enabled {
		return nil
	}
	if !report.Injected {
		return fmt.Errorf("enterprise runtime guard metadata is present but not marked as injected")
	}
	if report.SealedPayloadSize == 0 {
		return fmt.Errorf("enterprise runtime integrity metadata is missing the sealed payload size")
	}
	if report.SealedPayloadSize != int64(len(payload)) {
		return fmt.Errorf("enterprise sealed payload size does not match the executable payload")
	}
	if report.SealedSectionCount != 0 && report.SealedSectionCount != peInfo.NumberOfSections {
		return fmt.Errorf("enterprise sealed section count does not match the executable payload")
	}
	if report.SealedImportCount != 0 && report.SealedImportCount != len(peInfo.Imports) {
		return fmt.Errorf("enterprise sealed import count does not match the executable payload")
	}
	if report.SealedMachine != "" && report.SealedMachine != peInfo.Machine {
		return fmt.Errorf("enterprise sealed machine does not match the executable payload")
	}
	seal, err := engine.BuildIntegritySeal(payload)
	if err != nil {
		return err
	}
	if report.SealedHeaderSHA256 != "" && report.SealedHeaderSHA256 != seal.HeaderSHA256 {
		return fmt.Errorf("enterprise sealed PE headers do not match the executable payload")
	}
	if report.SealedSectionSHA256 != "" && report.SealedSectionSHA256 != seal.SectionTableSHA256 {
		return fmt.Errorf("enterprise sealed section table does not match the executable payload")
	}
	if report.SealedImportSHA256 != "" && report.SealedImportSHA256 != seal.ImportTableSHA256 {
		return fmt.Errorf("enterprise sealed import table does not match the executable payload")
	}
	if report.SealedEntryPoint != 0 && report.SealedEntryPoint != seal.EntryPoint {
		return fmt.Errorf("enterprise sealed entrypoint does not match the executable payload")
	}
	if report.SealedTextSHA256 != "" && report.SealedTextSHA256 != seal.TextSHA256 {
		return fmt.Errorf("enterprise sealed .text section does not match the executable payload")
	}
	if report.SealedRDataSHA256 != "" && report.SealedRDataSHA256 != seal.RDataSHA256 {
		return fmt.Errorf("enterprise sealed .rdata section does not match the executable payload")
	}
	if len(report.SealedSections) > 0 && !equalSortedStrings(report.SealedSections, seal.SealedSections) {
		return fmt.Errorf("enterprise sealed section inventory does not match the executable payload")
	}
	return nil
}

func requireEnterpriseProtection(profile string, cfg config.Config) (config.EnterpriseSettings, []byte, error) {
	settings := cfg.EffectiveEnterpriseSettings(profile)
	if profile != core.ProfileEnterprise {
		return settings, nil, nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.TargetPlatform), "windows/amd64") {
		return settings, nil, core.WrapCLI(core.ExitUsage, fmt.Errorf("enterprise profile only supports target_platform windows/amd64 in this build"))
	}
	envName := strings.TrimSpace(settings.ManifestSecretEnv)
	if envName == "" {
		envName = config.DefaultManifestSecretEnv
		settings.ManifestSecretEnv = envName
	}
	secret := os.Getenv(envName)
	if secret == "" {
		return settings, nil, core.WrapCLI(core.ExitUsage, fmt.Errorf("enterprise profile requires %s to be set", envName))
	}
	return settings, []byte(secret), nil
}

func applyEnterpriseMetadataDefaults(report *core.EnterpriseReport, settings config.EnterpriseSettings, patched bool) {
	if report == nil {
		return
	}
	report.Enabled = true
	report.AuthScheme = "hmac-sha256"
	report.AuthKeyEnv = settings.ManifestSecretEnv
	report.OverlayRequired = true
	report.SealVersion = "enterprise-seal/v2"
	report.TargetPlatform = "windows/amd64"
	if patched {
		report.PatchedByProtect = true
		if report.GuardOrigin == "" {
			report.GuardOrigin = "protected_guard"
		}
	} else if report.GuardOrigin == "" {
		report.GuardOrigin = "built_guard"
	}
}

func applyEnterpriseSeal(report *core.EnterpriseReport, seal obfuscate.EnterpriseSeal) {
	if report == nil {
		return
	}
	report.SealedPayloadSize = seal.PayloadSize
	report.SealedSectionCount = seal.SectionCount
	report.SealedImportCount = seal.ImportCount
	report.SealedMachine = seal.Machine
	report.SealedHeaderSHA256 = seal.HeaderSHA256
	report.SealedSectionSHA256 = seal.SectionSHA256
	report.SealedImportSHA256 = seal.ImportSHA256
	report.SealedTextSHA256 = seal.TextSHA256
	report.SealedRDataSHA256 = seal.RDataSHA256
	report.SealedEntryPoint = seal.EntryPoint
	report.SealedSections = append([]string{}, seal.SealedSections...)
}
func cloneEnterpriseReport(report *core.EnterpriseReport) *core.EnterpriseReport {
	if report == nil {
		return nil
	}
	clone := *report
	if report.Capabilities != nil {
		clone.Capabilities = append([]string{}, report.Capabilities...)
	}
	if report.SealedSections != nil {
		clone.SealedSections = append([]string{}, report.SealedSections...)
	}
	return &clone
}

func inspectEnterpriseAuthStatus(metadata manifest.Metadata) string {
	report := metadata.Enterprise
	if report == nil || !report.Enabled || report.AuthScheme == "" {
		return enterpriseAuthNotApplicable
	}
	envName := strings.TrimSpace(report.AuthKeyEnv)
	if envName == "" {
		return enterpriseAuthMissingSecret
	}
	secret := os.Getenv(envName)
	if secret == "" {
		return enterpriseAuthMissingSecret
	}
	digest, err := manifest.ComputeAuthDigest(metadata, []byte(secret))
	if err != nil {
		return enterpriseAuthMismatch
	}
	if digest != report.AuthDigest {
		return enterpriseAuthMismatch
	}
	return enterpriseAuthVerified
}

func equalSortedStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	lcopy := append([]string{}, left...)
	rcopy := append([]string{}, right...)
	sort.Strings(lcopy)
	sort.Strings(rcopy)
	for i := range lcopy {
		if lcopy[i] != rcopy[i] {
			return false
		}
	}
	return true
}
