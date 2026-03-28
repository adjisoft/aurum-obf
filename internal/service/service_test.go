package service

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/adjisoft/aurum-obf/internal/config"
	"github.com/adjisoft/aurum-obf/internal/core"
)

func TestProtectInspectVerifyRoundTrip(t *testing.T) {
	fixture := filepath.Clean(filepath.Join("..", "..", "aurum-obf.exe"))
	data, err := os.ReadFile(fixture)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("fixture aurum-obf.exe is not present in the repository root")
		}
		t.Fatalf("read fixture exe: %v", err)
	}

	workdir := t.TempDir()
	target := filepath.Join(workdir, "fixture.exe")
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatalf("copy fixture exe: %v", err)
	}

	report, err := Protect(context.Background(), core.ProtectRequest{InputPath: target, InPlace: true}, "test")
	if err != nil {
		t.Fatalf("protect: %v", err)
	}
	if report.Output != target {
		t.Fatalf("unexpected output path: %s", report.Output)
	}
	if !report.Protected {
		t.Fatal("expected protected output")
	}

	inspectReport, err := Inspect(target)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !inspectReport.Protected {
		t.Fatal("expected protected inspect result")
	}

	verifyReport, err := Verify(target)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !verifyReport.Valid {
		t.Fatalf("expected verify to succeed: %#v", verifyReport)
	}
}

func TestBuildObfuscatesConfiguredStringsAndURLs(t *testing.T) {
	workdir := t.TempDir()
	goMod := "module example.com/fixture\n\ngo 1.25.0\n"
	source := `package main

import "fmt"

const apiKey = "API_KEY"

func main() {
	fmt.Println("https://example.com/v1/users")
	fmt.Println(apiKey)
}
`
	configRaw := `string_obfuscation: targeted
auto_protect_urls: true
secret_policy: only_listed
sensitive_strings:
  - API_KEY
`
	if err := os.WriteFile(filepath.Join(workdir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	configPath := filepath.Join(workdir, "aurum.yaml")
	if err := os.WriteFile(configPath, []byte(configRaw), 0o644); err != nil {
		t.Fatalf("write aurum.yaml: %v", err)
	}

	outputPath := filepath.Join(workdir, "fixture.exe")
	report, err := Build(context.Background(), core.BuildRequest{
		OutputPath: outputPath,
		Target:     ".",
		WorkDir:    workdir,
		ConfigPath: configPath,
		GoBinary:   "go",
	}, "test")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if report.StringObfuscation == nil {
		t.Fatal("expected string obfuscation report")
	}
	if !report.StringObfuscation.Verified {
		t.Fatal("expected string obfuscation verification to succeed")
	}
	if report.StringObfuscation.URLProtected != 1 {
		t.Fatalf("unexpected URL count: %d", report.StringObfuscation.URLProtected)
	}
	if report.StringObfuscation.SecretProtected != 1 {
		t.Fatalf("unexpected secret count: %d", report.StringObfuscation.SecretProtected)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if bytes.Contains(data, []byte("https://example.com/v1/users")) {
		t.Fatal("expected URL plaintext to be absent from binary output")
	}
	if bytes.Contains(data, []byte("API_KEY")) {
		t.Fatal("expected secret plaintext to be absent from binary output")
	}

	inspectReport, err := Inspect(outputPath)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if inspectReport.StringObfuscation == nil || !inspectReport.StringObfuscation.Verified {
		t.Fatal("expected inspect report to expose verified string obfuscation metadata")
	}

	verifyReport, err := Verify(outputPath)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !verifyReport.Valid {
		t.Fatalf("expected verify to succeed: %#v", verifyReport)
	}
}

func TestBuildSingleFileIncludesGeneratedHelper(t *testing.T) {
	workdir := t.TempDir()
	goMod := "module example.com/fixture\n\ngo 1.25.0\n"
	source := `package main

import "fmt"

func main() {
	fmt.Println("https://example.com/file-build")
}
`
	configRaw := `string_obfuscation: targeted
auto_protect_urls: true
secret_policy: only_listed
`
	if err := os.WriteFile(filepath.Join(workdir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(workdir, "tests"), 0o755); err != nil {
		t.Fatalf("mkdir tests: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "tests", "main.go"), []byte(source), 0o644); err != nil {
		t.Fatalf("write tests/main.go: %v", err)
	}
	configPath := filepath.Join(workdir, "aurum.yaml")
	if err := os.WriteFile(configPath, []byte(configRaw), 0o644); err != nil {
		t.Fatalf("write aurum.yaml: %v", err)
	}

	outputPath := filepath.Join(workdir, "single.exe")
	report, err := Build(context.Background(), core.BuildRequest{
		OutputPath: outputPath,
		SourceFile: filepath.Join("tests", "main.go"),
		WorkDir:    workdir,
		ConfigPath: configPath,
		GoBinary:   "go",
	}, "test")
	if err != nil {
		t.Fatalf("build single file: %v", err)
	}
	if report.StringObfuscation == nil || !report.StringObfuscation.Verified {
		t.Fatal("expected verified string obfuscation for single-file build")
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if bytes.Contains(data, []byte("https://example.com/file-build")) {
		t.Fatal("expected single-file build URL plaintext to be absent from binary output")
	}
}

func TestBuildEnterpriseInjectsRuntimeGuard(t *testing.T) {
	t.Setenv(config.DefaultManifestSecretEnv, "secret-build")

	workdir := t.TempDir()
	goMod := "module example.com/enterprisefixture\n\ngo 1.25.0\n"
	source := `package main

import "fmt"

func main() {
	fmt.Println("enterprise fixture")
}
`
	configRaw := `profile: enterprise
string_obfuscation: targeted
auto_protect_urls: true
secret_policy: only_listed
runtime_anti_debug: true
runtime_integrity: true
anti_dump: true
hard_fail_on_detection: true
`
	if err := os.WriteFile(filepath.Join(workdir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	configPath := filepath.Join(workdir, "aurum.yaml")
	if err := os.WriteFile(configPath, []byte(configRaw), 0o644); err != nil {
		t.Fatalf("write aurum.yaml: %v", err)
	}

	outputPath := filepath.Join(workdir, "enterprise.exe")
	report, err := Build(context.Background(), core.BuildRequest{
		OutputPath: outputPath,
		Target:     ".",
		WorkDir:    workdir,
		ConfigPath: configPath,
		Profile:    core.ProfileEnterprise,
		GoBinary:   "go",
	}, "test")
	if err != nil {
		t.Fatalf("build enterprise: %v", err)
	}
	if report.Enterprise == nil || !report.Enterprise.Enabled {
		t.Fatal("expected enterprise metadata on build report")
	}
	if !report.Enterprise.Injected || !report.Enterprise.RuntimeAntiDebug || !report.Enterprise.RuntimeIntegrity {
		t.Fatalf("unexpected enterprise report: %#v", report.Enterprise)
	}
	if !report.Enterprise.HardFailOnDetection || !report.Enterprise.MetadataConsistent {
		t.Fatalf("expected hard-fail sealed enterprise metadata: %#v", report.Enterprise)
	}
	if report.Enterprise.SealedPayloadSize == 0 || report.Enterprise.SealedSectionCount == 0 || report.Enterprise.SealedHeaderSHA256 == "" {
		t.Fatalf("expected sealed enterprise metadata: %#v", report.Enterprise)
	}
	if report.Enterprise.AuthStatus != enterpriseAuthVerified {
		t.Fatalf("expected verified enterprise auth status: %#v", report.Enterprise)
	}
	if report.Enterprise.AuthKeyEnv != config.DefaultManifestSecretEnv {
		t.Fatalf("unexpected auth env: %#v", report.Enterprise)
	}

	inspectReport, err := Inspect(outputPath)
	if err != nil {
		t.Fatalf("inspect enterprise: %v", err)
	}
	if inspectReport.Enterprise == nil || !inspectReport.Enterprise.Enabled || !inspectReport.Enterprise.MetadataConsistent {
		t.Fatalf("expected inspect to expose enterprise metadata: %#v", inspectReport.Enterprise)
	}
	if inspectReport.Enterprise.AuthStatus != enterpriseAuthVerified {
		t.Fatalf("expected verified inspect auth status: %#v", inspectReport.Enterprise)
	}

	verifyReport, err := Verify(outputPath)
	if err != nil {
		t.Fatalf("verify enterprise: %v", err)
	}
	if !verifyReport.Valid {
		t.Fatalf("expected enterprise verify to succeed: %#v", verifyReport)
	}
}

func TestInspectEnterpriseMarksMissingSecret(t *testing.T) {
	outputPath := buildEnterpriseFixture(t, "secret-inspect")
	os.Unsetenv(config.DefaultManifestSecretEnv)

	report, err := Inspect(outputPath)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if report.Enterprise == nil || report.Enterprise.AuthStatus != enterpriseAuthMissingSecret {
		t.Fatalf("expected missing_secret auth status: %#v", report.Enterprise)
	}
}

func TestVerifyEnterpriseFailsWithoutSecret(t *testing.T) {
	outputPath := buildEnterpriseFixture(t, "secret-verify")
	os.Unsetenv(config.DefaultManifestSecretEnv)

	report, err := Verify(outputPath)
	if err == nil {
		t.Fatal("expected verify to fail without enterprise manifest secret")
	}
	if report == nil || report.Valid {
		t.Fatalf("expected invalid verify report: %#v", report)
	}
	if report.Enterprise == nil || report.Enterprise.AuthStatus != enterpriseAuthMissingSecret {
		t.Fatalf("expected missing_secret auth status: %#v", report.Enterprise)
	}
}

func TestBuildEnterpriseRejectsNonWindowsTarget(t *testing.T) {
	t.Setenv(config.DefaultManifestSecretEnv, "secret-target")

	workdir := t.TempDir()
	goMod := "module example.com/fixture\n\ngo 1.25.0\n"
	source := `package main
func main() {}
`
	configRaw := `profile: enterprise
target_platform: linux/amd64
`
	if err := os.WriteFile(filepath.Join(workdir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	configPath := filepath.Join(workdir, "aurum.yaml")
	if err := os.WriteFile(configPath, []byte(configRaw), 0o644); err != nil {
		t.Fatalf("write aurum.yaml: %v", err)
	}

	_, err := Build(context.Background(), core.BuildRequest{
		OutputPath: filepath.Join(workdir, "enterprise.exe"),
		Target:     ".",
		WorkDir:    workdir,
		ConfigPath: configPath,
		Profile:    core.ProfileEnterprise,
		GoBinary:   "go",
	}, "test")
	if err == nil {
		t.Fatal("expected enterprise build to reject non-windows target")
	}
	if core.ExitCode(err) != core.ExitUsage {
		t.Fatalf("unexpected exit code: %d", core.ExitCode(err))
	}
}

func TestBuildSmokeOptIn(t *testing.T) {
	if os.Getenv("AURUM_RUN_BUILD_TEST") != "1" {
		t.Skip("set AURUM_RUN_BUILD_TEST=1 to run the build smoke test")
	}

	workdir := filepath.Clean(filepath.Join("..", ".."))
	outputPath := filepath.Join(t.TempDir(), "rebuilt.exe")
	report, err := Build(context.Background(), core.BuildRequest{
		OutputPath: outputPath,
		Target:     ".",
		WorkDir:    workdir,
		GoBinary:   "go",
	}, "test")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !report.Protected {
		t.Fatal("expected protected build output")
	}
}

func TestBuildRejectsTargetAndFileTogether(t *testing.T) {
	_, err := Build(context.Background(), core.BuildRequest{
		Target:     "./cmd/app",
		SourceFile: "main.go",
	}, "test")
	if err == nil {
		t.Fatal("expected build validation error")
	}
	if core.ExitCode(err) != core.ExitUsage {
		t.Fatalf("unexpected exit code: %d", core.ExitCode(err))
	}
}

func TestDefaultBuildOutputForSourceFile(t *testing.T) {
	got := defaultBuildOutput("", filepath.Join("cmd", "tool", "main.go"))
	if got != "main.exe" {
		t.Fatalf("unexpected output: %s", got)
	}
}

func buildEnterpriseFixture(t *testing.T, secret string) string {
	t.Helper()
	t.Setenv(config.DefaultManifestSecretEnv, secret)

	workdir := t.TempDir()
	goMod := "module example.com/fixture\n\ngo 1.25.0\n"
	source := `package main

import "fmt"

func main() {
	fmt.Println("enterprise")
}
`
	configRaw := `profile: enterprise
`
	if err := os.WriteFile(filepath.Join(workdir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workdir, "main.go"), []byte(source), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	configPath := filepath.Join(workdir, "aurum.yaml")
	if err := os.WriteFile(configPath, []byte(configRaw), 0o644); err != nil {
		t.Fatalf("write aurum.yaml: %v", err)
	}
	outputPath := filepath.Join(workdir, "enterprise.exe")
	if _, err := Build(context.Background(), core.BuildRequest{
		OutputPath: outputPath,
		Target:     ".",
		WorkDir:    workdir,
		ConfigPath: configPath,
		Profile:    core.ProfileEnterprise,
		GoBinary:   "go",
	}, "test"); err != nil {
		t.Fatalf("build enterprise fixture: %v", err)
	}
	return outputPath
}
