package config

import (
	"testing"

	"github.com/adjisoft/aurum-obf/internal/core"
)

func TestParseMinimalYAML(t *testing.T) {
	raw := []byte(`
target_platform: windows/amd64
profile: enterprise
anti_debug: true
integrity: true
import_hiding: false
section_randomization: true
string_obfuscation: targeted
auto_protect_urls: true
secret_policy: only_listed
manifest_secret_env: AURUM_TEST_SECRET
runtime_anti_debug: true
runtime_integrity: true
anti_dump: true
hard_fail_on_detection: true
sensitive_packages:
  - internal/licensing
sensitive_strings:
  - API_KEY
`)

	cfg, err := parse(raw, Default())
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	if cfg.TargetPlatform != "windows/amd64" {
		t.Fatalf("target platform mismatch: %q", cfg.TargetPlatform)
	}
	if cfg.Profile != core.ProfileEnterprise {
		t.Fatalf("profile mismatch: %q", cfg.Profile)
	}
	if !cfg.AntiDebug {
		t.Fatal("expected anti_debug true")
	}
	if !cfg.SectionRandomization {
		t.Fatal("expected section_randomization true")
	}
	if cfg.StringObfuscation != core.StringObfuscationTargeted {
		t.Fatalf("string obfuscation mismatch: %q", cfg.StringObfuscation)
	}
	if !cfg.AutoProtectURLs {
		t.Fatal("expected auto_protect_urls true")
	}
	if cfg.SecretPolicy != core.SecretPolicyOnlyListed {
		t.Fatalf("secret policy mismatch: %q", cfg.SecretPolicy)
	}
	if cfg.ManifestSecretEnv != "AURUM_TEST_SECRET" {
		t.Fatalf("manifest secret env mismatch: %q", cfg.ManifestSecretEnv)
	}
	if len(cfg.SensitivePackages) != 1 || cfg.SensitivePackages[0] != "internal/licensing" {
		t.Fatalf("unexpected sensitive packages: %#v", cfg.SensitivePackages)
	}
	if len(cfg.SensitiveStrings) != 1 || cfg.SensitiveStrings[0] != "API_KEY" {
		t.Fatalf("unexpected sensitive strings: %#v", cfg.SensitiveStrings)
	}
	enterprise := cfg.EffectiveEnterpriseSettings(core.ProfileEnterprise)
	if !enterprise.Enabled || !enterprise.RuntimeAntiDebug || !enterprise.RuntimeIntegrity || !enterprise.AntiDump || !enterprise.HardFailOnDetection {
		t.Fatalf("unexpected enterprise settings: %#v", enterprise)
	}
	if enterprise.ManifestSecretEnv != "AURUM_TEST_SECRET" {
		t.Fatalf("unexpected enterprise manifest env: %q", enterprise.ManifestSecretEnv)
	}
}

func TestEnterpriseSettingsAreOptIn(t *testing.T) {
	cfg := Default()
	settings := cfg.EffectiveEnterpriseSettings(core.ProfileMax)
	if settings.Enabled {
		t.Fatal("expected enterprise settings to stay disabled outside the enterprise profile")
	}
	if settings.RuntimeAntiDebug || settings.RuntimeIntegrity || settings.AntiDump || settings.HardFailOnDetection {
		t.Fatalf("unexpected runtime hardening outside enterprise profile: %#v", settings)
	}
}

func TestEnterpriseSettingsDefaultManifestSecretEnv(t *testing.T) {
	cfg := Default()
	settings := cfg.EffectiveEnterpriseSettings(core.ProfileEnterprise)
	if settings.ManifestSecretEnv != DefaultManifestSecretEnv {
		t.Fatalf("unexpected default manifest secret env: %q", settings.ManifestSecretEnv)
	}
}
