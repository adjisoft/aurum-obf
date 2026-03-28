package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
)

const (
	DefaultPath              = "aurum.yaml"
	DefaultManifestSecretEnv = "AURUM_MANIFEST_HMAC"
)

type Config struct {
	TargetPlatform       string
	Profile              string
	SensitivePackages    []string
	SensitiveStrings     []string
	AntiDebug            bool
	Integrity            bool
	ImportHiding         bool
	SectionRandomization bool
	BuildHardening       bool
	ManifestStamp        bool
	StringObfuscation    string
	AutoProtectURLs      bool
	SecretPolicy         string
	ManifestSecretEnv    string
	RuntimeAntiDebug     *bool
	RuntimeIntegrity     *bool
	AntiDump             *bool
	HardFailOnDetection  *bool
}

type EnterpriseSettings struct {
	Enabled             bool
	RuntimeAntiDebug    bool
	RuntimeIntegrity    bool
	AntiDump            bool
	HardFailOnDetection bool
	ManifestSecretEnv   string
}

func Default() Config {
	return Config{
		TargetPlatform:    "windows/amd64",
		Profile:           core.ProfileMax,
		Integrity:         true,
		BuildHardening:    true,
		ManifestStamp:     true,
		StringObfuscation: core.StringObfuscationTargeted,
		AutoProtectURLs:   true,
		SecretPolicy:      core.SecretPolicyOnlyListed,
	}
}

func LoadOptional(path string) (Config, error) {
	cfg := Default()
	resolved := path
	if resolved == "" {
		resolved = DefaultPath
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		if path == "" && errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("load config: %w", err)
	}
	return parse(data, cfg)
}

func (c Config) EffectiveProfile(override string) (string, error) {
	if override != "" {
		return core.NormalizeProfile(strings.TrimSpace(override))
	}
	return core.NormalizeProfile(strings.TrimSpace(c.Profile))
}

func (c Config) EffectiveStringObfuscation() (string, error) {
	return core.NormalizeStringObfuscation(strings.TrimSpace(c.StringObfuscation))
}

func (c Config) EffectiveSecretPolicy() (string, error) {
	return core.NormalizeSecretPolicy(strings.TrimSpace(c.SecretPolicy))
}

func (c Config) EffectiveEnterpriseSettings(profile string) EnterpriseSettings {
	settings := EnterpriseSettings{}
	if profile == core.ProfileEnterprise {
		settings.Enabled = true
		settings.RuntimeAntiDebug = true
		settings.RuntimeIntegrity = true
		settings.AntiDump = true
		settings.HardFailOnDetection = true
		settings.ManifestSecretEnv = DefaultManifestSecretEnv
	}
	if c.RuntimeAntiDebug != nil {
		settings.RuntimeAntiDebug = *c.RuntimeAntiDebug
	}
	if c.RuntimeIntegrity != nil {
		settings.RuntimeIntegrity = *c.RuntimeIntegrity
	}
	if c.AntiDump != nil {
		settings.AntiDump = *c.AntiDump
	}
	if c.HardFailOnDetection != nil {
		settings.HardFailOnDetection = *c.HardFailOnDetection
	}
	if env := strings.TrimSpace(c.ManifestSecretEnv); env != "" {
		settings.ManifestSecretEnv = env
	}
	if settings.RuntimeAntiDebug || settings.RuntimeIntegrity || settings.AntiDump || settings.HardFailOnDetection || settings.ManifestSecretEnv != "" {
		settings.Enabled = profile == core.ProfileEnterprise
	}
	if settings.Enabled && strings.TrimSpace(settings.ManifestSecretEnv) == "" {
		settings.ManifestSecretEnv = DefaultManifestSecretEnv
	}
	return settings
}

func (c Config) Summary(profile string) core.ConfigSummary {
	enterprise := c.EffectiveEnterpriseSettings(profile)
	return core.ConfigSummary{
		TargetPlatform:       c.TargetPlatform,
		Profile:              profile,
		SensitivePackages:    len(c.SensitivePackages),
		SensitiveStrings:     len(c.SensitiveStrings),
		AntiDebug:            c.AntiDebug,
		Integrity:            c.Integrity,
		ImportHiding:         c.ImportHiding,
		SectionRandomization: c.SectionRandomization,
		StringObfuscation:    c.StringObfuscation,
		AutoProtectURLs:      c.AutoProtectURLs,
		SecretPolicy:         c.SecretPolicy,
		RuntimeAntiDebug:     enterprise.RuntimeAntiDebug,
		RuntimeIntegrity:     enterprise.RuntimeIntegrity,
		AntiDump:             enterprise.AntiDump,
		HardFailOnDetection:  enterprise.HardFailOnDetection,
		ManifestSecretEnv:    enterprise.ManifestSecretEnv,
	}
}

func (c Config) UnsupportedRequests() []string {
	var out []string
	if c.AntiDebug {
		out = append(out, "anti_debug requested but intentionally not implemented in this build for safety and compatibility")
	}
	if c.ImportHiding {
		out = append(out, "import_hiding requested but intentionally not implemented in this build")
	}
	if c.SectionRandomization {
		out = append(out, "section_randomization requested but intentionally not implemented in this build")
	}
	return out
}

func (c Config) Warnings() []string {
	var out []string
	if len(c.SensitivePackages) > 0 {
		out = append(out, "sensitive package inventory is counted for reporting only")
	}
	return out
}

func parse(data []byte, cfg Config) (Config, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var listKey string

	for scanner.Scan() {
		line := stripComment(strings.TrimSpace(scanner.Text()))
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "- ") {
			if listKey == "" {
				return Config{}, fmt.Errorf("invalid list item without a list key: %q", line)
			}
			item := cleanupScalar(strings.TrimSpace(strings.TrimPrefix(line, "- ")))
			switch listKey {
			case "sensitive_packages":
				cfg.SensitivePackages = append(cfg.SensitivePackages, item)
			case "sensitive_strings":
				cfg.SensitiveStrings = append(cfg.SensitiveStrings, item)
			default:
				return Config{}, fmt.Errorf("unsupported list key %q", listKey)
			}
			continue
		}

		listKey = ""
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return Config{}, fmt.Errorf("invalid config line %q", line)
		}
		key := strings.TrimSpace(parts[0])
		value := cleanupScalar(strings.TrimSpace(parts[1]))

		if value == "" {
			switch key {
			case "sensitive_packages", "sensitive_strings":
				listKey = key
				continue
			}
		}

		switch key {
		case "target_platform":
			if value != "" {
				cfg.TargetPlatform = value
			}
		case "profile":
			if value != "" {
				cfg.Profile = value
			}
		case "anti_debug":
			cfg.AntiDebug = parseBool(value)
		case "integrity":
			cfg.Integrity = parseBool(value)
		case "import_hiding":
			cfg.ImportHiding = parseBool(value)
		case "section_randomization":
			cfg.SectionRandomization = parseBool(value)
		case "build_hardening":
			cfg.BuildHardening = parseBool(value)
		case "manifest_stamp":
			cfg.ManifestStamp = parseBool(value)
		case "string_obfuscation":
			if value != "" {
				cfg.StringObfuscation = value
			}
		case "auto_protect_urls":
			cfg.AutoProtectURLs = parseBool(value)
		case "secret_policy":
			if value != "" {
				cfg.SecretPolicy = value
			}
		case "manifest_secret_env":
			cfg.ManifestSecretEnv = value
		case "runtime_anti_debug":
			cfg.RuntimeAntiDebug = boolPtr(parseBool(value))
		case "runtime_integrity":
			cfg.RuntimeIntegrity = boolPtr(parseBool(value))
		case "anti_dump":
			cfg.AntiDump = boolPtr(parseBool(value))
		case "hard_fail_on_detection":
			cfg.HardFailOnDetection = boolPtr(parseBool(value))
		default:
			return Config{}, fmt.Errorf("unsupported config key %q", key)
		}
	}

	if err := scanner.Err(); err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if _, err := cfg.EffectiveStringObfuscation(); err != nil {
		return Config{}, err
	}
	if _, err := cfg.EffectiveSecretPolicy(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func stripComment(in string) string {
	if in == "" {
		return ""
	}
	var b strings.Builder
	inQuote := false
	for _, r := range in {
		switch r {
		case '"':
			inQuote = !inQuote
			b.WriteRune(r)
		case '#':
			if !inQuote {
				return strings.TrimSpace(b.String())
			}
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func cleanupScalar(in string) string {
	in = strings.TrimSpace(in)
	in = strings.Trim(in, `"'`)
	return strings.TrimSpace(in)
}

func parseBool(in string) bool {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "true", "yes", "1", "on":
		return true
	default:
		return false
	}
}

func boolPtr(v bool) *bool {
	return &v
}
