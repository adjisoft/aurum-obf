package passes

import (
	"fmt"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/config"
	"github.com/adjisoft/aurum-obf/internal/core"
	"github.com/adjisoft/aurum-obf/internal/engine"
	"github.com/adjisoft/aurum-obf/internal/manifest"
)

type Context struct {
	Mode     string
	Config   config.Config
	Profile  string
	PEInfo   engine.PEInfo
	Manifest *manifest.Metadata
}

type ProtectionPass interface {
	Name() string
	Plan(*Context) core.PassResult
	Apply(*Context) core.PassResult
	Validate(*Context) core.PassResult
}

type Registry struct {
	passes []ProtectionPass
}

func NewDefaultRegistry() Registry {
	return Registry{
		passes: []ProtectionPass{
			PolicyPass{},
			BuildHardeningPass{},
			StringObfuscationPass{},
			RuntimeAntiDebugPass{},
			RuntimeIntegrityPass{},
			ManifestStampPass{},
		},
	}
}

func (r Registry) Execute(ctx *Context) []core.PassResult {
	var results []core.PassResult
	for _, pass := range r.passes {
		results = append(results, pass.Plan(ctx))
		results = append(results, pass.Apply(ctx))
		results = append(results, pass.Validate(ctx))
	}
	return results
}

type PolicyPass struct{}

func (PolicyPass) Name() string { return "policy_audit" }

func (PolicyPass) Plan(_ *Context) core.PassResult {
	return core.PassResult{Name: "policy_audit", Stage: "plan", Status: "applied", Detail: "audit requested protections against the safe Aurum feature set"}
}

func (PolicyPass) Apply(ctx *Context) core.PassResult {
	warnings := ctx.Config.Warnings()
	unsupported := ctx.Config.UnsupportedRequests()
	ctx.Manifest.Warnings = append(ctx.Manifest.Warnings, warnings...)
	ctx.Manifest.UnsupportedRequests = append(ctx.Manifest.UnsupportedRequests, unsupported...)

	detail := "requested profile is compatible with the implemented defensive protection set"
	if len(unsupported) > 0 {
		detail = strings.Join(unsupported, "; ")
	}
	return core.PassResult{Name: "policy_audit", Stage: "apply", Status: statusFor(unsupported), Detail: detail}
}

func (PolicyPass) Validate(ctx *Context) core.PassResult {
	return core.PassResult{Name: "policy_audit", Stage: "validate", Status: "applied", Detail: fmt.Sprintf("manifest holds %d warning(s)", len(ctx.Manifest.Warnings))}
}

type BuildHardeningPass struct{}

func (BuildHardeningPass) Name() string { return "build_hardening" }

func (BuildHardeningPass) Plan(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || !ctx.Config.BuildHardening {
		return core.PassResult{Name: "build_hardening", Stage: "plan", Status: "skipped", Detail: "build hardening only applies when using the build command"}
	}
	return core.PassResult{Name: "build_hardening", Stage: "plan", Status: "applied", Detail: "prepare trimpath and linker stripping during go build"}
}

func (BuildHardeningPass) Apply(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || !ctx.Config.BuildHardening {
		return core.PassResult{Name: "build_hardening", Stage: "apply", Status: "skipped", Detail: "binary was not produced through aurum-obf build in this step"}
	}
	ctx.Manifest.AppliedProtections = append(ctx.Manifest.AppliedProtections, "build_hardening")
	return core.PassResult{Name: "build_hardening", Stage: "apply", Status: "applied", Detail: "trimpath, symbol stripping, and deterministic build-id removal were requested"}
}

func (BuildHardeningPass) Validate(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || !ctx.Config.BuildHardening {
		return core.PassResult{Name: "build_hardening", Stage: "validate", Status: "skipped", Detail: "no build hardening state to validate"}
	}
	return core.PassResult{Name: "build_hardening", Stage: "validate", Status: "applied", Detail: "build hardening recorded in the Aurum manifest"}
}

type StringObfuscationPass struct{}

func (StringObfuscationPass) Name() string { return "string_obfuscation" }

func (StringObfuscationPass) Plan(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.StringObfuscation == nil || ctx.Manifest.StringObfuscation.RewrittenLiterals == 0 {
		return core.PassResult{Name: "string_obfuscation", Stage: "plan", Status: "skipped", Detail: "no targeted string obfuscation was applied during build"}
	}
	return core.PassResult{Name: "string_obfuscation", Stage: "plan", Status: "applied", Detail: "record targeted URL and listed-secret obfuscation in the Aurum manifest"}
}

func (StringObfuscationPass) Apply(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.StringObfuscation == nil || ctx.Manifest.StringObfuscation.RewrittenLiterals == 0 {
		return core.PassResult{Name: "string_obfuscation", Stage: "apply", Status: "skipped", Detail: "binary was built without targeted string obfuscation"}
	}
	ctx.Manifest.AppliedProtections = append(ctx.Manifest.AppliedProtections, "string_obfuscation")
	summary := ctx.Manifest.StringObfuscation
	return core.PassResult{Name: "string_obfuscation", Stage: "apply", Status: "applied", Detail: fmt.Sprintf("rewrote %d literal(s): %d URL and %d listed secret", summary.RewrittenLiterals, summary.URLProtected, summary.SecretProtected)}
}

func (StringObfuscationPass) Validate(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.StringObfuscation == nil || ctx.Manifest.StringObfuscation.RewrittenLiterals == 0 {
		return core.PassResult{Name: "string_obfuscation", Stage: "validate", Status: "skipped", Detail: "no string obfuscation metadata to validate"}
	}
	if !ctx.Manifest.StringObfuscation.Verified {
		return core.PassResult{Name: "string_obfuscation", Stage: "validate", Status: "warning", Detail: "string obfuscation ran but plaintext verification was not recorded"}
	}
	return core.PassResult{Name: "string_obfuscation", Stage: "validate", Status: "applied", Detail: "rewritten literals were verified absent from the build output"}
}

type RuntimeAntiDebugPass struct{}

func (RuntimeAntiDebugPass) Name() string { return "runtime_anti_debug" }

func (RuntimeAntiDebugPass) Plan(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeAntiDebug {
		return core.PassResult{Name: "runtime_anti_debug", Stage: "plan", Status: "skipped", Detail: "enterprise runtime anti-debugging is not enabled"}
	}
	return core.PassResult{Name: "runtime_anti_debug", Stage: "plan", Status: "applied", Detail: "inject runtime debugger detection and hard-fail response into the build workspace"}
}

func (RuntimeAntiDebugPass) Apply(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeAntiDebug {
		return core.PassResult{Name: "runtime_anti_debug", Stage: "apply", Status: "skipped", Detail: "binary was built without enterprise runtime anti-debugging"}
	}
	ctx.Manifest.AppliedProtections = append(ctx.Manifest.AppliedProtections, "runtime_anti_debug")
	detail := "runtime anti-debug checks were injected"
	if ctx.Manifest.Enterprise.HardFailOnDetection {
		detail = "runtime anti-debug checks were injected with hard termination on detection"
	}
	return core.PassResult{Name: "runtime_anti_debug", Stage: "apply", Status: "applied", Detail: detail}
}

func (RuntimeAntiDebugPass) Validate(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeAntiDebug {
		return core.PassResult{Name: "runtime_anti_debug", Stage: "validate", Status: "skipped", Detail: "no enterprise anti-debug metadata to validate"}
	}
	if !ctx.Manifest.Enterprise.Injected {
		return core.PassResult{Name: "runtime_anti_debug", Stage: "validate", Status: "warning", Detail: "enterprise runtime anti-debugging was requested but the guard was not marked as injected"}
	}
	return core.PassResult{Name: "runtime_anti_debug", Stage: "validate", Status: "applied", Detail: fmt.Sprintf("enterprise anti-debug capability recorded for %s", ctx.Manifest.Enterprise.TargetPlatform)}
}

type RuntimeIntegrityPass struct{}

func (RuntimeIntegrityPass) Name() string { return "runtime_integrity" }

func (RuntimeIntegrityPass) Plan(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeIntegrity {
		return core.PassResult{Name: "runtime_integrity", Stage: "plan", Status: "skipped", Detail: "enterprise runtime integrity sealing is not enabled"}
	}
	return core.PassResult{Name: "runtime_integrity", Stage: "plan", Status: "applied", Detail: "seal runtime self-check metadata into the generated enterprise guard"}
}

func (RuntimeIntegrityPass) Apply(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeIntegrity {
		return core.PassResult{Name: "runtime_integrity", Stage: "apply", Status: "skipped", Detail: "binary was built without enterprise runtime integrity checks"}
	}
	ctx.Manifest.AppliedProtections = append(ctx.Manifest.AppliedProtections, "runtime_integrity")
	return core.PassResult{Name: "runtime_integrity", Stage: "apply", Status: "applied", Detail: fmt.Sprintf("sealed payload=%d sections=%d imports=%d machine=%s", ctx.Manifest.Enterprise.SealedPayloadSize, ctx.Manifest.Enterprise.SealedSectionCount, ctx.Manifest.Enterprise.SealedImportCount, ctx.Manifest.Enterprise.SealedMachine)}
}

func (RuntimeIntegrityPass) Validate(ctx *Context) core.PassResult {
	if ctx.Mode != "build" || ctx.Manifest.Enterprise == nil || !ctx.Manifest.Enterprise.Enabled || !ctx.Manifest.Enterprise.RuntimeIntegrity {
		return core.PassResult{Name: "runtime_integrity", Stage: "validate", Status: "skipped", Detail: "no enterprise integrity metadata to validate"}
	}
	if !ctx.Manifest.Enterprise.Injected {
		return core.PassResult{Name: "runtime_integrity", Stage: "validate", Status: "warning", Detail: "enterprise runtime integrity was requested but the runtime guard was not marked as injected"}
	}
	if !ctx.Manifest.Enterprise.MetadataConsistent {
		return core.PassResult{Name: "runtime_integrity", Stage: "validate", Status: "warning", Detail: "enterprise runtime metadata exists but sealing consistency was not recorded"}
	}
	return core.PassResult{Name: "runtime_integrity", Stage: "validate", Status: "applied", Detail: "runtime self-check metadata matches the sealed executable payload"}
}

type ManifestStampPass struct{}

func (ManifestStampPass) Name() string { return "manifest_stamp" }

func (ManifestStampPass) Plan(ctx *Context) core.PassResult {
	if !ctx.Config.ManifestStamp {
		return core.PassResult{Name: "manifest_stamp", Stage: "plan", Status: "skipped", Detail: "manifest stamping disabled in config"}
	}
	return core.PassResult{Name: "manifest_stamp", Stage: "plan", Status: "applied", Detail: "append Aurum metadata overlay after the PE payload"}
}

func (ManifestStampPass) Apply(ctx *Context) core.PassResult {
	if !ctx.Config.ManifestStamp {
		return core.PassResult{Name: "manifest_stamp", Stage: "apply", Status: "skipped", Detail: "manifest stamping disabled in config"}
	}
	ctx.Manifest.AppliedProtections = append(ctx.Manifest.AppliedProtections, "manifest_stamp", "pe_audit")
	return core.PassResult{Name: "manifest_stamp", Stage: "apply", Status: "applied", Detail: fmt.Sprintf("recorded %d sections and %d imports", ctx.PEInfo.NumberOfSections, len(ctx.PEInfo.Imports))}
}

func (ManifestStampPass) Validate(ctx *Context) core.PassResult {
	if !ctx.Config.ManifestStamp {
		return core.PassResult{Name: "manifest_stamp", Stage: "validate", Status: "skipped", Detail: "no manifest overlay to validate"}
	}
	if ctx.Manifest.PayloadSHA256 == "" {
		return core.PassResult{Name: "manifest_stamp", Stage: "validate", Status: "warning", Detail: "payload hash will be filled during overlay attachment"}
	}
	return core.PassResult{Name: "manifest_stamp", Stage: "validate", Status: "applied", Detail: "manifest metadata is internally complete"}
}

func statusFor(items []string) string {
	if len(items) == 0 {
		return "applied"
	}
	return "warning"
}
