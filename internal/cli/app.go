package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
	"github.com/adjisoft/aurum-obf/internal/goobf"
	"github.com/adjisoft/aurum-obf/internal/service"
)

type App struct {
	Version string
	runTUI  func(args []string, stdout, stderr io.Writer, version string) int
}

func (a App) Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootHelp(stdout)
		return core.ExitUsage
	}

	switch args[0] {
	case "build":
		return a.runBuild(args[1:], stdout, stderr)
	case "b":
		return a.runBuild(args[1:], stdout, stderr)
	case "protect":
		return a.runProtect(args[1:], stdout, stderr)
	case "inspect":
		return a.runInspect(args[1:], stdout, stderr)
	case "verify":
		return a.runVerify(args[1:], stdout, stderr)
	case "obfuscate-src":
		return a.runObfuscateSrc(args[1:], stdout, stderr)
	case "obf-src":
		return a.runObfuscateSrc(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, a.Version)
		return core.ExitSuccess
	case "-h", "--help", "help":
		printRootHelp(stdout)
		return core.ExitSuccess
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootHelp(stderr)
		return core.ExitUsage
	}
}

func (a App) runBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)

	output := fs.String("o", "", "output executable path")
	configPath := fs.String("config", "", "path to aurum.yaml")
	profile := fs.String("profile", "", "protection profile: compat|balanced|max|enterprise")
	goBinary := fs.String("go", "go", "go binary to use")
	workDir := fs.String("workdir", "", "working directory for go build")
	sourceFile := fs.String("file", "", "path to a single Go source file to build")

	if err := fs.Parse(normalizeArgs(args, map[string]bool{
		"-o":        true,
		"-config":   true,
		"--config":  true,
		"-profile":  true,
		"--profile": true,
		"-go":       true,
		"--go":      true,
		"-workdir":  true,
		"--workdir": true,
		"-file":     true,
		"--file":    true,
	})); err != nil {
		return core.ExitUsage
	}

	if fs.NArg() > 0 && *sourceFile != "" {
		fmt.Fprintln(stderr, "build accepts either a package target or --file, not both")
		return core.ExitUsage
	}

	target := "."
	if *sourceFile != "" {
		target = ""
	} else if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	report, err := service.Build(context.Background(), core.BuildRequest{
		OutputPath: *output,
		Target:     target,
		SourceFile: *sourceFile,
		WorkDir:    *workDir,
		ConfigPath: *configPath,
		Profile:    *profile,
		GoBinary:   *goBinary,
	}, a.Version)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitCode(err)
	}
	printOperation(stdout, report)
	return core.ExitSuccess
}

func (a App) runProtect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	output := fs.String("out", "", "output executable path, default overwrites input")
	configPath := fs.String("config", "", "path to aurum.yaml")
	profile := fs.String("profile", "", "protection profile: compat|balanced|max|enterprise")

	if err := fs.Parse(normalizeArgs(args, map[string]bool{
		"-out":      true,
		"--out":     true,
		"-config":   true,
		"--config":  true,
		"-profile":  true,
		"--profile": true,
	})); err != nil {
		return core.ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "protect requires an input executable")
		return core.ExitUsage
	}

	input := fs.Arg(0)
	report, err := service.Protect(context.Background(), core.ProtectRequest{
		InputPath:  input,
		OutputPath: *output,
		ConfigPath: *configPath,
		Profile:    *profile,
		InPlace:    *output == "",
	}, a.Version)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitCode(err)
	}
	printOperation(stdout, report)
	return core.ExitSuccess
}

func (a App) runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "print JSON output")

	if err := fs.Parse(normalizeArgs(args, map[string]bool{})); err != nil {
		return core.ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "inspect requires an input executable")
		return core.ExitUsage
	}

	report, err := service.Inspect(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitCode(err)
	}
	if *jsonOut {
		out, jsonErr := service.FormatJSON(report)
		if jsonErr != nil {
			fmt.Fprintln(stderr, jsonErr)
			return core.ExitProtectFailure
		}
		fmt.Fprintln(stdout, out)
		return core.ExitSuccess
	}
	printInspect(stdout, report)
	return core.ExitSuccess
}

func (a App) runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "print JSON output")

	if err := fs.Parse(normalizeArgs(args, map[string]bool{})); err != nil {
		return core.ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "verify requires an input executable")
		return core.ExitUsage
	}

	report, err := service.Verify(fs.Arg(0))
	if *jsonOut {
		out, jsonErr := service.FormatJSON(report)
		if jsonErr != nil {
			fmt.Fprintln(stderr, jsonErr)
			return core.ExitVerifyFailure
		}
		fmt.Fprintln(stdout, out)
		if err != nil {
			return core.ExitCode(err)
		}
		return core.ExitSuccess
	}

	printVerify(stdout, report)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitCode(err)
	}
	return core.ExitSuccess
}

func normalizeArgs(args []string, valueFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	positionals := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		flags = append(flags, arg)
		if strings.Contains(arg, "=") {
			continue
		}
		if valueFlags[arg] && i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	return append(flags, positionals...)
}

func printRootHelp(w io.Writer) {
	const (
		reset  = "\033[0m"
		gold   = "\033[33;1m" 
		red    = "\033[31;1m" 
		cyan   = "\033[36;1m"
		white  = "\033[37;1m"
		green  = "\033[32;1m"
		magenta = "\033[35;1m"
	)

	fmt.Fprintln(w, gold+"▄████▄ ██  ██ █████▄  ██  ██ ██▄  ▄██   ▄████▄ █████▄ ██████ "+reset)
	fmt.Fprintln(w, gold+"██▄▄██ ██  ██ ██▄▄██▄ ██  ██ ██ ▀▀ ██   ██  ██ ██▄▄██ ██▄▄   "+reset)
	fmt.Fprintln(w, gold+"██  ██ ▀████▀ ██   ██ ▀████▀ ██    ██   ▀████▀ ██▄▄█▀ ██"+reset)
	fmt.Fprintln(w, cyan+"            [ Advanced Go Binaries Obfuscator ]"+reset)
	fmt.Fprintln(w, "")

	fmt.Fprintln(w, gold+"Aurum-OBF"+reset+" is a "+cyan+"Windows-first Go binary hardening CLI."+reset)
	fmt.Fprintln(w, "")

	fmt.Fprintln(w, magenta+"Usage:"+reset)
	fmt.Fprintln(w, "  "+green+"aurum-obf build"+reset+"          -o "+cyan+"app.exe"+reset+" ./cmd/app")
	fmt.Fprintln(w, "  "+green+"aurum-obf build"+reset+"          --file "+cyan+".\\cmd\\tool\\main.go"+reset+" -o "+cyan+"tool.exe"+reset)
	fmt.Fprintln(w, "  "+green+"aurum-obf protect"+reset+"        "+cyan+"app.exe"+reset+" --profile "+red+"enterprise"+reset)
	fmt.Fprintln(w, "  "+green+"aurum-obf inspect"+reset+"        "+cyan+"app.exe"+reset+" --json")
	fmt.Fprintln(w, "  "+green+"aurum-obf verify"+reset+"         "+cyan+"app.exe"+reset)
	fmt.Fprintln(w, "  "+green+"aurum-obf obfuscate-src"+reset+"  --level "+red+"basic"+reset+"   --input ./src/ --output ./obf/")
	fmt.Fprintln(w, "  "+green+"aurum-obf obfuscate-src"+reset+"  --level "+red+"stable"+reset+"  --input main.go")
	fmt.Fprintln(w, "  "+green+"aurum-obf obfuscate-src"+reset+"  --level "+red+"advanced"+reset+" --input ./cmd/app/")
	fmt.Fprintln(w, "")

	fmt.Fprintln(w, magenta+"Obfuscation code method (trash features):"+reset)
	fmt.Fprintln(w, "  "+red+"basic"+reset+"    - Identifier renaming, string encoding, constant obfuscation")
	fmt.Fprintln(w, "  "+red+"stable"+reset+"   - Basic + control flow flattening, dead code, opaque predicates")
	fmt.Fprintln(w, "  "+red+"advanced"+reset+" - Stable + virtualization, anti-debug, anti-tamper, API indirection")
}

func (a App) runObfuscateSrc(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("obfuscate-src", flag.ContinueOnError)
	fs.SetOutput(stderr)

	level := fs.String("level", "", "obfuscation level: basic|stable|advanced")
	input := fs.String("input", "", "input .go file or directory containing Go sources")
	output := fs.String("output", "", "output directory (default: overwrite input in-place)")

	if err := fs.Parse(normalizeArgs(args, map[string]bool{
		"-level":   true,
		"--level":  true,
		"-input":   true,
		"--input":  true,
		"-output":  true,
		"--output": true,
	})); err != nil {
		return core.ExitUsage
	}

	if *level == "" {
		fmt.Fprintln(stderr, "obfuscate-src requires --level (basic|stable|advanced)")
		return core.ExitUsage
	}
	if *input == "" {
		fmt.Fprintln(stderr, "obfuscate-src requires --input <file_or_dir>")
		return core.ExitUsage
	}

	lvl, err := goobf.NormalizeLevel(*level)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitUsage
	}

	req := goobf.ObfuscateSrcRequest{Level: lvl, OutputDir: *output}

	// Detect if input is a file or directory
	info, statErr := statPath(*input)
	if statErr != nil {
		fmt.Fprintln(stderr, statErr)
		return core.ExitProtectFailure
	}
	if info {
		req.InputFile = *input
	} else {
		req.InputDir = *input
	}

	report, err := goobf.ObfuscateSrc(req, stdout)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return core.ExitProtectFailure
	}

	_ = report
	fmt.Fprintf(stdout, "level: %s\nfiles: %d\nidentifiers_renamed: %d\nstrings_encoded: %d\n",
		report.Level, report.FilesProcessed, report.IdentRenamed, report.StringsEncoded)
	return core.ExitSuccess
}

// statPath returns (isFile, error).
func statPath(p string) (bool, error) {
	info, err := os.Stat(p)
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", p, err)
	}
	return !info.IsDir(), nil
}

func printOperation(w io.Writer, report *core.OperationReport) {
	fmt.Fprintf(w, "command: %s\n", report.Command)
	fmt.Fprintf(w, "output: %s\n", report.Output)
	fmt.Fprintf(w, "profile: %s\n", report.Profile)
	if report.StringObfuscation != nil {
		fmt.Fprintf(w, "string_obfuscation: mode=%s scanned=%d rewritten=%d urls=%d secrets=%d verified=%t\n", report.StringObfuscation.Mode, report.StringObfuscation.ScannedLiterals, report.StringObfuscation.RewrittenLiterals, report.StringObfuscation.URLProtected, report.StringObfuscation.SecretProtected, report.StringObfuscation.Verified)
	}
	if report.Enterprise != nil && report.Enterprise.Enabled {
		fmt.Fprintf(w, "enterprise: injected=%t anti_debug=%t integrity=%t anti_dump=%t hard_fail=%t consistent=%t auth=%s seal=%s overlay=%t origin=%s capabilities=%s\n", report.Enterprise.Injected, report.Enterprise.RuntimeAntiDebug, report.Enterprise.RuntimeIntegrity, report.Enterprise.AntiDump, report.Enterprise.HardFailOnDetection, report.Enterprise.MetadataConsistent, report.Enterprise.AuthStatus, report.Enterprise.SealVersion, report.Enterprise.OverlayRequired, report.Enterprise.GuardOrigin, formatCapabilities(report.Enterprise.Capabilities))
	}
	if len(report.AppliedProtections) > 0 {
		fmt.Fprintf(w, "protections: %s\n", strings.Join(report.AppliedProtections, ", "))
	}
	if len(report.UnsupportedRequests) > 0 {
		fmt.Fprintf(w, "unsupported: %s\n", strings.Join(report.UnsupportedRequests, " | "))
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintf(w, "warnings: %s\n", strings.Join(report.Warnings, " | "))
	}
}

func printInspect(w io.Writer, report *core.InspectReport) {
	fmt.Fprintf(w, "file: %s\n", report.File)
	fmt.Fprintf(w, "format: %s\n", report.Format)
	fmt.Fprintf(w, "protected: %t\n", report.Protected)
	fmt.Fprintf(w, "machine: %s\n", report.Machine)
	fmt.Fprintf(w, "sections: %d\n", len(report.Sections))
	fmt.Fprintf(w, "imports: %d\n", len(report.Imports))
	if report.StringObfuscation != nil {
		fmt.Fprintf(w, "string_obfuscation: mode=%s scanned=%d rewritten=%d urls=%d secrets=%d verified=%t\n", report.StringObfuscation.Mode, report.StringObfuscation.ScannedLiterals, report.StringObfuscation.RewrittenLiterals, report.StringObfuscation.URLProtected, report.StringObfuscation.SecretProtected, report.StringObfuscation.Verified)
	}
	if report.Enterprise != nil && report.Enterprise.Enabled {
		fmt.Fprintf(w, "enterprise: injected=%t anti_debug=%t integrity=%t anti_dump=%t hard_fail=%t consistent=%t auth=%s seal=%s overlay=%t origin=%s capabilities=%s\n", report.Enterprise.Injected, report.Enterprise.RuntimeAntiDebug, report.Enterprise.RuntimeIntegrity, report.Enterprise.AntiDump, report.Enterprise.HardFailOnDetection, report.Enterprise.MetadataConsistent, report.Enterprise.AuthStatus, report.Enterprise.SealVersion, report.Enterprise.OverlayRequired, report.Enterprise.GuardOrigin, formatCapabilities(report.Enterprise.Capabilities))
	}
	if len(report.AppliedProtections) > 0 {
		fmt.Fprintf(w, "protections: %s\n", strings.Join(report.AppliedProtections, ", "))
	}
	if len(report.UnsupportedRequests) > 0 {
		fmt.Fprintf(w, "unsupported: %s\n", strings.Join(report.UnsupportedRequests, " | "))
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintf(w, "warnings: %s\n", strings.Join(report.Warnings, " | "))
	}
}

func printVerify(w io.Writer, report *core.VerifyReport) {
	fmt.Fprintf(w, "file: %s\n", report.File)
	fmt.Fprintf(w, "format: %s\n", report.Format)
	fmt.Fprintf(w, "protected: %t\n", report.Protected)
	fmt.Fprintf(w, "valid: %t\n", report.Valid)
	if report.Enterprise != nil && report.Enterprise.Enabled {
		fmt.Fprintf(w, "enterprise: auth=%s seal=%s overlay=%t origin=%s\n", report.Enterprise.AuthStatus, report.Enterprise.SealVersion, report.Enterprise.OverlayRequired, report.Enterprise.GuardOrigin)
	}
	if len(report.Issues) > 0 {
		fmt.Fprintf(w, "issues: %s\n", strings.Join(report.Issues, " | "))
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintf(w, "warnings: %s\n", strings.Join(report.Warnings, " | "))
	}
}

func formatCapabilities(capabilities []string) string {
	if len(capabilities) == 0 {
		return "none"
	}
	return strings.Join(capabilities, ",")
}
