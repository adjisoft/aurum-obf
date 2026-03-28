package obfuscate

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
)

type Settings struct {
	Mode             string
	SensitiveStrings []string
	AutoProtectURLs  bool
	SecretPolicy     string
	GoBinary         string
	Enterprise       EnterpriseSettings
}

type Workspace struct {
	TempRoot          string
	TempWorkDir       string
	BuildInputs       []string
	StringObfuscation *core.StringObfuscationReport
	Enterprise        *core.EnterpriseReport
	VerifyLiterals    []string
	targetPackageDir  string
	targetPackageName string
}

func PrepareWorkspace(ctx context.Context, workDir, target, sourceFile string, settings Settings) (*Workspace, error) {
	if settings.Mode == core.StringObfuscationOff && !settings.Enterprise.Enabled {
		return preparePassthroughWorkspace(ctx, workDir, target, sourceFile)
	}

	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workdir: %w", err)
	}
	moduleRoot, err := moduleRoot(ctx, absWorkDir, settings.GoBinary)
	if err != nil {
		return nil, err
	}
	if !isWithin(moduleRoot, absWorkDir) {
		return nil, fmt.Errorf("workdir must be inside the module root for Aurum workspace transforms")
	}

	tempRoot, err := os.MkdirTemp("", "aurum-obf-workspace-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	if err := copyTree(moduleRoot, tempRoot); err != nil {
		os.RemoveAll(tempRoot)
		return nil, err
	}

	relWorkDir, err := filepath.Rel(moduleRoot, absWorkDir)
	if err != nil {
		os.RemoveAll(tempRoot)
		return nil, fmt.Errorf("resolve workdir relative path: %w", err)
	}
	tempWorkDir := tempRoot
	if relWorkDir != "." {
		tempWorkDir = filepath.Join(tempRoot, relWorkDir)
	}

	buildInputs := []string{target}
	queryDir := tempWorkDir
	queryTarget := target
	if strings.TrimSpace(queryTarget) == "" {
		queryTarget = "."
	}
	if sourceFile != "" {
		sourceAbs := sourceFile
		if !filepath.IsAbs(sourceAbs) {
			sourceAbs = filepath.Join(absWorkDir, sourceFile)
		}
		sourceAbs = filepath.Clean(sourceAbs)
		if !isWithin(moduleRoot, sourceAbs) {
			os.RemoveAll(tempRoot)
			return nil, fmt.Errorf("source file must be inside the module root for Aurum transforms")
		}
		relSource, err := filepath.Rel(moduleRoot, sourceAbs)
		if err != nil {
			os.RemoveAll(tempRoot)
			return nil, fmt.Errorf("resolve source file relative path: %w", err)
		}
		tempSourcePath := filepath.Join(tempRoot, relSource)
		buildInputs = []string{tempSourcePath}
		queryDir = filepath.Dir(tempSourcePath)
		queryTarget = "."
	}

	packageDirs, err := firstPartyPackageDirs(ctx, queryDir, queryTarget, settings.GoBinary, tempRoot)
	if err != nil {
		os.RemoveAll(tempRoot)
		return nil, err
	}

	buildKey, err := randomBytes(32)
	if err != nil {
		os.RemoveAll(tempRoot)
		return nil, fmt.Errorf("generate build key: %w", err)
	}

	rewriter := newRewriter(settings, buildKey)
	pkgNames := make(map[string]string)
	for _, dir := range packageDirs {
		result, err := rewriter.rewritePackageDir(dir)
		if err != nil {
			os.RemoveAll(tempRoot)
			return nil, err
		}
		if result.PackageName != "" {
			pkgNames[dir] = result.PackageName
		}
	}

	for dir, pkgName := range pkgNames {
		if rewriter.summary().RewrittenLiterals == 0 {
			break
		}
		helperPath := filepath.Join(dir, helperFileName)
		if err := os.WriteFile(helperPath, []byte(helperSource(pkgName, buildKey)), 0o644); err != nil {
			os.RemoveAll(tempRoot)
			return nil, fmt.Errorf("write generated helper: %w", err)
		}
		if sourceFile != "" && dir == queryDir {
			buildInputs = append(buildInputs, helperPath)
		}
	}

	targetPackageDir, targetPackageName, err := targetPackageInfo(ctx, queryDir, queryTarget, settings.GoBinary)
	if err != nil {
		os.RemoveAll(tempRoot)
		return nil, err
	}

	var enterpriseReport *core.EnterpriseReport
	if settings.Enterprise.Enabled {
		enterpriseReport = newEnterpriseReport(settings.Enterprise)
		files, err := writeEnterpriseFiles(targetPackageDir, targetPackageName, enterpriseReport)
		if err != nil {
			os.RemoveAll(tempRoot)
			return nil, err
		}
		if sourceFile != "" && targetPackageDir == queryDir {
			buildInputs = append(buildInputs, files...)
		}
	}

	buildInputs = normalizeBuildInputs(buildInputs)
	return &Workspace{
		TempRoot:          tempRoot,
		TempWorkDir:       tempWorkDir,
		BuildInputs:       buildInputs,
		StringObfuscation: rewriter.summary(),
		Enterprise:        enterpriseReport,
		VerifyLiterals:    rewriter.verifyLiterals(),
		targetPackageDir:  targetPackageDir,
		targetPackageName: targetPackageName,
	}, nil
}

func SealEnterpriseWorkspace(workspace *Workspace, seal EnterpriseSeal) error {
	if workspace == nil || workspace.Enterprise == nil || !workspace.Enterprise.Enabled {
		return nil
	}
	workspace.Enterprise.SealedPayloadSize = seal.PayloadSize
	workspace.Enterprise.SealedSectionCount = seal.SectionCount
	workspace.Enterprise.SealedImportCount = seal.ImportCount
	workspace.Enterprise.SealedMachine = seal.Machine
	workspace.Enterprise.SealedHeaderSHA256 = seal.HeaderSHA256
	workspace.Enterprise.SealedSectionSHA256 = seal.SectionSHA256
	workspace.Enterprise.SealedImportSHA256 = seal.ImportSHA256
	workspace.Enterprise.SealedTextSHA256 = seal.TextSHA256
	workspace.Enterprise.SealedRDataSHA256 = seal.RDataSHA256
	workspace.Enterprise.SealedEntryPoint = seal.EntryPoint
	workspace.Enterprise.SealedSections = append([]string{}, seal.SealedSections...)
	_, err := writeEnterpriseFiles(workspace.targetPackageDir, workspace.targetPackageName, workspace.Enterprise)
	return err
}

func preparePassthroughWorkspace(_ context.Context, workDir, target, sourceFile string) (*Workspace, error) {
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workdir: %w", err)
	}
	buildInputs := []string{target}
	if sourceFile != "" {
		if filepath.IsAbs(sourceFile) {
			buildInputs = []string{sourceFile}
		} else {
			buildInputs = []string{filepath.Join(absWorkDir, sourceFile)}
		}
	}
	return &Workspace{TempWorkDir: absWorkDir, BuildInputs: normalizeBuildInputs(buildInputs)}, nil
}

func targetPackageInfo(ctx context.Context, workDir, target, goBinary string) (string, string, error) {
	out, err := runGo(ctx, workDir, goBinary, "list", "-f", "{{.Dir}}|{{.Name}}", target)
	if err != nil {
		return "", "", fmt.Errorf("resolve target package: %w", err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("resolve target package: unexpected go list output")
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

func moduleRoot(ctx context.Context, workDir, goBinary string) (string, error) {
	out, err := runGo(ctx, workDir, goBinary, "env", "GOMOD")
	if err != nil {
		return "", fmt.Errorf("resolve module root: %w", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		return "", fmt.Errorf("Aurum workspace transforms require a Go module")
	}
	return filepath.Dir(gomod), nil
}

func firstPartyPackageDirs(ctx context.Context, workDir, target, goBinary, moduleRoot string) ([]string, error) {
	out, err := runGo(ctx, workDir, goBinary, "list", "-deps", "-f", "{{if and .Module .Module.Main}}{{.Dir}}{{end}}", target)
	if err != nil {
		return nil, fmt.Errorf("resolve first-party packages: %w", err)
	}
	seen := map[string]struct{}{}
	var dirs []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !isWithin(moduleRoot, line) {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		dirs = append(dirs, line)
	}
	sort.Strings(dirs)
	return dirs, nil
}

func runGo(ctx context.Context, workDir, goBinary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, goBinary, args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func copyTree(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if shouldSkipCopy(rel, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dstPath := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(path, dstPath, info.Mode())
	})
}

func shouldSkipCopy(rel string, d fs.DirEntry) bool {
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts {
		switch part {
		case ".git", ".gocache":
			return true
		}
	}
	if d.IsDir() {
		return false
	}
	base := filepath.Base(rel)
	if strings.HasSuffix(base, ".exe") || strings.HasSuffix(base, ".test") {
		return true
	}
	return false
}

func copyFile(src, dst string, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode.Perm())
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func isWithin(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && rel != "")
}

func normalizeBuildInputs(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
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
	if len(out) == 0 {
		return []string{"."}
	}
	return out
}
