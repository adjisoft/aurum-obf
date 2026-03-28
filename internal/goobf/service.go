package goobf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ObfuscateSrcRequest describes the input to the ObfuscateSrc service function.
type ObfuscateSrcRequest struct {
	// InputDir is the directory containing Go source files to obfuscate.
	// Mutually exclusive with InputFile.
	InputDir string
	// InputFile is a single .go source file to obfuscate.
	// Mutually exclusive with InputDir.
	InputFile string
	// OutputDir is the directory to write obfuscated files.
	// If empty, files are written back to their original location (in-place).
	OutputDir string
	// Level is the obfuscation level: basic, stable, or advanced.
	Level Level
}

// ObfuscateSrcReport is returned by ObfuscateSrc.
type ObfuscateSrcReport struct {
	Level          string
	FilesProcessed int
	IdentRenamed   int
	StringsEncoded int
	OutputFiles    []string
}

// ObfuscateSrc is the top-level service function for source obfuscation.
// It reads Go source, applies passes at the requested level, and writes the result.
func ObfuscateSrc(req ObfuscateSrcRequest, stdout io.Writer) (*ObfuscateSrcReport, error) {
	if req.InputDir == "" && req.InputFile == "" {
		return nil, fmt.Errorf("either input_dir or input_file must be specified")
	}
	if req.InputDir != "" && req.InputFile != "" {
		return nil, fmt.Errorf("input_dir and input_file are mutually exclusive")
	}

	level, err := NormalizeLevel(string(req.Level))
	if err != nil {
		return nil, err
	}

	report := &ObfuscateSrcReport{Level: string(level)}

	if req.InputFile != "" {
		return obfuscateSingleFile(req, level, report, stdout)
	}
	return obfuscateDirectory(req, level, report, stdout)
}

func obfuscateSingleFile(req ObfuscateSrcRequest, level Level, report *ObfuscateSrcReport, stdout io.Writer) (*ObfuscateSrcReport, error) {
	src, err := os.ReadFile(req.InputFile)
	if err != nil {
		return nil, fmt.Errorf("read input file: %w", err)
	}

	// Determine package name for helper injection
	pkgName := "main"
	result, err := obfuscateSourceWithStats(src, pkgName, level)
	if err != nil {
		return nil, fmt.Errorf("obfuscate %s: %w", req.InputFile, err)
	}

	outPath := req.InputFile
	if req.OutputDir != "" {
		if err := os.MkdirAll(req.OutputDir, 0o755); err != nil {
			return nil, fmt.Errorf("create output dir: %w", err)
		}
		outPath = filepath.Join(req.OutputDir, filepath.Base(req.InputFile))
	}

	if err := os.WriteFile(outPath, result.Source, 0o644); err != nil {
		return nil, fmt.Errorf("write output: %w", err)
	}

	if stdout != nil {
		fmt.Fprintf(stdout, "obfuscated: %s -> %s\n", req.InputFile, outPath)
	}

	report.FilesProcessed = 1
	report.IdentRenamed = result.IdentRenamed
	report.StringsEncoded = result.StringsEncoded
	report.OutputFiles = []string{outPath}
	return report, nil
}

func obfuscateDirectory(req ObfuscateSrcRequest, level Level, report *ObfuscateSrcReport, stdout io.Writer) (*ObfuscateSrcReport, error) {
	dirResult, err := ObfuscateDir(req.InputDir, level)
	if err != nil {
		return nil, fmt.Errorf("obfuscate dir %s: %w", req.InputDir, err)
	}

	outBase := req.InputDir
	if req.OutputDir != "" {
		outBase = req.OutputDir
		if err := os.MkdirAll(outBase, 0o755); err != nil {
			return nil, fmt.Errorf("create output dir: %w", err)
		}
	}

	for _, fr := range dirResult.Files {
		relPath, err := filepath.Rel(req.InputDir, fr.OriginalPath)
		if err != nil {
			relPath = filepath.Base(fr.OriginalPath)
		}
		outPath := filepath.Join(outBase, relPath)

		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, fmt.Errorf("create output subdir: %w", err)
		}
		if err := os.WriteFile(outPath, fr.Source, 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", outPath, err)
		}
		if stdout != nil {
			fmt.Fprintf(stdout, "obfuscated: %s -> %s\n", fr.OriginalPath, outPath)
		}
		report.OutputFiles = append(report.OutputFiles, outPath)
	}

	report.FilesProcessed = len(dirResult.Files)
	report.IdentRenamed = dirResult.IdentRenamed
	report.StringsEncoded = dirResult.StringsEncoded
	return report, nil
}
