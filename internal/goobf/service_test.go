package goobf

import (
	"path/filepath"
	"testing"
)

func TestObfuscateSrcSingleFileReportsStatsAndBuilds(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "main.go")
	writeModuleFixture(t, dir, sampleBasic)

	report, err := ObfuscateSrc(ObfuscateSrcRequest{
		InputFile: input,
		Level:     LevelBasic,
	}, nil)
	if err != nil {
		t.Fatalf("ObfuscateSrc: %v", err)
	}
	if report.FilesProcessed != 1 {
		t.Fatalf("unexpected files processed: %d", report.FilesProcessed)
	}
	if report.IdentRenamed == 0 {
		t.Fatal("expected identifier rename count for single-file obfuscation")
	}
	if report.StringsEncoded == 0 {
		t.Fatal("expected string encoding count for single-file obfuscation")
	}

	runGoCommand(t, dir, "build", ".")
}
