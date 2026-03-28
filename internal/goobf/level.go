// Package goobf implements a Go source-to-source obfuscation engine.
// It transforms valid Go source code into semantically equivalent but
// heavily obfuscated Go source code at three configurable levels.
package goobf

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// Level controls how aggressively the obfuscation passes are applied.
type Level string

const (
	// LevelBasic applies lightweight obfuscation:
	// identifier renaming, string encoding, constant obfuscation,
	// and whitespace removal.
	LevelBasic Level = "basic"

	// LevelStable applies all Basic passes plus control flow flattening,
	// dead code injection, opaque predicates, function splitting,
	// string runtime construction, and trap mechanisms.
	LevelStable Level = "stable"

	// LevelAdvanced applies all Stable passes plus control flow
	// virtualization, dynamic decryption, self-modifying logic,
	// anti-debugging, anti-tamper, code packing, goroutine flow
	// obfuscation, symbol table destruction, and API indirection.
	LevelAdvanced Level = "advanced"
)

// NormalizeLevel validates and returns the canonical Level value.
func NormalizeLevel(s string) (Level, error) {
	switch Level(strings.ToLower(strings.TrimSpace(s))) {
	case LevelBasic:
		return LevelBasic, nil
	case LevelStable:
		return LevelStable, nil
	case LevelAdvanced:
		return LevelAdvanced, nil
	default:
		return "", fmt.Errorf("obfuscation level must be one of: basic, stable, advanced (got %q)", s)
	}
}

// FileResult holds the obfuscated source for a single file.
type FileResult struct {
	OriginalPath string
	Source       []byte
}

// DirResult holds per-file results for an entire package directory.
type DirResult struct {
	Files          []FileResult
	IdentRenamed   int
	StringsEncoded int
}

type sourceResult struct {
	Source         []byte
	IdentRenamed   int
	StringsEncoded int
}

// ObfuscateSource obfuscates a single Go source string.
// pkgName is the package name used for injected helpers.
func ObfuscateSource(src []byte, pkgName string, level Level) ([]byte, error) {
	result, err := obfuscateSourceWithStats(src, pkgName, level)
	if err != nil {
		return nil, err
	}
	return result.Source, nil
}

func obfuscateSourceWithStats(src []byte, pkgName string, level Level) (*sourceResult, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "<src>", src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse source: %w", err)
	}

	pool := newNamePool()
	ctx := &passContext{
		fset:    fset,
		pool:    pool,
		pkgName: pkgName,
		level:   level,
	}

	if err := applyPasses(ctx, []*ast.File{file}); err != nil {
		return nil, err
	}

	var buf strings.Builder
	if err := format.Node(&buf, fset, file); err != nil {
		return nil, fmt.Errorf("format obfuscated source: %w", err)
	}
	return &sourceResult{
		Source:         []byte(buf.String()),
		IdentRenamed:   ctx.identRenamed,
		StringsEncoded: ctx.stringsEncoded,
	}, nil
}

// ObfuscateDir obfuscates all non-test, non-generated .go files in dir.
func ObfuscateDir(dir string, level Level) (*DirResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}

	fset := token.NewFileSet()
	pool := newNamePool()
	var files []*ast.File
	var paths []string

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if isGeneratedFile(src) {
			continue
		}
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		files = append(files, f)
		paths = append(paths, path)
	}

	if len(files) == 0 {
		return &DirResult{}, nil
	}

	pkgName := files[0].Name.Name
	ctx := &passContext{
		fset:    fset,
		pool:    pool,
		pkgName: pkgName,
		level:   level,
	}

	if err := applyPasses(ctx, files); err != nil {
		return nil, err
	}

	result := &DirResult{}
	for i, f := range files {
		var buf strings.Builder
		if err := format.Node(&buf, fset, f); err != nil {
			return nil, fmt.Errorf("format %s: %w", paths[i], err)
		}
		result.Files = append(result.Files, FileResult{
			OriginalPath: paths[i],
			Source:       []byte(buf.String()),
		})
	}
	result.IdentRenamed = ctx.identRenamed
	result.StringsEncoded = ctx.stringsEncoded
	return result, nil
}

// isGeneratedFile returns true if the source has a "Code generated … DO NOT EDIT" header.
func isGeneratedFile(src []byte) bool {
	text := string(src)
	for _, line := range strings.SplitN(text, "\n", 40) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package ") {
			break
		}
		if strings.Contains(line, "Code generated") && strings.Contains(line, "DO NOT EDIT") {
			return true
		}
	}
	return false
}
