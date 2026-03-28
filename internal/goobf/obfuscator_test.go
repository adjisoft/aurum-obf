package goobf

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const sampleBasic = `package main

import "fmt"

const apiKey = "MY_SECRET_KEY"

var baseURL = "https://example.com/api/v1"

func greet(name string) string {
	msg := "Hello, " + name
	return msg
}

func main() {
	result := greet("World")
	fmt.Println(result)
	fmt.Println(apiKey)
	fmt.Println(baseURL)
}
`

const sampleStable = `package main

import "fmt"

func compute(x int) int {
	a := x * 2
	b := a + 10
	c := b - x
	d := c * 3
	return d
}

func process(items []string) {
	for i, item := range items {
		fmt.Printf("%d: %s\n", i, item)
	}
}

func inner(n int) int {
	result := 0
	for i := 0; i < n; i++ {
		result += i
	}
	return result
}

func main() {
	v := compute(5)
	fmt.Println(v)
	process([]string{"a", "b", "c"})
}
`

const sampleAdvancedRegression = `package main

import "fmt"

func alpha() {
	fmt.Print("A")
}

func beta(msg string) {
	fmt.Print(msg)
}

func gamma(n int) int {
	a := n + 1
	b := a * 2
	return b
}

func runner() {
	alpha()
	beta("B")
	fmt.Println(gamma(5))
}

func helper() {
	fmt.Println("https://example.com/path")
}

func main() {
	runner()
	helper()
}
`

const sampleStateMachine = `package main

import "fmt"

func ping() {
	fmt.Println("one")
	fmt.Println("two")
	fmt.Println("three")
}

func main() {
	ping()
}
`

func writeModuleFixture(t *testing.T, dir, src string) {
	t.Helper()
	goMod := "module example.com/obftest\n\ngo 1.25.0\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
}

func runGoCommand(t *testing.T, dir string, args ...string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	cacheDir := filepath.Join(wd, "..", "..", ".gocache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("mkdir gocache: %v", err)
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOCACHE="+cacheDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s failed: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func obfuscateAndVerifyBuildAndRun(t *testing.T, src string, level Level) []byte {
	t.Helper()
	result, err := obfuscateSourceWithStats([]byte(src), "main", level)
	if err != nil {
		t.Fatalf("ObfuscateSource(%s): %v", level, err)
	}
	if len(result.Source) == 0 {
		t.Fatalf("expected non-empty obfuscated output for %s", level)
	}

	root := t.TempDir()
	origDir := filepath.Join(root, "orig")
	obfDir := filepath.Join(root, "obf")
	if err := os.MkdirAll(origDir, 0o755); err != nil {
		t.Fatalf("mkdir orig: %v", err)
	}
	if err := os.MkdirAll(obfDir, 0o755); err != nil {
		t.Fatalf("mkdir obf: %v", err)
	}
	writeModuleFixture(t, origDir, src)
	writeModuleFixture(t, obfDir, string(result.Source))

	origOut := runGoCommand(t, origDir, "run", ".")
	runGoCommand(t, obfDir, "build", ".")
	obfOut := runGoCommand(t, obfDir, "run", ".")
	if obfOut != origOut {
		t.Fatalf("stdout mismatch after obfuscation\noriginal:\n%s\nobfuscated:\n%s", origOut, obfOut)
	}
	return result.Source
}

// TestObfuscateSourceBasicCompiles verifies that Basic-level obfuscated output is valid Go.
func TestObfuscateSourceBasicCompiles(t *testing.T) {
	result, err := ObfuscateSource([]byte(sampleBasic), "main", LevelBasic)
	if err != nil {
		t.Fatalf("ObfuscateSource(Basic): %v", err)
	}
	if len(result) == 0 {
		t.Fatal("expected non-empty obfuscated output")
	}
	// Verify it parses as valid Go
	fset := token.NewFileSet()
	_, err = parser.ParseFile(fset, "<basic>", result, 0)
	if err != nil {
		t.Fatalf("obfuscated Basic output does not parse: %v\n---\n%s", err, result)
	}
}

// TestObfuscateSourceBasicHidesIdentifiers verifies that exported identifiers stay but
// non-exported ones are renamed.
func TestObfuscateSourceBasicHidesIdentifiers(t *testing.T) {
	result, err := ObfuscateSource([]byte(sampleBasic), "main", LevelBasic)
	if err != nil {
		t.Fatalf("ObfuscateSource(Basic): %v", err)
	}
	text := string(result)
	// Exported identifiers should be preserved
	if !strings.Contains(text, "main") {
		t.Error("expected main to be present in obfuscated output")
	}
	// "greet" is a private function - should be renamed
	if strings.Contains(text, `func greet(`) {
		t.Error("expected private func 'greet' to be renamed")
	}
	// "name" parameter should be renamed
	if strings.Contains(text, "name string") {
		t.Error("expected parameter 'name' to be renamed")
	}
}

// TestObfuscateSourceBasicEncryptsStrings verifies plaintext strings are absent.
func TestObfuscateSourceBasicEncryptsStrings(t *testing.T) {
	result, err := ObfuscateSource([]byte(sampleBasic), "main", LevelBasic)
	if err != nil {
		t.Fatalf("ObfuscateSource(Basic): %v", err)
	}
	text := string(result)
	// String literals should be gone
	if strings.Contains(text, `"MY_SECRET_KEY"`) {
		t.Error("expected 'MY_SECRET_KEY' string to be encrypted")
	}
	if strings.Contains(text, `"https://example.com/api/v1"`) {
		t.Error("expected URL string to be encrypted")
	}
}

// TestObfuscateSourceStableCompiles verifies Stable output is valid Go.
func TestObfuscateSourceStableCompiles(t *testing.T) {
	result := obfuscateAndVerifyBuildAndRun(t, sampleStable, LevelStable)
	fset := token.NewFileSet()
	var err error
	_, err = parser.ParseFile(fset, "<stable>", result, 0)
	if err != nil {
		t.Fatalf("obfuscated Stable output does not parse: %v\n---\n%s", err, result)
	}
}

// TestObfuscateSourceStableHasStateMachine verifies control flow flattening injects a switch.
func TestObfuscateSourceStableHasStateMachine(t *testing.T) {
	result, err := ObfuscateSource([]byte(sampleStateMachine), "main", LevelStable)
	if err != nil {
		t.Fatalf("ObfuscateSource(Stable): %v", err)
	}
	text := string(result)
	// Control flow flattening injects "switch" + "for" constructs
	if !strings.Contains(text, "switch") {
		t.Error("expected switch statement from control flow flattening")
	}
	if !strings.Contains(text, "for") {
		t.Error("expected for loop from control flow flattening")
	}
}

// TestObfuscateSourceAdvancedCompiles verifies Advanced output is valid Go.
func TestObfuscateSourceAdvancedCompiles(t *testing.T) {
	result := obfuscateAndVerifyBuildAndRun(t, sampleAdvancedRegression, LevelAdvanced)
	fset := token.NewFileSet()
	var err error
	_, err = parser.ParseFile(fset, "<advanced>", result, 0)
	if err != nil {
		t.Fatalf("obfuscated Advanced output does not parse: %v\n---\n%s", err, result)
	}
}

// TestObfuscateSourceAdvancedHasAntiDebug verifies anti-debug env checks are injected.
func TestObfuscateSourceAdvancedHasAntiDebug(t *testing.T) {
	result, err := ObfuscateSource([]byte(sampleAdvancedRegression), "main", LevelAdvanced)
	if err != nil {
		t.Fatalf("ObfuscateSource(Advanced): %v", err)
	}
	text := string(result)
	// Anti-debug injects os.Getenv("GODEBUG") checks
	if !strings.Contains(text, "Getenv") {
		t.Error("expected anti-debug Getenv check in advanced obfuscated output")
	}
}

func TestObfuscateSourceAdvancedRegressionBuildsAndRuns(t *testing.T) {
	result := obfuscateAndVerifyBuildAndRun(t, sampleAdvancedRegression, LevelAdvanced)
	text := string(result)
	if strings.Contains(text, `func beta(msg string)`) {
		t.Fatal("expected private helper signatures to be obfuscated while staying buildable")
	}
	if strings.Contains(text, `"https://example.com/path"`) {
		t.Fatal("expected plaintext URL string to be encoded in advanced output")
	}
}

// TestNormalizeLevelRejectsUnknown verifies bad level names return error.
func TestNormalizeLevelRejectsUnknown(t *testing.T) {
	_, err := NormalizeLevel("ultra")
	if err == nil {
		t.Fatal("expected error for unknown level 'ultra'")
	}
}

// TestNormalizeLevelCaseInsensitive verifies level parsing is case-insensitive.
func TestNormalizeLevelCaseInsensitive(t *testing.T) {
	l, err := NormalizeLevel("BASIC")
	if err != nil {
		t.Fatalf("NormalizeLevel: %v", err)
	}
	if l != LevelBasic {
		t.Fatalf("unexpected level: %s", l)
	}
}

// TestObfuscateSourceEmptySource verifies empty/minimal source doesn't crash.
func TestObfuscateSourceEmptySource(t *testing.T) {
	src := `package main

func main() {}
`
	result, err := ObfuscateSource([]byte(src), "main", LevelBasic)
	if err != nil {
		t.Fatalf("ObfuscateSource(empty): %v", err)
	}
	if !strings.Contains(string(result), "package main") {
		t.Error("expected package main in output")
	}
}

// TestObfuscateSourceGeneratedFileSkipped verifies generated files are not obfuscated.
func TestObfuscateSourceGeneratedFileSkipped(t *testing.T) {
	src := []byte("// Code generated by tool. DO NOT EDIT.\npackage main\n\nvar Secret = \"plaintext\"\n")
	if !isGeneratedFile(src) {
		t.Error("expected isGeneratedFile to return true for generated source")
	}
}
