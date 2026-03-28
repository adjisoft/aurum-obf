package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/adjisoft/aurum-obf/internal/core"
)

func TestRunBuildRejectsTargetAndFileTogether(t *testing.T) {
	app := App{Version: "test"}
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := app.Run([]string{"build", "--file", "main.go", "./cmd/app"}, &stdout, &stderr)
	if exitCode != core.ExitUsage {
		t.Fatalf("unexpected exit code: %d", exitCode)
	}
	if !strings.Contains(stderr.String(), "build accepts either a package target or --file, not both") {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestRunTUIDispatchesSubcommand(t *testing.T) {
	called := false
	app := App{
		Version: "test",
		runTUI: func(args []string, stdout, stderr io.Writer, version string) int {
			called = true
			if version != "test" {
				t.Fatalf("unexpected version: %s", version)
			}
			if len(args) != 1 || args[0] != "build" {
				t.Fatalf("unexpected args: %#v", args)
			}
			return core.ExitSuccess
		},
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := app.Run([]string{"build"}, &stdout, &stderr)
	if exitCode != core.ExitSuccess {
		t.Fatalf("unexpected exit code: %d", exitCode)
	}
	if !called {
		t.Fatal("expected tui runner to be called")
	}
}
