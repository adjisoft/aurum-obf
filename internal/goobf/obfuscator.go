package goobf

import (
	"go/ast"
	"go/token"
)

// passContext carries shared state across all obfuscation passes for a run.
type passContext struct {
	fset           *token.FileSet
	pool           *namePool
	pkgName        string
	level          Level
	identRenamed   int
	stringsEncoded int
	// injectedHelpers tracks helper function names injected into each file.
	injectedHelpers map[*ast.File][]string
	// renameMap is the global identifier mapping for this run.
	renameMap map[string]string
	// strKey is the per-run XOR key for Basic string encoding.
	strKey []byte
	// dynKeyExpr holds the source snippet for advanced dynamic key derivation.
	dynKeyExpr string
}

func (ctx *passContext) registerInjectedHelper(f *ast.File, name string) {
	if ctx == nil || f == nil || name == "" {
		return
	}
	ctx.injectedHelpers[f] = append(ctx.injectedHelpers[f], name)
}

func (ctx *passContext) isInjectedHelper(f *ast.File, name string) bool {
	if ctx == nil || f == nil || name == "" {
		return false
	}
	for _, helper := range ctx.injectedHelpers[f] {
		if helper == name {
			return true
		}
	}
	return false
}

// applyPasses runs the obfuscation pass pipeline in order for the given level.
// All passes receive the same passContext and operate on the AST in-place.
func applyPasses(ctx *passContext, files []*ast.File) error {
	ctx.injectedHelpers = make(map[*ast.File][]string)
	ctx.renameMap = make(map[string]string)
	ctx.strKey = generateStrKey()

	// --- All levels ---
	// Pass 1: Identifier Renaming
	if err := passRename(ctx, files); err != nil {
		return err
	}
	// Pass 2: Constant Obfuscation (numeric/bool constants → arithmetic exprs)
	if err := passConstObf(ctx, files); err != nil {
		return err
	}
	// Pass 3: String Encoding
	if err := passStrEncode(ctx, files); err != nil {
		return err
	}

	// --- Stable + Advanced ---
	if ctx.level == LevelStable || ctx.level == LevelAdvanced {
		// Pass 4: Function Splitting
		if err := passFuncSplit(ctx, files); err != nil {
			return err
		}
		// Pass 5: Dead Code Injection
		if err := passDeadCode(ctx, files); err != nil {
			return err
		}
		// Pass 6: Trap Mechanism
		if err := passTrap(ctx, files); err != nil {
			return err
		}
		// Pass 7: Control Flow Flattening + Opaque Predicates
		if err := passControlFlow(ctx, files); err != nil {
			return err
		}
	}

	// --- Advanced only ---
	if ctx.level == LevelAdvanced {
		// Pass 8: API Indirection
		if err := passAPIIndirect(ctx, files); err != nil {
			return err
		}
		// Pass 9: Self-Modifying Logic (function pointer table)
		if err := passSelfMod(ctx, files); err != nil {
			return err
		}
		// Pass 10: Anti-Debugging
		if err := passAntiDebug(ctx, files); err != nil {
			return err
		}
		// Pass 11: Anti-Tamper
		if err := passAntiTamper(ctx, files); err != nil {
			return err
		}
		// Pass 12: Control Flow Virtualization (select heavy functions)
		if err := passVirtualize(ctx, files); err != nil {
			return err
		}
		// Pass 13: Goroutine Flow Obfuscation
		if err := passGoroutineObf(ctx, files); err != nil {
			return err
		}
		// Pass 14: Symbol Table Hints (noinline pragmas)
		if err := passSymTab(ctx, files); err != nil {
			return err
		}
	}

	// Final: Strip comments & format (all levels)
	passStripComments(files)

	return nil
}
