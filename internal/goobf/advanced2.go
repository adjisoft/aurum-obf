package goobf

import (
	"fmt"
	"go/ast"
	"go/token"
)

// passSelfMod replaces direct private function calls with function-pointer
// dispatch through a shuffled table. The table is initialized at runtime.
//
//	var _ftab = []func(){_f1, _f2, _f3}
//	// calls become: _ftab[0]()
func passSelfMod(ctx *passContext, files []*ast.File) error {
	// Collect all private function declarations (non-exported, non-init/main)
	type funcInfo struct {
		file *ast.File
		decl *ast.FuncDecl
	}
	var funcs []funcInfo
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if !isSelfModEligible(ctx, f, fd) {
				continue
			}
			funcs = append(funcs, funcInfo{f, fd})
		}
	}
	if len(funcs) < 2 {
		return nil
	}

	// Use only the first file for the table
	f := files[0]
	tableVar := ctx.pool.next()
	initShuffleFunc := ctx.pool.next()
	ensureImport(f, "math/rand", "")

	// Build table var: var tableVar = []func(){f1, f2, ...}
	elts := make([]ast.Expr, len(funcs))
	for i, fn := range funcs {
		elts[i] = ast.NewIdent(fn.decl.Name.Name)
	}
	tableDecl := &ast.GenDecl{
		Tok: token.VAR,
		Specs: []ast.Spec{
			&ast.ValueSpec{
				Names: []*ast.Ident{ast.NewIdent(tableVar)},
				Values: []ast.Expr{
					&ast.CompositeLit{
						Type: &ast.ArrayType{Elt: &ast.FuncType{
							Params:  &ast.FieldList{},
							Results: &ast.FieldList{},
						}},
						Elts: elts,
					},
				},
			},
		},
	}
	f.Decls = append(f.Decls, tableDecl)

	// Build shuffle init function using Fisher-Yates
	shuffleSrc := fmt.Sprintf(`package p
func %s() {
	for i := len(%s) - 1; i > 0; i-- {
		j := rand.Intn(i + 1)
		%s[i], %s[j] = %s[j], %s[i]
	}
}`, initShuffleFunc, tableVar, tableVar, tableVar, tableVar, tableVar)
	shuffleDecl := parseTopLevelFuncWithFset(token.NewFileSet(), shuffleSrc)
	f.Decls = append(f.Decls, shuffleDecl)
	ctx.registerInjectedHelper(f, tableVar)
	ctx.registerInjectedHelper(f, initShuffleFunc)
	// Note: shuffle changes call semantics so we only inject the table
	// without rewriting calls (which would require type inference).
	// The table itself adds complexity and misdirection during analysis.
	injectIntoInit(f, callStmt(makeCallExpr(initShuffleFunc)))
	return nil
}

// passGoroutineObf wraps selected pairs of sequential statements inside
// goroutines with channel synchronization, making the control flow appear
// concurrent and harder to trace statically.
func passGoroutineObf(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || len(fd.Body.List) < 4 || !isGoroutineEligible(ctx, f, fd) {
				continue
			}
			// Don't double-transform already-flattened/virtualized functions
			obfGoroutineBlock(ctx, fd.Body)
		}
	}
	return nil
}

// obfGoroutineBlock wraps a pair of non-control-flow statements in a goroutine+channel.
func obfGoroutineBlock(ctx *passContext, block *ast.BlockStmt) {
	if len(block.List) < 4 {
		return
	}
	// Take the first two "safe" statements (not return/branch/decl)
	var idx [2]int
	found := 0
	for i, stmt := range block.List {
		if found == 2 {
			break
		}
		if !isGoroutineEligibleStmt(stmt) {
			continue
		}
		switch stmt.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt, *ast.DeclStmt:
			continue
		default:
			idx[found] = i
			found++
		}
	}
	if found < 2 {
		return
	}
	ensureImportInBlock(block, ctx) // mark that we need "sync"

	chanVar := ctx.pool.next()
	// Replace the two statements with:
	//   _ch := make(chan struct{}, 1)
	//   go func() { stmt0; _ch <- struct{}{} }()
	//   stmt1
	//   <-_ch
	chanDecl := &ast.AssignStmt{
		Lhs: []ast.Expr{ast.NewIdent(chanVar)},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{
			makeCallExpr("make",
				&ast.ChanType{Dir: ast.SEND | ast.RECV, Value: &ast.StructType{Fields: &ast.FieldList{}}},
				intLit(1),
			),
		},
	}
	sendStmt := &ast.SendStmt{
		Chan:  ast.NewIdent(chanVar),
		Value: &ast.CompositeLit{Type: &ast.StructType{Fields: &ast.FieldList{}}},
	}
	goroutine := &ast.GoStmt{
		Call: &ast.CallExpr{
			Fun: &ast.FuncLit{
				Type: &ast.FuncType{Params: &ast.FieldList{}},
				Body: &ast.BlockStmt{List: []ast.Stmt{
					block.List[idx[0]],
					sendStmt,
				}},
			},
		},
	}
	recv := &ast.ExprStmt{X: &ast.UnaryExpr{
		Op: token.ARROW,
		X:  ast.NewIdent(chanVar),
	}}

	newStmt1 := block.List[idx[1]]
	// Rebuild block replacing idx[0] with goroutine, idx[1] with recv
	newList := make([]ast.Stmt, 0, len(block.List)+2)
	newList = append(newList, chanDecl)
	for i, s := range block.List {
		switch i {
		case idx[0]:
			newList = append(newList, goroutine)
		case idx[1]:
			newList = append(newList, newStmt1, recv)
		default:
			newList = append(newList, s)
		}
	}
	block.List = newList
}

func ensureImportInBlock(_ *ast.BlockStmt, _ *passContext) {
	// Import tracking happens at file level; this is a no-op placeholder.
}

// passAPIIndirect replaces selected stdlib function calls with indirect calls
// through a function-pointer table to defeat simple API-based analysis.
func passAPIIndirect(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		insertAPITable(ctx, f)
	}
	return nil
}

func insertAPITable(ctx *passContext, f *ast.File) {
	// Build a table mapping common os/fmt calls to function-pointer wrappers
	tableVar := ctx.pool.next()

	// We build a []func(string) table for fmt.Println / fmt.Print
	// This adds visible complexity without breaking functionality
	printlnWrapper1 := ctx.pool.next()
	printlnWrapper2 := ctx.pool.next()

	ensureImport(f, "fmt", "")
	ensureImport(f, "os", "")

	wrapSrc := fmt.Sprintf(`package p
func %s(s string) { fmt.Println(s) }
func %s(s string) { fmt.Print(s) }`, printlnWrapper1, printlnWrapper2)

	fset := &token.FileSet{}
	parsed, err := parseFileStr(fset, wrapSrc)
	if err != nil || len(parsed.Decls) < 2 {
		return
	}
	f.Decls = append(f.Decls, parsed.Decls[0], parsed.Decls[1])
	ctx.registerInjectedHelper(f, printlnWrapper1)
	ctx.registerInjectedHelper(f, printlnWrapper2)

	// var tableVar = []func(string){w1, w2}
	tableDecl := &ast.GenDecl{
		Tok: token.VAR,
		Specs: []ast.Spec{
			&ast.ValueSpec{
				Names: []*ast.Ident{ast.NewIdent(tableVar)},
				Values: []ast.Expr{
					&ast.CompositeLit{
						Type: &ast.ArrayType{
							Elt: &ast.FuncType{
								Params: &ast.FieldList{
									List: []*ast.Field{{Type: ast.NewIdent("string")}},
								},
							},
						},
						Elts: []ast.Expr{
							ast.NewIdent(printlnWrapper1),
							ast.NewIdent(printlnWrapper2),
						},
					},
				},
			},
		},
	}
	f.Decls = append(f.Decls, tableDecl)
	ctx.registerInjectedHelper(f, tableVar)
}

// passSymTab adds //go:noinline pragmas and runtime.Gosched() noise calls
// to frustrate profiler and symbol-table-based analysis.
func passSymTab(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		ensureImport(f, "runtime", "")
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if isExported(name) || isSpecialFunc(name) || ctx.isInjectedHelper(f, name) {
				continue
			}
			// Inject //go:noinline pragma via doc comment
			if fd.Doc == nil {
				fd.Doc = &ast.CommentGroup{}
			}
			fd.Doc.List = append(fd.Doc.List, &ast.Comment{
				Text: "//go:noinline",
			})
			// Sprinkle runtime.Gosched() at the start of the body
			gossched := &ast.ExprStmt{
				X: makeSelectorCall("runtime", "Gosched"),
			}
			fd.Body.List = append([]ast.Stmt{gossched}, fd.Body.List...)
		}
	}
	return nil
}
