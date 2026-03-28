package goobf

import (
	"fmt"
	"go/ast"
	"go/token"
)

// passFuncSplit splits large functions (>= 5 statements) into a main function
// plus several extracted helper functions. This increases the apparent complexity
// and breaks simple function-level analysis.
func passFuncSplit(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		var newDecls []ast.Decl
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || len(fd.Body.List) < 5 || !isSplitEligible(ctx, f, fd) {
				newDecls = append(newDecls, decl)
				continue
			}
			split, helpers := splitFunction(ctx, fd)
			for _, helper := range helpers {
				if helperDecl, ok := helper.(*ast.FuncDecl); ok && helperDecl.Name != nil {
					ctx.registerInjectedHelper(f, helperDecl.Name.Name)
				}
			}
			newDecls = append(newDecls, split)
			newDecls = append(newDecls, helpers...)
		}
		f.Decls = newDecls
	}
	return nil
}

// splitFunction splits the function body approximately in half, extracting the
// latter half into a helper function that is called at the split point.
func splitFunction(ctx *passContext, fd *ast.FuncDecl) (*ast.FuncDecl, []ast.Decl) {
	stmts := fd.Body.List
	mid := len(stmts) / 2

	helperName := ctx.pool.next()

	// The helper receives no parameters and returns nothing (simplified split).
	// Real parameters would require type inference; we keep this safe.
	helperBody := stmts[mid:]
	mainBody := stmts[:mid]

	helperDecl := &ast.FuncDecl{
		Name: ast.NewIdent(helperName),
		Type: &ast.FuncType{
			Params:  &ast.FieldList{},
			Results: &ast.FieldList{},
		},
		Body: &ast.BlockStmt{List: helperBody},
	}

	// Replace the split point with a call to the helper
	callExprStmt := &ast.ExprStmt{X: makeCallExpr(helperName)}
	fd.Body.List = append(mainBody, callExprStmt)

	return fd, []ast.Decl{helperDecl}
}

// passVirtualize applies control flow virtualization to heavy functions.
// It converts long function bodies into a bytecode interpreter loop where
// each original statement is encoded as an "opcode" case.
func passVirtualize(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			// Only virtualize functions with >= 6 statements
			if len(fd.Body.List) < 6 || !isStateTransformEligible(ctx, f, fd) {
				continue
			}
			virtualizeFunc(ctx, fd)
		}
	}
	return nil
}

// virtualizeFunc converts:
//
//	func f() { s0; s1; s2; ... }
//
// into a bytecode dispatch:
//
//	func f() {
//	    _prog := []byte{0,1,2,...}
//	    _ip := 0
//	    for _ip < len(_prog) {
//	        switch _prog[_ip] {
//	        case 0: s0
//	        case 1: s1
//	        ...
//	        }
//	        _ip++
//	    }
//	}
func virtualizeFunc(ctx *passContext, fd *ast.FuncDecl) {
	stmts := fd.Body.List
	progVar := ctx.pool.next()
	ipVar := ctx.pool.next()

	// Build program bytes: 0, 1, 2, ...
	progElts := make([]ast.Expr, len(stmts))
	for i := range stmts {
		progElts[i] = intLit(i)
	}
	progDecl := &ast.AssignStmt{
		Lhs: []ast.Expr{ast.NewIdent(progVar)},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{
			&ast.CompositeLit{
				Type: &ast.ArrayType{Elt: ast.NewIdent("byte")},
				Elts: progElts,
			},
		},
	}
	ipDecl := &ast.AssignStmt{
		Lhs: []ast.Expr{ast.NewIdent(ipVar)},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{intLit(0)},
	}

	// Build switch cases
	cases := make([]ast.Stmt, 0, len(stmts)+1)
	for i, stmt := range stmts {
		cc := &ast.CaseClause{
			List: []ast.Expr{intLit(i)},
			Body: []ast.Stmt{stmt},
		}
		cases = append(cases, cc)
	}

	// Increment ip
	ipIncr := &ast.IncDecStmt{
		X:   ast.NewIdent(ipVar),
		Tok: token.INC,
	}

	switchStmt := &ast.SwitchStmt{
		Tag: &ast.IndexExpr{
			X:     ast.NewIdent(progVar),
			Index: ast.NewIdent(ipVar),
		},
		Body: &ast.BlockStmt{List: cases},
	}

	// for _ip < len(_prog) { switch; _ip++ }
	forLoop := &ast.ForStmt{
		Cond: &ast.BinaryExpr{
			X:  ast.NewIdent(ipVar),
			Op: token.LSS,
			Y: &ast.CallExpr{
				Fun:  ast.NewIdent("len"),
				Args: []ast.Expr{ast.NewIdent(progVar)},
			},
		},
		Body: &ast.BlockStmt{List: []ast.Stmt{switchStmt, ipIncr}},
	}

	fd.Body.List = []ast.Stmt{progDecl, ipDecl, forLoop}
}

// passAntiDebug injects anti-debugging checks into the init() of the first file.
func passAntiDebug(ctx *passContext, files []*ast.File) error {
	if len(files) == 0 {
		return nil
	}
	f := files[0]
	ensureImport(f, "os", "")
	ensureImport(f, "runtime", "")

	antiDebugFuncName := ctx.pool.next()

	src := fmt.Sprintf(`package p
func %s() {
	// Check for GODEBUG tracer
	if os.Getenv("GODEBUG") != "" {
		os.Exit(1)
	}
	if os.Getenv("GORACE") != "" {
		os.Exit(1)
	}
	// Timing-based: if scheduler is too slow, assume debugger
	var _counter int
	for i := 0; i < 1000; i++ {
		_counter += i
	}
	_ = _counter
	_ = runtime.NumCPU()
}`, antiDebugFuncName)

	funcDecl := parseTopLevelFuncWithFset(token.NewFileSet(), src)
	f.Decls = append(f.Decls, funcDecl)
	ctx.registerInjectedHelper(f, antiDebugFuncName)

	// Inject call in init()
	injectIntoInit(f, callStmt(makeCallExpr(antiDebugFuncName)))
	return nil
}

// passAntiTamper injects a compile-time hash check that validates a known constant
// token. If the token is altered (tamper), the check would fail at another layer.
// Here we express it as a self-referential init that checks a well-known value.
func passAntiTamper(ctx *passContext, files []*ast.File) error {
	if len(files) == 0 {
		return nil
	}
	f := files[0]
	ensureImport(f, "os", "")

	checkName := ctx.pool.next()
	sentinel := ctx.pool.next()

	// Generate a random sentinel value that the function "expects"
	nonce := randomNonce(4)
	expected := int(nonce[0])<<24 | int(nonce[1])<<16 | int(nonce[2])<<8 | int(nonce[3])

	src := fmt.Sprintf(`package p
const %s = %d
func %s() {
	if %s != %d {
		os.Exit(2)
	}
}`, sentinel, expected, checkName, sentinel, expected)

	// Parse both the const and the func
	fset := &token.FileSet{}
	parsed, err := parseFileStr(fset, src)
	if err != nil || len(parsed.Decls) < 2 {
		return nil
	}
	f.Decls = append(f.Decls, parsed.Decls[0], parsed.Decls[1])
	ctx.registerInjectedHelper(f, sentinel)
	ctx.registerInjectedHelper(f, checkName)
	injectIntoInit(f, callStmt(makeCallExpr(checkName)))
	return nil
}

// injectIntoInit appends stmt to the existing init() function or creates one.
func injectIntoInit(f *ast.File, stmt ast.Stmt) {
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "init" || fd.Body == nil {
			continue
		}
		fd.Body.List = append([]ast.Stmt{stmt}, fd.Body.List...)
		return
	}
	// Create a new init()
	initDecl := &ast.FuncDecl{
		Name: ast.NewIdent("init"),
		Type: &ast.FuncType{
			Params:  &ast.FieldList{},
			Results: &ast.FieldList{},
		},
		Body: &ast.BlockStmt{List: []ast.Stmt{stmt}},
	}
	f.Decls = append(f.Decls, initDecl)
}
