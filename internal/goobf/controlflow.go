package goobf

import (
	"fmt"
	"go/ast"
	"go/token"
)

// passControlFlow applies control flow flattening with opaque predicates.
// Each function body is transformed into a state-machine driven by a
// switch statement: original statements become numbered cases, and
// transitions set the state variable.
//
// Also inserts opaque predicates of the form:
//
//	if (x*x >= 0) { real_code } else { dead_code }
func passControlFlow(ctx *passContext, files []*ast.File) error {
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if !isStateTransformEligible(ctx, f, fd) {
				continue
			}
			// Only flatten functions with at least 3 statements to avoid trivial overhead
			if len(fd.Body.List) < 3 {
				injectOpaquePredicates(ctx, fd.Body)
				continue
			}
			flattenFunc(ctx, fd)
		}
	}
	return nil
}

// flattenFunc rewrites the function body into:
//
//	_state := 0
//	for {
//	    switch _state {
//	    case 0: stmt0; _state = 1
//	    case 1: stmt1; _state = 2
//	    ...
//	    case N: stmtN; return
//	    }
//	}
func flattenFunc(ctx *passContext, fd *ast.FuncDecl) {
	stateVar := ctx.pool.next()
	stmts := fd.Body.List

	cases := make([]*ast.CaseClause, 0, len(stmts))
	for i, stmt := range stmts {
		var body []ast.Stmt
		// Wrap each stmt in an opaque predicate guard with 50% probability
		guardedStmt := wrapInOpaqueGuard(ctx, stmt)
		body = append(body, guardedStmt)

		// Determine next state
		var nextStmt ast.Stmt
		if i < len(stmts)-1 {
			nextStmt = &ast.AssignStmt{
				Lhs: []ast.Expr{ast.NewIdent(stateVar)},
				Tok: token.ASSIGN,
				Rhs: []ast.Expr{intLit(i + 1)},
			}
		} else {
			// Last statement: if it's not already a return, add return
			if _, isRet := stmt.(*ast.ReturnStmt); !isRet {
				nextStmt = &ast.ReturnStmt{}
			}
		}
		if nextStmt != nil {
			body = append(body, nextStmt)
		}

		cases = append(cases, &ast.CaseClause{
			List: []ast.Expr{intLit(i)},
			Body: body,
		})
	}

	// Default case: break the loop (unreachable in correct code)
	breakStmt := &ast.BranchStmt{Tok: token.BREAK}
	cases = append(cases, &ast.CaseClause{
		Body: []ast.Stmt{breakStmt},
	})

	// _state := 0
	stateInit := &ast.AssignStmt{
		Lhs: []ast.Expr{ast.NewIdent(stateVar)},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{intLit(0)},
	}

	// for { switch _state { cases... } }
	switchStmt := &ast.SwitchStmt{
		Tag:  ast.NewIdent(stateVar),
		Body: &ast.BlockStmt{List: casesToStmts(cases)},
	}
	forLoop := &ast.ForStmt{
		Body: &ast.BlockStmt{List: []ast.Stmt{switchStmt}},
	}

	fd.Body.List = []ast.Stmt{stateInit, forLoop}
}

// wrapInOpaqueGuard wraps a statement with an always-true if condition:
//
//	var _t int = 1
//	if _t*_t >= 0 { stmt } else { dead_code }
func wrapInOpaqueGuard(ctx *passContext, stmt ast.Stmt) ast.Stmt {
	tv := ctx.pool.next()
	// Skip wrapping return/branch statements to preserve control flow semantics
	switch stmt.(type) {
	case *ast.ReturnStmt, *ast.BranchStmt:
		return stmt
	}
	// var tv int = 1
	varDecl := &ast.DeclStmt{
		Decl: &ast.GenDecl{
			Tok: token.VAR,
			Specs: []ast.Spec{
				&ast.ValueSpec{
					Names:  []*ast.Ident{ast.NewIdent(tv)},
					Type:   ast.NewIdent("int"),
					Values: []ast.Expr{intLit(1)},
				},
			},
		},
	}
	// Condition: _t*_t >= 0 (always true for any int)
	cond := &ast.BinaryExpr{
		X: &ast.BinaryExpr{
			X:  ast.NewIdent(tv),
			Op: token.MUL,
			Y:  ast.NewIdent(tv),
		},
		Op: token.GEQ,
		Y:  intLit(0),
	}
	deadCode := makeDeadBlock(ctx)
	ifStmt := &ast.IfStmt{
		Cond: cond,
		Body: &ast.BlockStmt{List: []ast.Stmt{stmt}},
		Else: &ast.BlockStmt{List: deadCode},
	}
	return &ast.BlockStmt{List: []ast.Stmt{varDecl, ifStmt}}
}

// makeDeadBlock returns a block of meaningless statements for dead branches.
func makeDeadBlock(ctx *passContext) []ast.Stmt {
	v1 := ctx.pool.next()
	v2 := ctx.pool.next()
	return []ast.Stmt{
		&ast.AssignStmt{
			Lhs: []ast.Expr{ast.NewIdent(v1)},
			Tok: token.DEFINE,
			Rhs: []ast.Expr{intLit(0x7f)},
		},
		&ast.AssignStmt{
			Lhs: []ast.Expr{ast.NewIdent(v2)},
			Tok: token.DEFINE,
			Rhs: []ast.Expr{&ast.BinaryExpr{
				X:  ast.NewIdent(v1),
				Op: token.XOR,
				Y:  intLit(0x7f),
			}},
		},
		&ast.ExprStmt{X: &ast.CallExpr{
			Fun: &ast.SelectorExpr{
				X:   ast.NewIdent("fmt"),
				Sel: ast.NewIdent("Sprintf"),
			},
			Args: []ast.Expr{
				strLit("%d"),
				ast.NewIdent(v2),
			},
		}},
	}
}

// injectOpaquePredicates adds opaque guards to individual statements in a block.
func injectOpaquePredicates(ctx *passContext, block *ast.BlockStmt) {
	if block == nil || len(block.List) == 0 {
		return
	}
	newList := make([]ast.Stmt, 0, len(block.List)*2)
	for _, stmt := range block.List {
		switch stmt.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			newList = append(newList, stmt)
		default:
			newList = append(newList, wrapInOpaqueGuard(ctx, stmt))
		}
	}
	block.List = newList
}

func casesToStmts(cases []*ast.CaseClause) []ast.Stmt {
	out := make([]ast.Stmt, len(cases))
	for i, c := range cases {
		out[i] = c
	}
	return out
}

// passDeadCode injects unreachable dead functions at the package level.
func passDeadCode(ctx *passContext, files []*ast.File) error {
	if len(files) == 0 {
		return nil
	}
	f := files[0]
	// Inject 2 dead functions guarded by always-false constant predicates
	for i := 0; i < 2; i++ {
		fname := ctx.pool.next()
		argName := ctx.pool.next()
		innerVar := ctx.pool.next()
		src := fmt.Sprintf(`package p
func %s(%s int) int {
	%s := (%s ^ 0xDEAD) & 0xFFFF
	if %s == 0 { return %s }
	return %s + 1
}`, fname, argName, innerVar, argName, innerVar, innerVar, innerVar)
		decl := parseTopLevelFuncWithFset(token.NewFileSet(), src)
		f.Decls = append(f.Decls, decl)
		ctx.registerInjectedHelper(f, fname)
	}
	return nil
}

// passTrap injects a trap function that panics with a misleading message.
// It is only callable from dead code paths.
func passTrap(ctx *passContext, files []*ast.File) error {
	if len(files) == 0 {
		return nil
	}
	f := files[0]
	trapName := ctx.pool.next()
	src := fmt.Sprintf(`package p
func %s() {
	panic("runtime: invalid memory address or nil pointer dereference")
}`, trapName)
	decl := parseTopLevelFuncWithFset(token.NewFileSet(), src)
	f.Decls = append(f.Decls, decl)
	ctx.registerInjectedHelper(f, trapName)
	// Ensure fmt is imported for dead code blocks
	ensureImport(f, "fmt", "")
	return nil
}
