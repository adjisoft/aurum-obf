package goobf

import (
	"go/ast"
	"go/token"
)

func isTransformCandidate(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	if fd == nil || fd.Body == nil || fd.Name == nil {
		return false
	}
	name := fd.Name.Name
	if name == "" || fd.Recv != nil {
		return false
	}
	if ctx != nil && ctx.isInjectedHelper(f, name) {
		return false
	}
	return true
}

func isTopLevelPrivateFunc(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	if !isTransformCandidate(ctx, f, fd) {
		return false
	}
	name := fd.Name.Name
	return !isExported(name) && !isSpecialFunc(name)
}

func isZeroSignatureFunc(fd *ast.FuncDecl) bool {
	if fd == nil || fd.Type == nil {
		return false
	}
	return fieldListNameCount(fd.Type.Params) == 0 && fieldListNameCount(fd.Type.Results) == 0
}

func isSelfModEligible(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	return isTopLevelPrivateFunc(ctx, f, fd) && isZeroSignatureFunc(fd)
}

func isSplitEligible(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	if !isTransformCandidate(ctx, f, fd) || !isZeroSignatureFunc(fd) || isSpecialFunc(fd.Name.Name) {
		return false
	}
	return !hasUnsafeConstructs(fd.Body, true)
}

func isStateTransformEligible(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	if !isTransformCandidate(ctx, f, fd) {
		return false
	}
	return !hasUnsafeConstructs(fd.Body, true)
}

func isGoroutineEligibleStmt(stmt ast.Stmt) bool {
	switch stmt.(type) {
	case *ast.ExprStmt:
		return true
	default:
		return false
	}
}

func isGoroutineEligible(ctx *passContext, f *ast.File, fd *ast.FuncDecl) bool {
	if !isTransformCandidate(ctx, f, fd) || fd.Body == nil {
		return false
	}
	for _, stmt := range fd.Body.List {
		switch stmt.(type) {
		case *ast.DeferStmt, *ast.GoStmt, *ast.SelectStmt, *ast.LabeledStmt:
			return false
		}
	}
	return true
}

func hasUnsafeConstructs(body *ast.BlockStmt, rejectTopLevelBindings bool) bool {
	if body == nil {
		return true
	}
	if rejectTopLevelBindings {
		for _, stmt := range body.List {
			if introducesBinding(stmt) {
				return true
			}
		}
	}
	unsafe := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.DeferStmt, *ast.GoStmt, *ast.SelectStmt, *ast.LabeledStmt:
			unsafe = true
			return false
		case *ast.ReturnStmt:
			if len(node.Results) > 0 {
				unsafe = true
				return false
			}
		case *ast.BranchStmt:
			if node.Label != nil {
				unsafe = true
				return false
			}
		}
		return !unsafe
	})
	return unsafe
}

func introducesBinding(stmt ast.Stmt) bool {
	switch node := stmt.(type) {
	case *ast.AssignStmt:
		return node.Tok == token.DEFINE
	case *ast.DeclStmt:
		_, ok := node.Decl.(*ast.GenDecl)
		return ok
	case *ast.RangeStmt:
		return node.Tok == token.DEFINE
	case *ast.ForStmt:
		return node.Init != nil
	case *ast.IfStmt:
		return node.Init != nil
	case *ast.SwitchStmt:
		return node.Init != nil
	case *ast.TypeSwitchStmt:
		return node.Init != nil || node.Assign != nil
	}
	return false
}

func fieldListNameCount(fl *ast.FieldList) int {
	if fl == nil {
		return 0
	}
	total := 0
	for _, field := range fl.List {
		if len(field.Names) == 0 {
			total++
			continue
		}
		total += len(field.Names)
	}
	return total
}
