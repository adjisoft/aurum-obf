package goobf

import (
	"go/ast"
	"go/token"
	"os"
)

// parseTopLevelFunc parses a minimal Go source containing one func decl and returns that decl.
// This is a convenience wrapper around parseTopLevelFuncWithFset.
func parseTopLevelFunc(src string) ast.Decl {
	fset := token.NewFileSet()
	return parseTopLevelFuncWithFset(fset, src)
}

// callStmt wraps a *ast.CallExpr into an *ast.ExprStmt to satisfy ast.Stmt.
func callStmt(call *ast.CallExpr) *ast.ExprStmt {
	return &ast.ExprStmt{X: call}
}

// statSys returns true if path is a directory, false if it's a file. Error if not found.
func statSys(path string) (isDir bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}
