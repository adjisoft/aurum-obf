package goobf

import (
	"go/ast"
	"go/parser"
	"go/token"
)

// parseFileStr is a helper used to parse a snippet for injection.
func parseFileStr(fset *token.FileSet, src string) (*ast.File, error) {
	return parser.ParseFile(fset, "<inject>", src, 0)
}

// passConstObf replaces integer literal leaves with bit-manipulation
// expressions to hinder static analysis. We use explicit recursive
// descent (NOT ast.Inspect) to avoid visiting newly-created AST nodes.
func passConstObf(_ *passContext, files []*ast.File) error {
	for _, f := range files {
		replaceIntsInFile(f)
	}
	return nil
}

func replaceIntsInFile(f *ast.File) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				replaceIntsInBlock(d.Body)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, v := range vs.Values {
						if r := obfIntLit(v); r != nil {
							vs.Values[i] = r
						}
					}
				}
			}
		}
	}
}

func replaceIntsInBlock(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	for _, stmt := range block.List {
		replaceIntsInStmt(stmt)
	}
}

func replaceIntsInStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		for i, rhs := range s.Rhs {
			if r := obfIntLit(rhs); r != nil {
				s.Rhs[i] = r
			}
		}
	case *ast.ReturnStmt:
		for i, res := range s.Results {
			if r := obfIntLit(res); r != nil {
				s.Results[i] = r
			}
		}
	case *ast.BlockStmt:
		replaceIntsInBlock(s)
	case *ast.IfStmt:
		replaceIntsInBlock(s.Body)
		if s.Else != nil {
			replaceIntsInStmt(s.Else)
		}
	case *ast.ForStmt:
		replaceIntsInBlock(s.Body)
	case *ast.RangeStmt:
		replaceIntsInBlock(s.Body)
	case *ast.SwitchStmt:
		replaceIntsInBlock(s.Body)
	case *ast.CaseClause:
		for _, bStmt := range s.Body {
			replaceIntsInStmt(bStmt)
		}
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, v := range vs.Values {
						if r := obfIntLit(v); r != nil {
							vs.Values[i] = r
						}
					}
				}
			}
		}
	}
}

// obfIntLit replaces an integer literal with a bit-manipulation expression.
// Returns nil if expr is not an integer literal.
func obfIntLit(expr ast.Expr) ast.Expr {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return nil
	}
	// Identity: n → ((n >> 1) << 1) | (n & 1)
	return &ast.ParenExpr{
		X: &ast.BinaryExpr{
			X: &ast.ParenExpr{X: &ast.BinaryExpr{
				X:  &ast.ParenExpr{X: &ast.BinaryExpr{X: lit, Op: token.SHR, Y: intLit(1)}},
				Op: token.SHL,
				Y:  intLit(1),
			}},
			Op: token.OR,
			Y: &ast.ParenExpr{X: &ast.BinaryExpr{
				X:  lit,
				Op: token.AND,
				Y:  intLit(1),
			}},
		},
	}
}
