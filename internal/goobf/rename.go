package goobf

import (
	"go/ast"
	"go/token"
	"strings"
)

// passRename renames all non-exported, non-special identifiers across all files
// in the compilation unit. It uses a two-phase approach:
//  1. Collect all declarations (functions, vars, types, params, labels).
//  2. Walk all usages and replace with the mapped name.
func passRename(ctx *passContext, files []*ast.File) error {
	// Phase 1: collect and map declarable names
	collector := &renameCollector{
		ctx:  ctx,
		decls: make(map[*ast.Object]string),
	}
	for _, f := range files {
		collector.collectFile(f)
	}
	// Phase 2: rewrite all identifiers
	for _, f := range files {
		rewriteIdents(f, collector.decls)
	}
	ctx.identRenamed = len(collector.decls)
	return nil
}

type renameCollector struct {
	ctx   *passContext
	decls map[*ast.Object]string
}

func (c *renameCollector) collectFile(f *ast.File) {
	// Reserve the package name
	c.ctx.pool.reserve(f.Name.Name)

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			c.handleFuncDecl(node)
		case *ast.GenDecl:
			c.handleGenDecl(node)
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if ident, ok := lhs.(*ast.Ident); ok {
						c.mapIdent(ident)
					}
				}
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				if ident, ok := node.Key.(*ast.Ident); ok {
					c.mapIdent(ident)
				}
				if node.Value != nil {
					if ident, ok := node.Value.(*ast.Ident); ok {
						c.mapIdent(ident)
					}
				}
			}
		}
		return true
	})
}

func (c *renameCollector) handleFuncDecl(node *ast.FuncDecl) {
	name := node.Name.Name
	// Never rename: exported, init, main, blank
	if isSpecialFunc(name) || isExported(name) {
		return
	}
	c.mapIdent(node.Name)
	// Rename parameters and results
	if node.Type != nil {
		c.collectFieldList(node.Type.Params)
		c.collectFieldList(node.Type.Results)
	}
	// Rename receiver
	if node.Recv != nil {
		c.collectFieldList(node.Recv)
	}
}

func (c *renameCollector) handleGenDecl(node *ast.GenDecl) {
	for _, spec := range node.Specs {
		switch s := spec.(type) {
		case *ast.ValueSpec:
			for _, name := range s.Names {
				if !isExported(name.Name) && name.Name != "_" {
					c.mapIdent(name)
				}
			}
		case *ast.TypeSpec:
			if !isExported(s.Name.Name) {
				c.mapIdent(s.Name)
			}
		}
	}
}

func (c *renameCollector) collectFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		for _, name := range field.Names {
			if name.Name != "_" {
				c.mapIdent(name)
			}
		}
	}
}

func (c *renameCollector) mapIdent(ident *ast.Ident) {
	if ident == nil || ident.Obj == nil {
		return
	}
	if _, already := c.decls[ident.Obj]; already {
		return
	}
	if isSpecialFunc(ident.Name) || isExported(ident.Name) || ident.Name == "_" {
		return
	}
	newName := c.ctx.pool.next()
	c.decls[ident.Obj] = newName
	ident.Name = newName
}

// rewriteIdents does a second pass to rewrite all usages that share an *ast.Object.
func rewriteIdents(f *ast.File, decls map[*ast.Object]string) {
	ast.Inspect(f, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if ident.Obj == nil {
			return true
		}
		if newName, ok := decls[ident.Obj]; ok {
			ident.Name = newName
		}
		return true
	})
}

func isSpecialFunc(name string) bool {
	return name == "main" || name == "init" || name == "_"
}

func isExported(name string) bool {
	if name == "" {
		return false
	}
	first := rune(name[0])
	return first >= 'A' && first <= 'Z'
}

// passStripComments removes all comments from all files.
func passStripComments(files []*ast.File) {
	for _, f := range files {
		f.Comments = nil
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncDecl:
				node.Doc = nil
			case *ast.GenDecl:
				node.Doc = nil
			case *ast.Field:
				node.Doc = nil
				node.Comment = nil
			case *ast.ValueSpec:
				node.Doc = nil
				node.Comment = nil
			case *ast.TypeSpec:
				node.Doc = nil
				node.Comment = nil
			}
			return true
		})
	}
}

func isBlankIdent(ident *ast.Ident) bool {
	return ident == nil || ident.Name == "_"
}

func joinImportPaths(files []*ast.File) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range files {
		for _, imp := range f.Imports {
			if imp.Path == nil {
				continue
			}
			path := strings.Trim(imp.Path.Value, `"`)
			if _, ok := seen[path]; !ok {
				seen[path] = struct{}{}
				out = append(out, path)
			}
		}
	}
	return out
}

// ensureImport adds an import to f if it is not already present.
func ensureImport(f *ast.File, pkg, alias string) {
	for _, imp := range f.Imports {
		if imp.Path.Value == `"`+pkg+`"` {
			return
		}
	}
	spec := &ast.ImportSpec{
		Path: &ast.BasicLit{Kind: token.STRING, Value: `"` + pkg + `"`},
	}
	if alias != "" {
		spec.Name = ast.NewIdent(alias)
	}
	// Inject into the first GenDecl(IMPORT) or add a new one
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && gd.Tok == token.IMPORT {
			gd.Specs = append(gd.Specs, spec)
			f.Imports = append(f.Imports, spec)
			return
		}
	}
	// Add a new import decl at the top (after package clause)
	newDecl := &ast.GenDecl{
		Tok:    token.IMPORT,
		Lparen: token.Pos(1),
		Specs:  []ast.Spec{spec},
	}
	f.Decls = append([]ast.Decl{newDecl}, f.Decls...)
	f.Imports = append(f.Imports, spec)
}
