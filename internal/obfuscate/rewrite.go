package obfuscate

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
)

type packageRewriteResult struct {
	PackageName string
	Rewritten   bool
}

type rewriter struct {
	settings    Settings
	key         []byte
	nextID      uint64
	sensitive   map[string]struct{}
	scanned     int
	urls        int
	secrets     int
	rewritten   int
	verifyPlain map[string]struct{}
}

func newRewriter(settings Settings, key []byte) *rewriter {
	sensitive := make(map[string]struct{}, len(settings.SensitiveStrings))
	for _, item := range settings.SensitiveStrings {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		sensitive[item] = struct{}{}
	}
	return &rewriter{
		settings:    settings,
		key:         key,
		sensitive:   sensitive,
		verifyPlain: map[string]struct{}{},
	}
}

func (r *rewriter) summary() *core.StringObfuscationReport {
	return &core.StringObfuscationReport{
		Mode:              r.settings.Mode,
		ScannedLiterals:   r.scanned,
		RewrittenLiterals: r.rewritten,
		URLProtected:      r.urls,
		SecretProtected:   r.secrets,
	}
}

func (r *rewriter) verifyLiterals() []string {
	out := make([]string, 0, len(r.verifyPlain))
	for item := range r.verifyPlain {
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func (r *rewriter) rewritePackageDir(dir string) (packageRewriteResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return packageRewriteResult{}, fmt.Errorf("read package dir %s: %w", dir, err)
	}
	result := packageRewriteResult{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == helperFileName {
			continue
		}
		path := filepath.Join(dir, name)
		pkgName, rewritten, err := r.rewriteFile(path)
		if err != nil {
			return packageRewriteResult{}, err
		}
		if result.PackageName == "" && pkgName != "" {
			result.PackageName = pkgName
		}
		if rewritten {
			result.Rewritten = true
		}
	}
	return result, nil
}

func (r *rewriter) rewriteFile(path string) (string, bool, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return "", false, fmt.Errorf("read source file %s: %w", path, err)
	}
	if isGeneratedFile(src) {
		return "", false, nil
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return "", false, fmt.Errorf("parse source file %s: %w", path, err)
	}

	changed := false
	for _, decl := range file.Decls {
		declChanged, err := r.rewriteDecl(decl)
		if err != nil {
			return file.Name.Name, false, fmt.Errorf("rewrite %s: %w", path, err)
		}
		if declChanged {
			changed = true
		}
	}
	if !changed {
		return file.Name.Name, false, nil
	}

	var out bytes.Buffer
	if err := format.Node(&out, fset, file); err != nil {
		return file.Name.Name, false, fmt.Errorf("format rewritten source %s: %w", path, err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		return file.Name.Name, false, fmt.Errorf("write rewritten source %s: %w", path, err)
	}
	return file.Name.Name, true, nil
}

func (r *rewriter) rewriteDecl(decl ast.Decl) (bool, error) {
	switch node := decl.(type) {
	case *ast.FuncDecl:
		if node.Body == nil {
			return false, nil
		}
		return r.rewriteBlockStmt(node.Body)
	case *ast.GenDecl:
		return r.rewriteGenDecl(node)
	default:
		return false, nil
	}
}

func (r *rewriter) rewriteGenDecl(decl *ast.GenDecl) (bool, error) {
	if decl.Tok != token.CONST && decl.Tok != token.VAR {
		return false, nil
	}
	changed := false
	targetedConst := false
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		specChanged, specTargeted, err := r.rewriteValueSpec(valueSpec)
		if err != nil {
			return false, err
		}
		if specChanged {
			changed = true
		}
		if specTargeted {
			targetedConst = true
		}
	}
	if decl.Tok == token.CONST && targetedConst {
		if err := validateConstGroupConvertible(decl); err != nil {
			return false, err
		}
		decl.Tok = token.VAR
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewriteValueSpec(spec *ast.ValueSpec) (bool, bool, error) {
	changed := false
	targeted := false
	for i, expr := range spec.Values {
		rewritten, exprChanged, exprTargeted, err := r.rewriteExpr(expr)
		if err != nil {
			return false, false, err
		}
		if exprChanged {
			spec.Values[i] = rewritten
			changed = true
		}
		if exprTargeted {
			targeted = true
		}
	}
	return changed, targeted, nil
}

func (r *rewriter) rewriteBlockStmt(block *ast.BlockStmt) (bool, error) {
	changed := false
	for _, stmt := range block.List {
		stmtChanged, err := r.rewriteStmt(stmt)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	return changed, nil
}

func (r *rewriter) rewriteStmt(stmt ast.Stmt) (bool, error) {
	switch node := stmt.(type) {
	case *ast.AssignStmt:
		return r.rewriteExprList(node.Lhs, node.Rhs)
	case *ast.DeclStmt:
		return r.rewriteDecl(node.Decl)
	case *ast.ExprStmt:
		rewritten, changed, _, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return changed, err
	case *ast.ReturnStmt:
		return r.rewriteResults(node.Results)
	case *ast.GoStmt:
		rewritten, changed, _, err := r.rewriteExpr(node.Call)
		if changed {
			node.Call = rewritten.(*ast.CallExpr)
		}
		return changed, err
	case *ast.DeferStmt:
		rewritten, changed, _, err := r.rewriteExpr(node.Call)
		if changed {
			node.Call = rewritten.(*ast.CallExpr)
		}
		return changed, err
	case *ast.SendStmt:
		return r.rewritePair(&node.Chan, &node.Value)
	case *ast.IncDecStmt:
		rewritten, changed, _, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return changed, err
	case *ast.IfStmt:
		return r.rewriteIfStmt(node)
	case *ast.ForStmt:
		return r.rewriteForStmt(node)
	case *ast.RangeStmt:
		return r.rewriteRangeStmt(node)
	case *ast.SwitchStmt:
		return r.rewriteSwitchStmt(node)
	case *ast.TypeSwitchStmt:
		return r.rewriteTypeSwitchStmt(node)
	case *ast.SelectStmt:
		return r.rewriteBlockStmt(node.Body)
	case *ast.LabeledStmt:
		return r.rewriteStmt(node.Stmt)
	case *ast.BlockStmt:
		return r.rewriteBlockStmt(node)
	case *ast.CaseClause:
		changed, err := r.rewriteResults(node.List)
		if err != nil {
			return false, err
		}
		for _, bodyStmt := range node.Body {
			stmtChanged, err := r.rewriteStmt(bodyStmt)
			if err != nil {
				return false, err
			}
			if stmtChanged {
				changed = true
			}
		}
		return changed, nil
	case *ast.CommClause:
		changed := false
		if node.Comm != nil {
			stmtChanged, err := r.rewriteStmt(node.Comm)
			if err != nil {
				return false, err
			}
			if stmtChanged {
				changed = true
			}
		}
		for _, bodyStmt := range node.Body {
			stmtChanged, err := r.rewriteStmt(bodyStmt)
			if err != nil {
				return false, err
			}
			if stmtChanged {
				changed = true
			}
		}
		return changed, nil
	default:
		return false, nil
	}
}

func (r *rewriter) rewriteIfStmt(node *ast.IfStmt) (bool, error) {
	changed := false
	if node.Init != nil {
		stmtChanged, err := r.rewriteStmt(node.Init)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	if node.Cond != nil {
		rewritten, exprChanged, _, err := r.rewriteExpr(node.Cond)
		if err != nil {
			return false, err
		}
		if exprChanged {
			node.Cond = rewritten
			changed = true
		}
	}
	bodyChanged, err := r.rewriteBlockStmt(node.Body)
	if err != nil {
		return false, err
	}
	if bodyChanged {
		changed = true
	}
	if node.Else != nil {
		stmtChanged, err := r.rewriteStmt(node.Else)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	return changed, nil
}

func (r *rewriter) rewriteForStmt(node *ast.ForStmt) (bool, error) {
	changed := false
	if node.Init != nil {
		stmtChanged, err := r.rewriteStmt(node.Init)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	if node.Cond != nil {
		rewritten, exprChanged, _, err := r.rewriteExpr(node.Cond)
		if err != nil {
			return false, err
		}
		if exprChanged {
			node.Cond = rewritten
			changed = true
		}
	}
	if node.Post != nil {
		stmtChanged, err := r.rewriteStmt(node.Post)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	bodyChanged, err := r.rewriteBlockStmt(node.Body)
	if err != nil {
		return false, err
	}
	if bodyChanged {
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewriteRangeStmt(node *ast.RangeStmt) (bool, error) {
	changed := false
	if node.Key != nil {
		rewritten, exprChanged, _, err := r.rewriteExpr(node.Key)
		if err != nil {
			return false, err
		}
		if exprChanged {
			node.Key = rewritten
			changed = true
		}
	}
	if node.Value != nil {
		rewritten, exprChanged, _, err := r.rewriteExpr(node.Value)
		if err != nil {
			return false, err
		}
		if exprChanged {
			node.Value = rewritten
			changed = true
		}
	}
	rewrittenX, exprChanged, _, err := r.rewriteExpr(node.X)
	if err != nil {
		return false, err
	}
	if exprChanged {
		node.X = rewrittenX
		changed = true
	}
	bodyChanged, err := r.rewriteBlockStmt(node.Body)
	if err != nil {
		return false, err
	}
	if bodyChanged {
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewriteSwitchStmt(node *ast.SwitchStmt) (bool, error) {
	changed := false
	if node.Init != nil {
		stmtChanged, err := r.rewriteStmt(node.Init)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	if node.Tag != nil {
		rewritten, exprChanged, _, err := r.rewriteExpr(node.Tag)
		if err != nil {
			return false, err
		}
		if exprChanged {
			node.Tag = rewritten
			changed = true
		}
	}
	bodyChanged, err := r.rewriteBlockStmt(node.Body)
	if err != nil {
		return false, err
	}
	if bodyChanged {
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewriteTypeSwitchStmt(node *ast.TypeSwitchStmt) (bool, error) {
	changed := false
	if node.Init != nil {
		stmtChanged, err := r.rewriteStmt(node.Init)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	if node.Assign != nil {
		stmtChanged, err := r.rewriteStmt(node.Assign)
		if err != nil {
			return false, err
		}
		if stmtChanged {
			changed = true
		}
	}
	bodyChanged, err := r.rewriteBlockStmt(node.Body)
	if err != nil {
		return false, err
	}
	if bodyChanged {
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewritePair(left *ast.Expr, right *ast.Expr) (bool, error) {
	changed := false
	rewrittenLeft, leftChanged, _, err := r.rewriteExpr(*left)
	if err != nil {
		return false, err
	}
	if leftChanged {
		*left = rewrittenLeft
		changed = true
	}
	rewrittenRight, rightChanged, _, err := r.rewriteExpr(*right)
	if err != nil {
		return false, err
	}
	if rightChanged {
		*right = rewrittenRight
		changed = true
	}
	return changed, nil
}

func (r *rewriter) rewriteResults(items []ast.Expr) (bool, error) {
	changed := false
	for i, expr := range items {
		rewritten, exprChanged, _, err := r.rewriteExpr(expr)
		if err != nil {
			return false, err
		}
		if exprChanged {
			items[i] = rewritten
			changed = true
		}
	}
	return changed, nil
}

func (r *rewriter) rewriteExprList(lhs []ast.Expr, rhs []ast.Expr) (bool, error) {
	changed := false
	for i, expr := range lhs {
		rewritten, exprChanged, _, err := r.rewriteExpr(expr)
		if err != nil {
			return false, err
		}
		if exprChanged {
			lhs[i] = rewritten
			changed = true
		}
	}
	for i, expr := range rhs {
		rewritten, exprChanged, _, err := r.rewriteExpr(expr)
		if err != nil {
			return false, err
		}
		if exprChanged {
			rhs[i] = rewritten
			changed = true
		}
	}
	return changed, nil
}

func (r *rewriter) rewriteExpr(expr ast.Expr) (ast.Expr, bool, bool, error) {
	switch node := expr.(type) {
	case *ast.BasicLit:
		return r.rewriteBasicLit(node)
	case *ast.BinaryExpr:
		left, leftChanged, leftTargeted, err := r.rewriteExpr(node.X)
		if err != nil {
			return expr, false, false, err
		}
		right, rightChanged, rightTargeted, err := r.rewriteExpr(node.Y)
		if err != nil {
			return expr, false, false, err
		}
		if leftChanged {
			node.X = left
		}
		if rightChanged {
			node.Y = right
		}
		return node, leftChanged || rightChanged, leftTargeted || rightTargeted, nil
	case *ast.CallExpr:
		changed := false
		targeted := false
		fun, funChanged, funTargeted, err := r.rewriteExpr(node.Fun)
		if err != nil {
			return expr, false, false, err
		}
		if funChanged {
			node.Fun = fun
			changed = true
		}
		targeted = targeted || funTargeted
		for i, arg := range node.Args {
			rewritten, argChanged, argTargeted, err := r.rewriteExpr(arg)
			if err != nil {
				return expr, false, false, err
			}
			if argChanged {
				node.Args[i] = rewritten
				changed = true
			}
			targeted = targeted || argTargeted
		}
		return node, changed, targeted, nil
	case *ast.CompositeLit:
		changed := false
		targeted := false
		for i, elt := range node.Elts {
			switch item := elt.(type) {
			case ast.Expr:
				rewritten, eltChanged, eltTargeted, err := r.rewriteExpr(item)
				if err != nil {
					return expr, false, false, err
				}
				if eltChanged {
					node.Elts[i] = rewritten
					changed = true
				}
				targeted = targeted || eltTargeted
			case *ast.KeyValueExpr:
				key, keyChanged, keyTargeted, err := r.rewriteExpr(item.Key)
				if err != nil {
					return expr, false, false, err
				}
				value, valueChanged, valueTargeted, err := r.rewriteExpr(item.Value)
				if err != nil {
					return expr, false, false, err
				}
				if keyChanged {
					item.Key = key
					changed = true
				}
				if valueChanged {
					item.Value = value
					changed = true
				}
				targeted = targeted || keyTargeted || valueTargeted
			}
		}
		return node, changed, targeted, nil
	case *ast.KeyValueExpr:
		key, keyChanged, keyTargeted, err := r.rewriteExpr(node.Key)
		if err != nil {
			return expr, false, false, err
		}
		value, valueChanged, valueTargeted, err := r.rewriteExpr(node.Value)
		if err != nil {
			return expr, false, false, err
		}
		if keyChanged {
			node.Key = key
		}
		if valueChanged {
			node.Value = value
		}
		return node, keyChanged || valueChanged, keyTargeted || valueTargeted, nil
	case *ast.IndexExpr:
		x, xChanged, xTargeted, err := r.rewriteExpr(node.X)
		if err != nil {
			return expr, false, false, err
		}
		index, indexChanged, indexTargeted, err := r.rewriteExpr(node.Index)
		if err != nil {
			return expr, false, false, err
		}
		if xChanged {
			node.X = x
		}
		if indexChanged {
			node.Index = index
		}
		return node, xChanged || indexChanged, xTargeted || indexTargeted, nil
	case *ast.IndexListExpr:
		changed := false
		targeted := false
		x, xChanged, xTargeted, err := r.rewriteExpr(node.X)
		if err != nil {
			return expr, false, false, err
		}
		if xChanged {
			node.X = x
			changed = true
		}
		targeted = targeted || xTargeted
		for i, idx := range node.Indices {
			rewritten, idxChanged, idxTargeted, err := r.rewriteExpr(idx)
			if err != nil {
				return expr, false, false, err
			}
			if idxChanged {
				node.Indices[i] = rewritten
				changed = true
			}
			targeted = targeted || idxTargeted
		}
		return node, changed, targeted, nil
	case *ast.SliceExpr:
		changed := false
		targeted := false
		x, xChanged, xTargeted, err := r.rewriteExpr(node.X)
		if err != nil {
			return expr, false, false, err
		}
		if xChanged {
			node.X = x
			changed = true
		}
		targeted = targeted || xTargeted
		if node.Low != nil {
			rewritten, lowChanged, lowTargeted, err := r.rewriteExpr(node.Low)
			if err != nil {
				return expr, false, false, err
			}
			if lowChanged {
				node.Low = rewritten
				changed = true
			}
			targeted = targeted || lowTargeted
		}
		if node.High != nil {
			rewritten, highChanged, highTargeted, err := r.rewriteExpr(node.High)
			if err != nil {
				return expr, false, false, err
			}
			if highChanged {
				node.High = rewritten
				changed = true
			}
			targeted = targeted || highTargeted
		}
		if node.Max != nil {
			rewritten, maxChanged, maxTargeted, err := r.rewriteExpr(node.Max)
			if err != nil {
				return expr, false, false, err
			}
			if maxChanged {
				node.Max = rewritten
				changed = true
			}
			targeted = targeted || maxTargeted
		}
		return node, changed, targeted, nil
	case *ast.ParenExpr:
		rewritten, changed, targeted, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return node, changed, targeted, err
	case *ast.UnaryExpr:
		rewritten, changed, targeted, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return node, changed, targeted, err
	case *ast.StarExpr:
		rewritten, changed, targeted, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return node, changed, targeted, err
	case *ast.SelectorExpr:
		rewritten, changed, targeted, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return node, changed, targeted, err
	case *ast.TypeAssertExpr:
		rewritten, changed, targeted, err := r.rewriteExpr(node.X)
		if changed {
			node.X = rewritten
		}
		return node, changed, targeted, err
	case *ast.FuncLit:
		changed, err := r.rewriteBlockStmt(node.Body)
		return node, changed, changed, err
	default:
		return expr, false, false, nil
	}
}

func (r *rewriter) rewriteBasicLit(node *ast.BasicLit) (ast.Expr, bool, bool, error) {
	if node.Kind != token.STRING {
		return node, false, false, nil
	}
	r.scanned++
	value, err := strconv.Unquote(node.Value)
	if err != nil {
		return node, false, false, fmt.Errorf("unquote string literal %s: %w", node.Value, err)
	}
	kind, ok := r.classify(value)
	if !ok {
		return node, false, false, nil
	}
	nonce, err := randomBytes(16)
	if err != nil {
		return node, false, false, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := EncryptString(value, r.key, nonce)
	r.nextID++
	r.rewritten++
	if kind == "url" {
		r.urls++
	} else {
		r.secrets++
	}
	r.verifyPlain[value] = struct{}{}
	return callExpr(r.nextID, nonce, ciphertext), true, true, nil
}

func (r *rewriter) classify(value string) (string, bool) {
	if r.settings.AutoProtectURLs && (strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://")) {
		return "url", true
	}
	_, ok := r.sensitive[value]
	if ok {
		return "secret", true
	}
	return "", false
}

func callExpr(id uint64, nonce, ciphertext []byte) ast.Expr {
	return &ast.CallExpr{
		Fun: ast.NewIdent("__aurumObfString"),
		Args: []ast.Expr{
			&ast.BasicLit{Kind: token.INT, Value: strconv.FormatUint(id, 10)},
			byteSliceExpr(nonce),
			byteSliceExpr(ciphertext),
		},
	}
}

func byteSliceExpr(data []byte) ast.Expr {
	elts := make([]ast.Expr, 0, len(data))
	for _, b := range data {
		elts = append(elts, &ast.BasicLit{Kind: token.INT, Value: strconv.Itoa(int(b))})
	}
	return &ast.CompositeLit{
		Type: &ast.ArrayType{Elt: ast.NewIdent("byte")},
		Elts: elts,
	}
}

func validateConstGroupConvertible(decl *ast.GenDecl) error {
	for _, spec := range decl.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			return fmt.Errorf("string obfuscation cannot rewrite non-value const specs")
		}
		if len(valueSpec.Values) == 0 {
			return fmt.Errorf("string obfuscation cannot rewrite implicit const values")
		}
		for _, expr := range valueSpec.Values {
			if containsIota(expr) {
				return fmt.Errorf("string obfuscation cannot rewrite const declarations that use iota")
			}
		}
	}
	return nil
}

func containsIota(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		ident, ok := node.(*ast.Ident)
		if ok && ident.Name == "iota" {
			found = true
			return false
		}
		return !found
	})
	return found
}

func isGeneratedFile(src []byte) bool {
	text := string(src)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package ") {
			break
		}
		if strings.Contains(line, "Code generated") && strings.Contains(line, "DO NOT EDIT") {
			return true
		}
	}
	return false
}
