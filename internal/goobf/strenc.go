package goobf

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// passStrEncode encrypts all string literals in all files and injects a decoder helper.
func passStrEncode(ctx *passContext, files []*ast.File) error {
	helperName := ctx.pool.next()
	xorFuncName := ctx.pool.next()
	keyVarName := ctx.pool.next()

	var encCount int
	var needsHelper bool
	var helperFile *ast.File

	for i, f := range files {
		fileEncoded, err := encodeStringsInFile(ctx, f, helperName, &encCount)
		if err != nil {
			return fmt.Errorf("string encode file %d: %w", i, err)
		}
		if fileEncoded && !needsHelper {
			needsHelper = true
			helperFile = f
		}
	}

	if needsHelper && helperFile != nil {
		injectStringHelper(helperFile, helperName, xorFuncName, keyVarName, ctx.strKey)
		ctx.registerInjectedHelper(helperFile, helperName)
		ctx.registerInjectedHelper(helperFile, xorFuncName)
		ensureImport(helperFile, "crypto/sha256", "")
		ensureImport(helperFile, "encoding/binary", "")
		ensureImport(helperFile, "sync", "")
	}

	ctx.stringsEncoded += encCount
	return nil
}

// encodeStringsInFile walks the AST and replaces string literals with decode calls.
func encodeStringsInFile(ctx *passContext, f *ast.File, decoderFunc string, count *int) (bool, error) {
	changed := false
	var id uint64

	rewriteExpr := func(expr *ast.Expr) {
		lit, ok := (*expr).(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		raw := lit.Value
		value := unquoteGoString(raw)
		if value == "" {
			return
		}
		nonce := randomNonce(16)
		ciphertext := xorEncrypt([]byte(value), ctx.strKey, nonce)
		*expr = &ast.CallExpr{
			Fun: ast.NewIdent(decoderFunc),
			Args: []ast.Expr{
				uint64Lit(id),
				bytesLiteral(nonce),
				bytesLiteral(ciphertext),
			},
		}
		id++
		*count++
		changed = true
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.GenDecl:
			switch node.Tok {
			case token.CONST, token.VAR:
				rewrote := false
				for _, spec := range node.Specs {
					valueSpec, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					before := changed
					for i := range valueSpec.Values {
						rewriteExpr(&valueSpec.Values[i])
					}
					if changed != before {
						rewrote = true
					}
				}
				if rewrote && node.Tok == token.CONST {
					node.Tok = token.VAR
				}
				return false
			}
		case *ast.AssignStmt:
			for i := range node.Rhs {
				rewriteExpr(&node.Rhs[i])
			}
		case *ast.ReturnStmt:
			for i := range node.Results {
				rewriteExpr(&node.Results[i])
			}
		case *ast.CallExpr:
			for i := range node.Args {
				rewriteExpr(&node.Args[i])
			}
		case *ast.KeyValueExpr:
			rewriteExpr(&node.Value)
		case *ast.CompositeLit:
			for i := range node.Elts {
				rewriteExpr(&node.Elts[i])
			}
		case *ast.BinaryExpr:
			rewriteExpr(&node.X)
			rewriteExpr(&node.Y)
		case *ast.SendStmt:
			rewriteExpr(&node.Value)
		}
		return true
	})
	return changed, nil
}

// injectStringHelper appends the decoder infrastructure to file f.
func injectStringHelper(f *ast.File, decoderName, xorFuncName, keyVarName string, key []byte) {
	keyElts := make([]ast.Expr, len(key))
	for i, b := range key {
		keyElts[i] = intLit(int(b))
	}

	// var _key = []byte{...}
	keyDecl := &ast.GenDecl{
		Tok: token.VAR,
		Specs: []ast.Spec{
			&ast.ValueSpec{
				Names: []*ast.Ident{ast.NewIdent(keyVarName)},
				Values: []ast.Expr{
					&ast.CompositeLit{
						Type: &ast.ArrayType{Elt: ast.NewIdent("byte")},
						Elts: keyElts,
					},
				},
			},
		},
	}

	cacheVarName := "_c" + xorFuncName
	// var _cache sync.Map
	cacheDecl := &ast.GenDecl{
		Tok: token.VAR,
		Specs: []ast.Spec{
			&ast.ValueSpec{
				Names: []*ast.Ident{ast.NewIdent(cacheVarName)},
				Type: &ast.SelectorExpr{
					X:   ast.NewIdent("sync"),
					Sel: ast.NewIdent("Map"),
				},
			},
		},
	}

	// Decoder and XOR function source
	decoderSrc := fmt.Sprintf(`package p
func %s(id uint64, nonce []byte, data []byte) string {
	if v, ok := %s.Load(id); ok { return v.(string) }
	plain := %s(data, nonce)
	v, _ := %s.LoadOrStore(id, string(plain))
	return v.(string)
}`, decoderName, cacheVarName, xorFuncName, cacheVarName)

	xorSrc := fmt.Sprintf(`package p
func %s(data []byte, nonce []byte) []byte {
	if len(data) == 0 { return nil }
	out := make([]byte, len(data))
	var counter uint64
	var offset int
	for offset < len(data) {
		h := sha256.New()
		h.Write(%s)
		h.Write(nonce)
		var cb [8]byte
		binary.LittleEndian.PutUint64(cb[:], counter)
		h.Write(cb[:])
		block := h.Sum(nil)
		for i := 0; i < len(block) && offset < len(data); i++ {
			out[offset] = data[offset] ^ block[i]
			offset++
		}
		counter++
	}
	return out
}`, xorFuncName, keyVarName)

	fset := token.NewFileSet()
	decoderDecl := parseTopLevelFuncWithFset(fset, decoderSrc)
	xorDecl := parseTopLevelFuncWithFset(fset, xorSrc)
	f.Decls = append(f.Decls, keyDecl, cacheDecl, decoderDecl, xorDecl)
}

// parseTopLevelFuncWithFset parses one function declaration from src.
func parseTopLevelFuncWithFset(fset *token.FileSet, src string) ast.Decl {
	f, err := parseFileStr(fset, src)
	if err != nil || len(f.Decls) == 0 {
		return &ast.BadDecl{}
	}
	return f.Decls[0]
}

// unquoteGoString returns the logical string value of a Go string literal token.
func unquoteGoString(s string) string {
	if len(s) < 2 {
		return ""
	}
	if strings.HasPrefix(s, "`") {
		return strings.Trim(s, "`")
	}
	// Double-quoted: strip surrounding quotes and unescape common sequences
	inner := s[1 : len(s)-1]
	inner = strings.ReplaceAll(inner, `\n`, "\n")
	inner = strings.ReplaceAll(inner, `\t`, "\t")
	inner = strings.ReplaceAll(inner, `\r`, "\r")
	inner = strings.ReplaceAll(inner, `\\`, "\\")
	inner = strings.ReplaceAll(inner, `\"`, "\"")
	return inner
}
