package goobf

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"go/ast"
	"go/token"
	"strconv"
)

// generateStrKey creates a fresh random 32-byte XOR key for string encoding.
func generateStrKey() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return key
}

// xorEncrypt XOR-encrypts data using a SHA-256 counter-CTR stream derived from key+nonce.
func xorEncrypt(plain, key, nonce []byte) []byte {
	if len(plain) == 0 {
		return nil
	}
	out := make([]byte, len(plain))
	var counter uint64
	var offset int
	for offset < len(plain) {
		h := sha256.New()
		h.Write(key)
		h.Write(nonce)
		var cb [8]byte
		binary.LittleEndian.PutUint64(cb[:], counter)
		h.Write(cb[:])
		block := h.Sum(nil)
		for i := 0; i < len(block) && offset < len(plain); i++ {
			out[offset] = plain[offset] ^ block[i]
			offset++
		}
		counter++
	}
	return out
}

// randomNonce generates a fresh random nonce of the given size.
func randomNonce(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

// bytesLiteral returns a Go source representation of a byte-slice literal, e.g. []byte{1,2,3}.
func bytesLiteral(data []byte) ast.Expr {
	elts := make([]ast.Expr, len(data))
	for i, b := range data {
		elts[i] = &ast.BasicLit{Kind: token.INT, Value: strconv.Itoa(int(b))}
	}
	return &ast.CompositeLit{
		Type: &ast.ArrayType{Elt: ast.NewIdent("byte")},
		Elts: elts,
	}
}

// uint64Lit returns an AST int literal for v.
func uint64Lit(v uint64) *ast.BasicLit {
	return &ast.BasicLit{Kind: token.INT, Value: strconv.FormatUint(v, 10)}
}

// strLit returns an AST string literal for s.
func strLit(s string) *ast.BasicLit {
	return &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(s)}
}

// makeCallExpr builds a simple call expression: funcName(args...).
func makeCallExpr(funcName string, args ...ast.Expr) *ast.CallExpr {
	return &ast.CallExpr{Fun: ast.NewIdent(funcName), Args: args}
}

// makeSelectorCall builds pkg.Func(args...).
func makeSelectorCall(pkg, fn string, args ...ast.Expr) *ast.CallExpr {
	return &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent(pkg),
			Sel: ast.NewIdent(fn),
		},
		Args: args,
	}
}

// intLit returns an AST int literal for v.
func intLit(v int) *ast.BasicLit {
	return &ast.BasicLit{Kind: token.INT, Value: strconv.Itoa(v)}
}
