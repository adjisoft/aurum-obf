package goobf

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

const nameChars = "abcdefghijklmnopqrstuvwxyz"

// namePool generates unique, deterministically random short identifiers.
type namePool struct {
	seed    uint64
	counter uint64
	used    map[string]struct{}
}

func newNamePool() *namePool {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var seed uint64
	for i, byt := range b {
		seed |= uint64(byt) << (uint(i) * 8)
	}
	return &namePool{
		seed: seed,
		used: make(map[string]struct{}),
	}
}

// next returns the next unique obfuscated identifier.
// All generated names start with `_x` to avoid collisions with
// user identifiers and satisfy Go's unexported naming conventions.
func (p *namePool) next() string {
	for {
		name := p.generate(p.counter)
		p.counter++
		if _, ok := p.used[name]; !ok {
			if !isGoKeyword(name) {
				p.used[name] = struct{}{}
				return name
			}
		}
	}
}

func (p *namePool) generate(n uint64) string {
	// Mix counter with seed for unpredictable ordering
	v := n ^ (p.seed >> 3) ^ (n * 0x9e3779b97f4a7c15)
	// Build a 4-6 char suffix from base-26
	result := "_x"
	v = v%(26*26*26) + 1
	for v > 0 {
		idx, _ := new(big.Int).DivMod(
			big.NewInt(int64(v)),
			big.NewInt(26),
			new(big.Int),
		)
		rem := int(v) % 26
		result += string(nameChars[rem])
		v = uint64(idx.Int64())
	}
	// Append counter suffix to guarantee uniqueness
	result += fmt.Sprintf("%x", n%0xfff)
	return result
}

// reserve marks a name as used so it will never be assigned to an ident.
func (p *namePool) reserve(name string) {
	p.used[name] = struct{}{}
}

func isGoKeyword(s string) bool {
	switch s {
	case "break", "case", "chan", "const", "continue",
		"default", "defer", "else", "fallthrough", "for",
		"func", "go", "goto", "if", "import",
		"interface", "map", "package", "range", "return",
		"select", "struct", "switch", "type", "var":
		return true
	}
	return false
}
