package obfuscate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

const helperFileName = "zz_aurum_obf_gen.go"

func randomBytes(size int) ([]byte, error) {
	out := make([]byte, size)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return out, nil
}

func EncryptString(plain string, key, nonce []byte) []byte {
	return xorKeystream([]byte(plain), key, nonce)
}

func DecryptBytes(ciphertext, key, nonce []byte) []byte {
	return xorKeystream(ciphertext, key, nonce)
}

func xorKeystream(in, key, nonce []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	var counter uint64
	var offset int
	for offset < len(in) {
		h := sha256.New()
		h.Write(key)
		h.Write(nonce)
		var counterBytes [8]byte
		binary.LittleEndian.PutUint64(counterBytes[:], counter)
		h.Write(counterBytes[:])
		block := h.Sum(nil)
		for i := 0; i < len(block) && offset < len(in); i++ {
			out[offset] = in[offset] ^ block[i]
			offset++
		}
		counter++
	}
	return out
}

func helperSource(pkg string, key []byte) string {
	return fmt.Sprintf(`package %s

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

var __aurumObfCache sync.Map
var __aurumObfKey = []byte{%s}

func __aurumObfString(id uint64, nonce []byte, data []byte) string {
	if cached, ok := __aurumObfCache.Load(id); ok {
		return cached.(string)
	}
	plain := __aurumObfXOR(data, nonce)
	value := string(plain)
	actual, _ := __aurumObfCache.LoadOrStore(id, value)
	return actual.(string)
}

func __aurumObfXOR(data []byte, nonce []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	out := make([]byte, len(data))
	var counter uint64
	var offset int
	for offset < len(data) {
		h := sha256.New()
		h.Write(__aurumObfKey)
		h.Write(nonce)
		var counterBytes [8]byte
		binary.LittleEndian.PutUint64(counterBytes[:], counter)
		h.Write(counterBytes[:])
		block := h.Sum(nil)
		for i := 0; i < len(block) && offset < len(data); i++ {
			out[offset] = data[offset] ^ block[i]
			offset++
		}
		counter++
	}
	return out
}
`, pkg, bytesLiteral(key))
}

func bytesLiteral(in []byte) string {
	if len(in) == 0 {
		return ""
	}
	parts := make([]string, 0, len(in))
	for _, b := range in {
		parts = append(parts, fmt.Sprintf("%d", b))
	}
	return strings.Join(parts, ", ")
}
