package engine

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/adjisoft/aurum-obf/internal/core"
)

type PEInfo struct {
	Format           string                `json:"format"`
	Machine          string                `json:"machine"`
	EntryPoint       uint32                `json:"entry_point"`
	Characteristics  uint16                `json:"characteristics"`
	NumberOfSections int                   `json:"number_of_sections"`
	Sections         []core.SectionSummary `json:"sections"`
	Imports          []string              `json:"imports"`
}

type IntegritySeal struct {
	Machine            string
	SectionCount       int
	ImportCount        int
	EntryPoint         uint32
	SealedSections     []string
	HeaderSHA256       string
	SectionTableSHA256 string
	ImportTableSHA256  string
	TextSHA256         string
	RDataSHA256        string
}

func InspectPE(path string) (PEInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PEInfo{}, err
	}
	return InspectPEBytes(data)
}

func InspectPEBytes(data []byte) (PEInfo, error) {
	file, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return PEInfo{}, fmt.Errorf("inspect PE: %w", err)
	}

	info := PEInfo{
		Format:           "pe",
		Machine:          machineName(file.FileHeader.Machine),
		Characteristics:  file.FileHeader.Characteristics,
		NumberOfSections: len(file.Sections),
	}

	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		info.EntryPoint = header.AddressOfEntryPoint
	case *pe.OptionalHeader64:
		info.EntryPoint = header.AddressOfEntryPoint
	}

	for _, section := range file.Sections {
		info.Sections = append(info.Sections, core.SectionSummary{
			Name:            section.Name,
			VirtualSize:     section.VirtualSize,
			RawSize:         section.Size,
			Characteristics: section.Characteristics,
		})
	}

	if syms, err := file.ImportedSymbols(); err == nil {
		info.Imports = uniqueSorted(syms)
	}
	return info, nil
}

func BuildIntegritySeal(data []byte) (IntegritySeal, error) {
	file, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return IntegritySeal{}, fmt.Errorf("inspect PE: %w", err)
	}
	info, err := InspectPEBytes(data)
	if err != nil {
		return IntegritySeal{}, err
	}
	peOffset, err := peOffset(data)
	if err != nil {
		return IntegritySeal{}, err
	}
	sectionTableOffset := peOffset + 4 + 20 + int(file.FileHeader.SizeOfOptionalHeader)
	sectionTableSize := len(file.Sections) * 40
	if sectionTableOffset < 0 || sectionTableOffset+sectionTableSize > len(data) {
		return IntegritySeal{}, fmt.Errorf("inspect PE: invalid section table bounds")
	}

	seal := IntegritySeal{
		Machine:            info.Machine,
		SectionCount:       info.NumberOfSections,
		ImportCount:        len(info.Imports),
		EntryPoint:         info.EntryPoint,
		HeaderSHA256:       digestPEBytes(headerBytes(file, data)),
		SectionTableSHA256: digestPEBytes(data[sectionTableOffset : sectionTableOffset+sectionTableSize]),
		ImportTableSHA256:  digestPEBytes(importTableBytes(file, data)),
	}

	if digest, ok := sectionDigest(file, data, ".text"); ok {
		seal.TextSHA256 = digest
		seal.SealedSections = append(seal.SealedSections, ".text")
	}
	if digest, ok := sectionDigest(file, data, ".rdata"); ok {
		seal.RDataSHA256 = digest
		seal.SealedSections = append(seal.SealedSections, ".rdata")
	}
	return seal, nil
}

func headerBytes(file *pe.File, data []byte) []byte {
	size := 0
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		size = int(header.SizeOfHeaders)
	case *pe.OptionalHeader64:
		size = int(header.SizeOfHeaders)
	}
	if size <= 0 || size > len(data) {
		size = min(len(data), 512)
	}
	return data[:size]
}

func importTableBytes(file *pe.File, data []byte) []byte {
	var dir pe.DataDirectory
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(header.DataDirectory) <= 1 {
			return nil
		}
		dir = header.DataDirectory[1]
	case *pe.OptionalHeader64:
		if len(header.DataDirectory) <= 1 {
			return nil
		}
		dir = header.DataDirectory[1]
	default:
		return nil
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return nil
	}
	offset, ok := rvaToOffset(file, dir.VirtualAddress)
	if !ok {
		return nil
	}
	end := offset + int(dir.Size)
	if offset < 0 || end > len(data) || end < offset {
		return nil
	}
	return data[offset:end]
}

func sectionDigest(file *pe.File, data []byte, name string) (string, bool) {
	for _, section := range file.Sections {
		if strings.TrimSpace(section.Name) != name {
			continue
		}
		start := int(section.Offset)
		end := start + int(section.Size)
		if start < 0 || end > len(data) || end < start {
			return "", false
		}
		return digestPEBytes(data[start:end]), true
	}
	return "", false
}

func rvaToOffset(file *pe.File, rva uint32) (int, bool) {
	for _, section := range file.Sections {
		start := section.VirtualAddress
		end := start + max32(section.VirtualSize, section.Size)
		if rva < start || rva >= end {
			continue
		}
		return int(section.Offset + (rva - start)), true
	}
	return 0, false
}

func peOffset(data []byte) (int, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return 0, fmt.Errorf("inspect PE: invalid DOS header")
	}
	offset := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if offset < 0 || offset+4 > len(data) {
		return 0, fmt.Errorf("inspect PE: invalid PE header offset")
	}
	if string(data[offset:offset+4]) != "PE\x00\x00" {
		return 0, fmt.Errorf("inspect PE: invalid PE signature")
	}
	return offset, nil
}

func digestPEBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func machineName(machine uint16) string {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "386"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	default:
		return fmt.Sprintf("0x%X", machine)
	}
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}
