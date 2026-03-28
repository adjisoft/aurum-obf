package manifest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/adjisoft/aurum-obf/internal/core"
)

const overlayMagic = "AURUMOBFv1!"
const footerSize = len(overlayMagic) + 8 + sha256.Size

type Metadata struct {
	Schema              string                        `json:"schema"`
	ToolVersion         string                        `json:"tool_version"`
	CreatedAt           string                        `json:"created_at"`
	Profile             string                        `json:"profile"`
	TargetPlatform      string                        `json:"target_platform"`
	PayloadSHA256       string                        `json:"payload_sha256"`
	PayloadSize         int64                         `json:"payload_size"`
	Machine             string                        `json:"machine,omitempty"`
	SectionCount        int                           `json:"section_count"`
	ImportCount         int                           `json:"import_count"`
	Config              any                           `json:"config,omitempty"`
	AppliedProtections  []string                      `json:"applied_protections,omitempty"`
	Passes              any                           `json:"passes,omitempty"`
	Warnings            []string                      `json:"warnings,omitempty"`
	UnsupportedRequests []string                      `json:"unsupported_requests,omitempty"`
	StringObfuscation   *core.StringObfuscationReport `json:"string_obfuscation,omitempty"`
	Enterprise          *core.EnterpriseReport        `json:"enterprise,omitempty"`
}

type Extracted struct {
	Payload  []byte
	Metadata Metadata
	Found    bool
}

type AttachOptions struct {
	AuthKey []byte
}

func Attach(payload []byte, metadata Metadata, opts AttachOptions) ([]byte, Metadata, error) {
	metadata.Schema = "aurum-obf/manifest/v1"
	metadata.PayloadSize = int64(len(payload))
	metadata.PayloadSHA256 = digest(payload)

	if metadata.Enterprise != nil && metadata.Enterprise.Enabled && len(opts.AuthKey) > 0 {
		digest, err := ComputeAuthDigest(metadata, opts.AuthKey)
		if err != nil {
			return nil, Metadata{}, err
		}
		metadata.Enterprise.AuthDigest = digest
	}

	manifestBytes, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, Metadata{}, fmt.Errorf("marshal manifest: %w", err)
	}

	footer := make([]byte, footerSize)
	copy(footer[:len(overlayMagic)], []byte(overlayMagic))
	binary.LittleEndian.PutUint64(footer[len(overlayMagic):len(overlayMagic)+8], uint64(len(manifestBytes)))
	sum := sha256.Sum256(manifestBytes)
	copy(footer[len(overlayMagic)+8:], sum[:])

	out := make([]byte, 0, len(payload)+len(manifestBytes)+len(footer))
	out = append(out, payload...)
	out = append(out, manifestBytes...)
	out = append(out, footer...)
	return out, metadata, nil
}

func Extract(binaryData []byte) (Extracted, error) {
	if len(binaryData) < footerSize {
		return Extracted{Payload: binaryData}, nil
	}

	footer := binaryData[len(binaryData)-footerSize:]
	if !bytes.Equal(footer[:len(overlayMagic)], []byte(overlayMagic)) {
		return Extracted{Payload: binaryData}, nil
	}

	manifestLen := binary.LittleEndian.Uint64(footer[len(overlayMagic) : len(overlayMagic)+8])
	if manifestLen == 0 || manifestLen > uint64(len(binaryData)-footerSize) {
		return Extracted{}, errors.New("invalid Aurum overlay length")
	}

	manifestStart := len(binaryData) - footerSize - int(manifestLen)
	manifestBytes := binaryData[manifestStart : len(binaryData)-footerSize]
	expected := footer[len(overlayMagic)+8:]
	actual := sha256.Sum256(manifestBytes)
	if !bytes.Equal(expected, actual[:]) {
		return Extracted{}, errors.New("Aurum manifest footer hash mismatch")
	}

	var metadata Metadata
	if err := json.Unmarshal(manifestBytes, &metadata); err != nil {
		return Extracted{}, fmt.Errorf("unmarshal Aurum manifest: %w", err)
	}

	return Extracted{
		Payload:  binaryData[:manifestStart],
		Metadata: metadata,
		Found:    true,
	}, nil
}

func ComputeAuthDigest(metadata Metadata, key []byte) (string, error) {
	if len(key) == 0 {
		return "", fmt.Errorf("compute auth digest: missing HMAC key")
	}
	canonical := metadata
	if canonical.Enterprise != nil {
		copyReport := *canonical.Enterprise
		copyReport.AuthDigest = ""
		copyReport.AuthStatus = ""
		canonical.Enterprise = &copyReport
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("compute auth digest: %w", err)
	}
	var normalized map[string]any
	if err := json.Unmarshal(encoded, &normalized); err != nil {
		return "", fmt.Errorf("compute auth digest: %w", err)
	}
	if enterpriseRaw, ok := normalized["enterprise"].(map[string]any); ok {
		delete(enterpriseRaw, "auth_digest")
		delete(enterpriseRaw, "auth_status")
		if len(enterpriseRaw) == 0 {
			delete(normalized, "enterprise")
		}
	}
	data, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("compute auth digest: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write(data); err != nil {
		return "", fmt.Errorf("compute auth digest: %w", err)
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
