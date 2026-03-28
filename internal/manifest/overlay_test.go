package manifest

import (
	"testing"

	"github.com/adjisoft/aurum-obf/internal/core"
)

func TestAttachExtractRoundTrip(t *testing.T) {
	payload := []byte("MZ\x90\x00fake-binary")
	meta := Metadata{
		ToolVersion:    "test",
		CreatedAt:      "2026-01-01T00:00:00Z",
		Profile:        "max",
		TargetPlatform: "windows/amd64",
	}

	protected, stamped, err := Attach(payload, meta, AttachOptions{})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if stamped.PayloadSHA256 == "" {
		t.Fatal("expected payload hash to be set")
	}

	extracted, err := Extract(protected)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !extracted.Found {
		t.Fatal("expected overlay to be found")
	}
	if string(extracted.Payload) != string(payload) {
		t.Fatalf("payload mismatch: %q", extracted.Payload)
	}
	if extracted.Metadata.Profile != "max" {
		t.Fatalf("profile mismatch: %q", extracted.Metadata.Profile)
	}
}

func TestAttachComputesEnterpriseAuthDigest(t *testing.T) {
	payload := []byte("MZ\x90\x00fake-binary")
	meta := Metadata{
		ToolVersion:    "test",
		CreatedAt:      "2026-01-01T00:00:00Z",
		Profile:        core.ProfileEnterprise,
		TargetPlatform: "windows/amd64",
		Enterprise: &core.EnterpriseReport{
			Enabled:         true,
			AuthScheme:      "hmac-sha256",
			AuthKeyEnv:      "AURUM_MANIFEST_HMAC",
			OverlayRequired: true,
			SealVersion:     "enterprise-seal/v2",
		},
	}

	protected, stamped, err := Attach(payload, meta, AttachOptions{AuthKey: []byte("secret")})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if stamped.Enterprise == nil || stamped.Enterprise.AuthDigest == "" {
		t.Fatal("expected enterprise auth digest to be set")
	}

	extracted, err := Extract(protected)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	digest, err := ComputeAuthDigest(extracted.Metadata, []byte("secret"))
	if err != nil {
		t.Fatalf("compute auth digest: %v", err)
	}
	if digest != extracted.Metadata.Enterprise.AuthDigest {
		t.Fatalf("auth digest mismatch: %s != %s", digest, extracted.Metadata.Enterprise.AuthDigest)
	}
}
