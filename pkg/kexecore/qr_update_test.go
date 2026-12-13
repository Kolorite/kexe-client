package kexecore

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestQRRoundTrip(t *testing.T) {
	uri := "mass://eyJzZXJ2ZXIiOiIxLjIuMy40OjQ0MyIsInNlY3JldCI6IjAxMjM0NTY3ODlhYmNkZWYiLCJuYW1lIjoiVGVzdCJ9"
	dataURL, err := generateQRDataURL(uri)
	if err != nil {
		t.Fatalf("generateQRDataURL failed: %v", err)
	}
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(dataURL, prefix) {
		t.Fatalf("unexpected data URL prefix")
	}
	pngBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, prefix))
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	decoded, err := decodeQRImage(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("decodeQRImage failed: %v", err)
	}
	if decoded != uri {
		t.Fatalf("QR mismatch: got %q, want %q", decoded, uri)
	}
}

func TestCompareSemver(t *testing.T) {
	if compareSemver("1.3.0", "1.3.1") >= 0 {
		t.Fatal("expected 1.3.0 < 1.3.1")
	}
	if compareSemver("v1.3.1", "1.3.1") != 0 {
		t.Fatal("expected v1.3.1 == 1.3.1")
	}
	if compareSemver("1.4.0", "1.3.9") <= 0 {
		t.Fatal("expected 1.4.0 > 1.3.9")
	}
}
