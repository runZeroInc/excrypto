// Copyright 2026 The excrypto Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"slices"
	"testing"
)

func TestPersonalityCipherSuitesAccessor(t *testing.T) {
	suites := PersonalityCipherSuites()
	if len(suites) != len(personalityCipherSuites) {
		t.Fatalf("got %d suites, want %d", len(suites), len(personalityCipherSuites))
	}
	for _, s := range suites {
		if s.Name == "" || s.Name != CipherSuiteName(s.ID) {
			t.Errorf("suite 0x%04x has name %q, want %q", s.ID, s.Name, CipherSuiteName(s.ID))
		}
		if !slices.Equal(s.SupportedVersions, []uint16{VersionTLS12}) {
			t.Errorf("suite %s versions = %v", s.Name, s.SupportedVersions)
		}
		for _, c := range append(CipherSuites(), InsecureCipherSuites()...) {
			if c.ID == s.ID {
				t.Errorf("suite %s is also in a public list", s.Name)
			}
		}
	}
	suites[0].Name = "changed"
	if PersonalityCipherSuites()[0].Name == "changed" {
		t.Fatal("PersonalityCipherSuites returned shared state")
	}
}

func TestSupportedSignatureSchemesAccessor(t *testing.T) {
	schemes := SupportedSignatureSchemes()
	if !slices.Equal(schemes, defaultSupportedSignatureAlgorithms()) {
		t.Fatalf("got %v, want %v", schemes, defaultSupportedSignatureAlgorithms())
	}
	for _, want := range []SignatureScheme{PSSWithSHA256, ECDSAWithP256AndSHA256, Ed25519, PKCS1WithSHA1} {
		if !slices.Contains(schemes, want) {
			t.Errorf("missing %v", want)
		}
	}
	schemes[0] = 0
	if SupportedSignatureSchemes()[0] == 0 {
		t.Fatal("SupportedSignatureSchemes returned shared state")
	}
}
