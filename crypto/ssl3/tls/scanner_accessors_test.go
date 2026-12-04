// Copyright 2026 The excrypto Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"testing"

	utls "github.com/runZeroInc/excrypto/crypto/tls"
)

func TestImplementedCipherSuitesAccessor(t *testing.T) {
	ids := ImplementedCipherSuites()
	if len(ids) != len(implementedCipherSuites) {
		t.Fatalf("got %d suites, want %d", len(ids), len(implementedCipherSuites))
	}
	seen := make(map[uint16]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate suite 0x%04x", id)
		}
		seen[id] = true
		if CipherSuite(id).String() == "unknown" {
			t.Errorf("suite 0x%04x has no name", id)
		}
	}
	for _, want := range []uint16{TLS_DHE_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256} {
		if !seen[want] {
			t.Errorf("missing suite 0x%04x", want)
		}
	}
	ids[0] = 0
	if ImplementedCipherSuites()[0] == 0 {
		t.Fatal("ImplementedCipherSuites returned shared state")
	}
}

func TestLegacyConnectionStateSignatureAndExtensions(t *testing.T) {
	if got := legacySignatureScheme(SigAndHash{Signature: signatureRSA, Hash: hashSHA256}); got != utls.PKCS1WithSHA256 {
		t.Fatalf("RSA SHA-256 scheme = %v, want %v", got, utls.PKCS1WithSHA256)
	}
	if got := legacySignatureScheme(SigAndHash{Signature: signatureECDSA, Hash: hashSHA384}); got != utls.ECDSAWithP384AndSHA384 {
		t.Fatalf("ECDSA SHA-384 scheme = %v, want %v", got, utls.ECDSAWithP384AndSHA384)
	}

	serverHello := &serverHelloMsg{
		ocspStapling:         true,
		ticketSupported:      true,
		secureRenegotiation:  true,
		extendedMasterSecret: true,
		alpnProtocol:         "h2",
	}
	info := legacyServerExtensions(serverHello)
	for _, want := range []uint16{extensionStatusRequest, extensionSessionTicket, extensionRenegotiationInfo, extensionALPN, extensionExtendedMasterSecret} {
		found := false
		for _, got := range info.ServerHello {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("server extensions %v missing 0x%04x", info.ServerHello, want)
		}
	}
}
