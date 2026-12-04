// Copyright 2026 The excrypto Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import "slices"

// PersonalityCipherSuites returns the cipher suites this package negotiates
// only when they are named in [Config.CipherSuites]. They are in neither
// [CipherSuites] nor [InsecureCipherSuites]. The returned slice is a new copy
// on every call.
func PersonalityCipherSuites() []*CipherSuite {
	out := make([]*CipherSuite, 0, len(personalityCipherSuites))
	for _, s := range personalityCipherSuites {
		out = append(out, &CipherSuite{
			ID:                s.id,
			Name:              personalityCipherSuiteName(s.id),
			SupportedVersions: slices.Clone(supportedOnlyTLS12),
			Insecure:          true,
		})
	}
	return out
}

// SupportedSignatureSchemes returns every handshake signature scheme a client
// can list in [Config.SignatureSchemes] and verify, in the package's
// preference order. Some schemes are valid only at some TLS versions. The
// returned slice is a new copy on every call.
func SupportedSignatureSchemes() []SignatureScheme {
	return defaultSupportedSignatureAlgorithms()
}
