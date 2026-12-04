// Copyright 2026 The excrypto Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

// ImplementedCipherSuites returns the IDs of every cipher suite a client can
// negotiate when the suite is listed in Config.CipherSuites, in the package's
// table order. The returned slice is a new copy on every call.
func ImplementedCipherSuites() []uint16 {
	out := make([]uint16, 0, len(implementedCipherSuites))
	for _, s := range implementedCipherSuites {
		out = append(out, s.id)
	}
	return out
}
