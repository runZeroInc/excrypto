package x509

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"
	"time"

	"github.com/runZeroInc/excrypto/crypto/x509/pkix"
	"github.com/runZeroInc/excrypto/encoding/asn1"
	"github.com/runZeroInc/excrypto/x/crypto/cryptobyte"
	cryptobyte_asn1 "github.com/runZeroInc/excrypto/x/crypto/cryptobyte/asn1"
)

func createTestCertificate(t *testing.T, template *Certificate) *Certificate {
	t.Helper()
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(1)
	}
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Unix(1000, 0)
		template.NotAfter = time.Unix(100000, 0)
	}
	der, err := CreateCertificate(rand.Reader, template, template, rsaPrivateKey.Public(), rsaPrivateKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

// TestParseNameKeepsEveryRDN checks that issuer and subject names keep every
// RDN, including multi-valued ones, in order.
func TestParseNameKeepsEveryRDN(t *testing.T) {
	rdns := pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "US"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 8}, Value: "TX"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 7}, Value: "Austin"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "Testing"}},
		{
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Cert Testing"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Second Unit"},
		},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Local Testing Root CA"}},
	}
	rawName, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatal(err)
	}
	// DER sorts SET members, so the expected sequence is decoded from rawName.
	var encoded pkix.RDNSequence
	if _, err := asn1.Unmarshal(rawName, &encoded); err != nil {
		t.Fatal(err)
	}

	cert := createTestCertificate(t, &Certificate{RawSubject: rawName})

	for _, tc := range []struct {
		field string
		name  pkix.Name
	}{
		{"Subject", cert.Subject},
		{"Issuer", cert.Issuer},
	} {
		if got, want := tc.name.String(), encoded.String(); got != want {
			t.Errorf("%s.String() = %q, want %q", tc.field, got, want)
		}
		if len(tc.name.OriginalRDNS) != len(rdns) {
			t.Fatalf("%s has %d RDNs, want %d", tc.field, len(tc.name.OriginalRDNS), len(rdns))
		}
		if len(tc.name.OriginalRDNS[4]) != 2 {
			t.Errorf("%s multi-valued RDN has %d attributes, want 2", tc.field, len(tc.name.OriginalRDNS[4]))
		}
		if len(tc.name.Names) != 7 {
			t.Errorf("%s has %d attributes, want 7", tc.field, len(tc.name.Names))
		}
		if tc.name.CommonName != "Local Testing Root CA" ||
			len(tc.name.Country) != 1 || len(tc.name.Province) != 1 || len(tc.name.Locality) != 1 ||
			len(tc.name.Organization) != 1 || len(tc.name.OrganizationalUnit) != 2 {
			t.Errorf("%s fields not populated: %+v", tc.field, tc.name)
		}
	}
}

func addGeneralName(b *cryptobyte.Builder, tag cryptobyte_asn1.Tag, value []byte) {
	b.AddASN1(tag, func(b *cryptobyte.Builder) { b.AddBytes(value) })
}

// TestParseNameConstraintsAllForms checks that directory names, X.400
// addresses and registered IDs in name constraints are populated.
func TestParseNameConstraintsAllForms(t *testing.T) {
	dirRDNs := pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "US"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "ExcludedOrg"}},
	}
	dirName, err := asn1.Marshal(dirRDNs)
	if err != nil {
		t.Fatal(err)
	}
	registeredID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}

	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				addGeneralName(b, cryptobyte_asn1.Tag(2).ContextSpecific(), []byte("example.com"))
			})
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				addGeneralName(b, cryptobyte_asn1.Tag(4).ContextSpecific().Constructed(), dirName)
			})
		})
		b.AddASN1(cryptobyte_asn1.Tag(1).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				addGeneralName(b, cryptobyte_asn1.Tag(4).ContextSpecific().Constructed(), dirName)
			})
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				addGeneralName(b, cryptobyte_asn1.Tag(3).ContextSpecific(), []byte("x400"))
			})
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				// The OID contents without the universal OBJECT IDENTIFIER header.
				addGeneralName(b, cryptobyte_asn1.Tag(8).ContextSpecific(), registeredID[2:])
			})
		})
	})
	value, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	cert := createTestCertificate(t, &Certificate{
		Subject:               pkix.Name{CommonName: "Constraints CA"},
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions:       []pkix.Extension{{Id: oidExtensionNameConstraints, Value: value}},
	})

	var want pkix.Name
	want.FillFromRDNSequence(&dirRDNs)
	for _, tc := range []struct {
		field string
		names []pkix.Name
	}{
		{"PermittedDirectoryNames", cert.PermittedDirectoryNames},
		{"ExcludedDirectoryNames", cert.ExcludedDirectoryNames},
	} {
		if len(tc.names) != 1 {
			t.Fatalf("%s = %v, want one name", tc.field, tc.names)
		}
		if got := tc.names[0].String(); got != want.String() {
			t.Errorf("%s[0] = %q, want %q", tc.field, got, want.String())
		}
		if len(tc.names[0].Organization) != 1 || tc.names[0].Organization[0] != "ExcludedOrg" {
			t.Errorf("%s[0].Organization = %v, want [ExcludedOrg]", tc.field, tc.names[0].Organization)
		}
	}
	if len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != "example.com" {
		t.Errorf("PermittedDNSDomains = %v, want [example.com]", cert.PermittedDNSDomains)
	}
	if len(cert.ExcludedX400Addresses) != 1 || cert.ExcludedX400Addresses[0] != "x400" {
		t.Errorf("ExcludedX400Addresses = %v, want [x400]", cert.ExcludedX400Addresses)
	}
	if len(cert.ExcludedRegisteredIDs) != 1 || !cert.ExcludedRegisteredIDs[0].Equal(asn1.ObjectIdentifier{1, 2, 3, 4}) {
		t.Errorf("ExcludedRegisteredIDs = %v, want [1.2.3.4]", cert.ExcludedRegisteredIDs)
	}
}

// TestParseGeneralNamesAllForms checks that every SAN and IAN form is
// populated and that a URI net/url rejects is kept verbatim.
func TestParseGeneralNamesAllForms(t *testing.T) {
	dirName, err := asn1.Marshal(pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Directory"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherValue, err := asn1.Marshal("other")
	if err != nil {
		t.Fatal(err)
	}
	registeredID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	const badURI = "http://[::1"

	names := func() []byte {
		var b cryptobyte.Builder
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999})
				b.AddASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					b.AddBytes(otherValue)
				})
			})
			addGeneralName(b, cryptobyte_asn1.Tag(2).ContextSpecific(), []byte("example.com"))
			addGeneralName(b, cryptobyte_asn1.Tag(4).ContextSpecific().Constructed(), dirName)
			addGeneralName(b, cryptobyte_asn1.Tag(6).ContextSpecific(), []byte(badURI))
			addGeneralName(b, cryptobyte_asn1.Tag(7).ContextSpecific(), []byte{192, 0, 2, 1})
			addGeneralName(b, cryptobyte_asn1.Tag(8).ContextSpecific(), registeredID[2:])
		})
		return b.BytesOrPanic()
	}()

	cert := createTestCertificate(t, &Certificate{
		Subject: pkix.Name{CommonName: "General Names"},
		ExtraExtensions: []pkix.Extension{
			{Id: oidExtensionSubjectAltName, Value: names},
			{Id: oidExtIssuerAltName, Value: names},
		},
	})

	if len(cert.OtherNames) != 1 || len(cert.DirectoryNames) != 1 || len(cert.RegisteredIDs) != 1 ||
		len(cert.DNSNames) != 1 || len(cert.IPAddresses) != 1 || len(cert.URIs) != 1 {
		t.Fatalf("SAN forms not populated: other=%v dir=%v rid=%v dns=%v ip=%v uri=%v",
			cert.OtherNames, cert.DirectoryNames, cert.RegisteredIDs, cert.DNSNames, cert.IPAddresses, cert.URIs)
	}
	if cert.DirectoryNames[0].CommonName != "Directory" {
		t.Errorf("DirectoryNames[0].CommonName = %q, want Directory", cert.DirectoryNames[0].CommonName)
	}
	if got := cert.URIs[0].String(); got != badURI {
		t.Errorf("URIs[0] = %q, want %q", got, badURI)
	}
	if len(cert.IANOtherNames) != 1 || len(cert.IANDirectoryNames) != 1 || len(cert.IANRegisteredIDs) != 1 ||
		len(cert.IANDNSNames) != 1 || len(cert.IANIPAddresses) != 1 || len(cert.IANURIs) != 1 {
		t.Errorf("IAN forms not populated")
	}
}

// TestParseCertificateZCryptoFields checks the derived fields that parsing
// populates beyond the upstream Certificate.
func TestParseCertificateZCryptoFields(t *testing.T) {
	cert := createTestCertificate(t, &Certificate{
		Subject:           pkix.Name{CommonName: "Self Signed"},
		PolicyIdentifiers: []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}},
	})

	if !cert.SelfSigned {
		t.Error("SelfSigned = false, want true")
	}
	if cert.ValidityPeriod != 99000 {
		t.Errorf("ValidityPeriod = %d, want 99000", cert.ValidityPeriod)
	}
	if !asn1.ObjectIdentifier(cert.SignatureAlgorithmOID).Equal(oidSignatureSHA256WithRSA) {
		t.Errorf("SignatureAlgorithmOID = %v, want %v", cert.SignatureAlgorithmOID, oidSignatureSHA256WithRSA)
	}
	if !cert.PublicKeyAlgorithmOID.Equal(oidPublicKeyRSA) {
		t.Errorf("PublicKeyAlgorithmOID = %v, want %v", cert.PublicKeyAlgorithmOID, oidPublicKeyRSA)
	}
	for name, got := range map[string]CertificateFingerprint{
		"FingerprintMD5":            cert.FingerprintMD5,
		"FingerprintSHA1":           cert.FingerprintSHA1,
		"FingerprintSHA256":         cert.FingerprintSHA256,
		"FingerprintNoCT":           cert.FingerprintNoCT,
		"SPKIFingerprint":           cert.SPKIFingerprint,
		"SPKISubjectFingerprint":    cert.SPKISubjectFingerprint,
		"TBSCertificateFingerprint": cert.TBSCertificateFingerprint,
	} {
		if len(got) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	if !bytes.Equal(cert.FingerprintSHA256, SHA256Fingerprint(cert.Raw)) {
		t.Error("FingerprintSHA256 does not match the certificate")
	}
	if !bytes.Equal(cert.SPKIFingerprint, SHA256Fingerprint(cert.RawSubjectPublicKeyInfo)) {
		t.Error("SPKIFingerprint does not match the SubjectPublicKeyInfo")
	}
	if !bytes.Equal(cert.FingerprintNoCT, cert.TBSCertificateFingerprint) {
		t.Error("FingerprintNoCT differs from TBSCertificateFingerprint without CT extensions")
	}
	if !bytes.Equal(cert.SubjectAndKey().Fingerprint, cert.SPKISubjectFingerprint) {
		t.Error("SubjectAndKey fingerprint is not the SPKI and subject fingerprint")
	}
	if _, ok := cert.ExtensionsMap[asn1.ObjectIdentifier(oidExtensionCertificatePolicies).String()]; !ok {
		t.Error("ExtensionsMap is missing the certificate policies extension")
	}
	if len(cert.PolicyIdentifiers) != 1 || len(cert.Policies) != 1 || len(cert.UserNotices) != 1 {
		t.Errorf("policies not populated: identifiers=%v policies=%v", cert.PolicyIdentifiers, cert.Policies)
	}
	if cert.ValidationLevel != UnknownValidationLevel {
		t.Errorf("self-signed ValidationLevel = %v, want unknown", cert.ValidationLevel)
	}
}
