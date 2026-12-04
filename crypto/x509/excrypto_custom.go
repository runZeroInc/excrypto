package x509

import (
	"github.com/runZeroInc/excrypto/encoding/asn1"
)

var oidExtensionSignedCertificateTimestampList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
var oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
var oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
var oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

const testdataPrefix = "testdata/"

var certFiles []string
var certDirectories []string

func (c *Certificate) systemVerify(opts *VerifyOptions) ([][]*Certificate, error) {
	return c.Verify(*opts)
}

type NoticeNumber []int

type UserNotice struct {
	ExplicitText    *string
	NoticeReference *NoticeReference
}

type SubjectAndKey struct {
	RawSubject              []byte
	RawSubjectPublicKeyInfo []byte
	Fingerprint             CertificateFingerprint
	PublicKey               any
	PublicKeyAlgorithm      PublicKeyAlgorithm
}

func (c *Certificate) SubjectAndKey() *SubjectAndKey {
	return &SubjectAndKey{
		RawSubject:              c.RawSubject,
		RawSubjectPublicKeyInfo: c.RawSubjectPublicKeyInfo,
		Fingerprint:             SHA256Fingerprint(c.Raw),
		PublicKey:               c.PublicKey,
		PublicKeyAlgorithm:      c.PublicKeyAlgorithm,
	}
}

type auxExtendedKeyUsage struct {
	Unknown                     []string `json:"unknown,omitempty"`
	AppleCodeSigning            bool     `json:"apple_code_signing,omitempty" oid:"1.2.840.113635.100.4.1"`
	AppleCodeSigningDevelopment bool     `json:"apple_code_signing_development,omitempty" oid:"1.2.840.113635.100.4.1.1"`
	AppleSoftwareUpdateSigning  bool     `json:"apple_software_update_signing,omitempty" oid:"1.2.840.113635.100.4.1.2"`
	AppleCodeSigningThirdParty  bool     `json:"apple_code_signing_third_party,omitempty" oid:"1.2.840.113635.100.4.1.3"`
	AppleResourceSigning        bool     `json:"apple_resource_signing,omitempty" oid:"1.2.840.113635.100.4.1.4"`
	AppleIchatSigning           bool     `json:"apple_ichat_signing,omitempty" oid:"1.2.840.113635.100.4.2"`
	AppleIchatEncryption        bool     `json:"apple_ichat_encryption,omitempty" oid:"1.2.840.113635.100.4.3"`
	AppleSystemIdentity         bool     `json:"apple_system_identity,omitempty" oid:"1.2.840.113635.100.4.4"`
	AppleCryptoEnv              bool     `json:"apple_crypto_env,omitempty" oid:"1.2.840.113635.100.4.5"`
	AppleCryptoProductionEnv    bool     `json:"apple_crypto_production_env,omitempty" oid:"1.2.840.113635.100.4.5.1"`
	AppleCryptoMaintenanceEnv   bool     `json:"apple_crypto_maintenance_env,omitempty" oid:"1.2.840.113635.100.4.5.2"`
	AppleCryptoTestEnv          bool     `json:"apple_crypto_test_env,omitempty" oid:"1.2.840.113635.100.4.5.3"`
}

func (aux *auxExtendedKeyUsage) populateFromASN1(oid asn1.ObjectIdentifier) {
	switch oid.String() {
	case "1.2.840.113635.100.4.1":
		aux.AppleCodeSigning = true
	case "1.2.840.113635.100.4.1.1":
		aux.AppleCodeSigningDevelopment = true
	case "1.2.840.113635.100.4.1.2":
		aux.AppleSoftwareUpdateSigning = true
	case "1.2.840.113635.100.4.1.3":
		aux.AppleCodeSigningThirdParty = true
	case "1.2.840.113635.100.4.1.4":
		aux.AppleResourceSigning = true
	case "1.2.840.113635.100.4.2":
		aux.AppleIchatSigning = true
	case "1.2.840.113635.100.4.3":
		aux.AppleIchatEncryption = true
	case "1.2.840.113635.100.4.4":
		aux.AppleSystemIdentity = true
	case "1.2.840.113635.100.4.5":
		aux.AppleCryptoEnv = true
	case "1.2.840.113635.100.4.5.1":
		aux.AppleCryptoProductionEnv = true
	case "1.2.840.113635.100.4.5.2":
		aux.AppleCryptoMaintenanceEnv = true
	case "1.2.840.113635.100.4.5.3":
		aux.AppleCryptoTestEnv = true
	}
}

func (aux *auxExtendedKeyUsage) populateFromExtKeyUsage(eku ExtKeyUsage) {
	_ = eku
}
