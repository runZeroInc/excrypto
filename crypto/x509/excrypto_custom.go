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
	current, _, _, err := c.Verify(*opts)
	return current, err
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
