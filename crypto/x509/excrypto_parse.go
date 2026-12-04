package x509

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/runZeroInc/excrypto/crypto/sha256"
	"github.com/runZeroInc/excrypto/crypto/x509/ct"
	"github.com/runZeroInc/excrypto/crypto/x509/pkix"
	"github.com/runZeroInc/excrypto/encoding/asn1"
	"github.com/runZeroInc/excrypto/x/crypto/cryptobyte"
	cryptobyte_asn1 "github.com/runZeroInc/excrypto/x/crypto/cryptobyte/asn1"
)

// RFC 5280 4.2.1.4 policy information with qualifiers.
type policyInformationWithQualifiers struct {
	Policy     asn1.ObjectIdentifier
	Qualifiers []policyQualifierInfo `asn1:"optional"`
}

type policyQualifierInfo struct {
	PolicyQualifierId asn1.ObjectIdentifier
	Qualifier         asn1.RawValue
}

type userNotice struct {
	NoticeRef    noticeReference `asn1:"optional"`
	ExplicitText asn1.RawValue   `asn1:"optional"`
}

type noticeReference struct {
	Organization  asn1.RawValue
	NoticeNumbers []int
}

var (
	oidPolicyQualifierCPS        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}
	oidPolicyQualifierUserNotice = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 2}
)

// parseURIName returns the parsed form of a URI general name. A value that
// net/url rejects is kept verbatim as an opaque URL so String returns it
// unchanged.
func parseURIName(s string) *url.URL {
	if u, err := url.Parse(s); err == nil {
		return u
	}
	return &url.URL{Opaque: s}
}

// parseGeneralNames parses a GeneralNames sequence (RFC 5280, 4.2.1.6) into
// every name form. Under permissive parsing, names that fail to decode are
// returned in failedToParse instead of failing the call.
func parseGeneralNames(value []byte) (otherNames []pkix.OtherName, dnsNames, emailAddresses []string, uris []*url.URL, directoryNames []pkix.Name, ediPartyNames []pkix.EDIPartyName, ipAddresses []net.IP, registeredIDs []asn1.ObjectIdentifier, failedToParse []asn1.RawValue, err error) {
	var seq asn1.RawValue
	if _, err = asn1.Unmarshal(value, &seq); err != nil {
		return
	}
	if !seq.IsCompound || seq.Tag != 16 || seq.Class != 0 {
		err = asn1.StructuralError{Msg: "bad SAN sequence"}
		return
	}

	rest := seq.Bytes
	for len(rest) > 0 {
		var v asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &v)
		if err != nil {
			return
		}
		switch v.Tag {
		case 0:
			var oName pkix.OtherName
			_, perr := asn1.UnmarshalWithParams(v.FullBytes, &oName, "tag:0")
			if perr != nil {
				if asn1.AllowPermissiveParsing {
					failedToParse = append(failedToParse, v)
					continue
				}
				err = perr
				return
			}
			otherNames = append(otherNames, oName)
		case 1:
			emailAddresses = append(emailAddresses, string(v.Bytes))
		case 2:
			dnsNames = append(dnsNames, string(v.Bytes))
		case 4:
			var rdn pkix.RDNSequence
			_, perr := asn1.Unmarshal(v.Bytes, &rdn)
			if perr != nil {
				if asn1.AllowPermissiveParsing {
					failedToParse = append(failedToParse, v)
					continue
				}
				err = perr
				return
			}
			var dir pkix.Name
			dir.FillFromRDNSequence(&rdn)
			directoryNames = append(directoryNames, dir)
		case 5:
			var ediName pkix.EDIPartyName
			_, perr := asn1.UnmarshalWithParams(v.FullBytes, &ediName, "tag:5")
			if perr != nil {
				if asn1.AllowPermissiveParsing {
					failedToParse = append(failedToParse, v)
					continue
				}
				err = perr
				return
			}
			ediPartyNames = append(ediPartyNames, ediName)
		case 6:
			uris = append(uris, parseURIName(string(v.Bytes)))
		case 7:
			switch len(v.Bytes) {
			case net.IPv4len, net.IPv6len:
				ipAddresses = append(ipAddresses, v.Bytes)
			default:
				if asn1.AllowPermissiveParsing {
					failedToParse = append(failedToParse, v)
				} else {
					err = errors.New("x509: certificate contained IP address of length " + strconv.Itoa(len(v.Bytes)))
					return
				}
			}
		case 8:
			var id asn1.ObjectIdentifier
			_, perr := asn1.UnmarshalWithParams(v.FullBytes, &id, "tag:8")
			if perr != nil {
				if asn1.AllowPermissiveParsing {
					failedToParse = append(failedToParse, v)
					continue
				}
				err = perr
				return
			}
			registeredIDs = append(registeredIDs, id)
		}
	}

	return
}

// parseCertificatePoliciesExtension fills the policy identifiers, qualifiers
// and validation level of out from a certificatePolicies extension.
// Duplicate policy OIDs are accepted.
func parseCertificatePoliciesExtension(out *Certificate, der []byte) error {
	// Policies holds every OID, including those asn1.ObjectIdentifier cannot
	// represent.
	val := cryptobyte.String(der)
	var seq cryptobyte.String
	if !val.ReadASN1(&seq, cryptobyte_asn1.SEQUENCE) {
		return errors.New("x509: invalid certificate policies")
	}
	for !seq.Empty() {
		var cp, oidBytes cryptobyte.String
		if !seq.ReadASN1(&cp, cryptobyte_asn1.SEQUENCE) || !cp.ReadASN1(&oidBytes, cryptobyte_asn1.OBJECT_IDENTIFIER) {
			return errors.New("x509: invalid certificate policies")
		}
		oid, ok := newOIDFromDER(oidBytes)
		if !ok {
			return errors.New("x509: invalid certificate policies")
		}
		out.Policies = append(out.Policies, oid)
	}

	var policies []policyInformationWithQualifiers
	if _, err := asn1.Unmarshal(der, &policies); err != nil {
		// encoding/asn1 cannot represent every OID, so qualifiers are skipped
		// and PolicyIdentifiers holds the representable policies.
		out.PolicyIdentifiers = make([]asn1.ObjectIdentifier, 0, len(out.Policies))
		for _, oid := range out.Policies {
			if id, ok := oid.toASN1OID(); ok {
				out.PolicyIdentifiers = append(out.PolicyIdentifiers, id)
			}
		}
		policies = nil
	}

	if policies != nil {
		out.PolicyIdentifiers = make([]asn1.ObjectIdentifier, len(policies))
	}
	out.QualifierId = make([][]asn1.ObjectIdentifier, len(policies))
	out.ExplicitTexts = make([][]asn1.RawValue, len(policies))
	out.NoticeRefOrgnization = make([][]asn1.RawValue, len(policies))
	out.NoticeRefNumbers = make([][]NoticeNumber, len(policies))
	out.ParsedExplicitTexts = make([][]string, len(policies))
	out.ParsedNoticeRefOrganization = make([][]string, len(policies))
	out.CPSuri = make([][]string, len(policies))
	out.UserNotices = make([][]UserNotice, len(policies))

	for i, policy := range policies {
		out.PolicyIdentifiers[i] = policy.Policy
		for _, qualifier := range policy.Qualifiers {
			out.QualifierId[i] = append(out.QualifierId[i], qualifier.PolicyQualifierId)

			if qualifier.PolicyQualifierId.Equal(oidPolicyQualifierUserNotice) {
				var un userNotice
				_, err := asn1.Unmarshal(qualifier.Qualifier.FullBytes, &un)
				if err != nil && !asn1.AllowPermissiveParsing {
					return err
				}
				if err == nil {
					groupUserNotice := UserNotice{}
					if len(un.ExplicitText.Bytes) != 0 {
						out.ExplicitTexts[i] = append(out.ExplicitTexts[i], un.ExplicitText)
						parsed := string(un.ExplicitText.Bytes)
						out.ParsedExplicitTexts[i] = append(out.ParsedExplicitTexts[i], parsed)
						groupUserNotice.ExplicitText = &parsed
					}

					if un.NoticeRef.Organization.Bytes != nil || un.NoticeRef.NoticeNumbers != nil {
						out.NoticeRefOrgnization[i] = append(out.NoticeRefOrgnization[i], un.NoticeRef.Organization)
						out.NoticeRefNumbers[i] = append(out.NoticeRefNumbers[i], un.NoticeRef.NoticeNumbers)
						out.ParsedNoticeRefOrganization[i] = append(out.ParsedNoticeRefOrganization[i], string(un.NoticeRef.Organization.Bytes))
						groupUserNotice.NoticeReference = &NoticeReference{
							Organization:  string(un.NoticeRef.Organization.Bytes),
							NoticeNumbers: un.NoticeRef.NoticeNumbers,
						}
					}

					out.UserNotices[i] = append(out.UserNotices[i], groupUserNotice)
				}
			}
			if qualifier.PolicyQualifierId.Equal(oidPolicyQualifierCPS) {
				var cpsURIRaw asn1.RawValue
				_, err := asn1.Unmarshal(qualifier.Qualifier.FullBytes, &cpsURIRaw)
				if err != nil && !asn1.AllowPermissiveParsing {
					return err
				}
				if err == nil {
					out.CPSuri[i] = append(out.CPSuri[i], string(cpsURIRaw.Bytes))
				}
			}
		}
	}

	if out.SelfSigned {
		out.ValidationLevel = UnknownValidationLevel
		return nil
	}

	// See http://unmitigatedrisk.com/?p=203
	validationLevel := getMaxCertValidationLevel(out.PolicyIdentifiers)
	if validationLevel == UnknownValidationLevel {
		if (len(out.Subject.Organization) > 0 && out.Subject.Organization[0] == out.Subject.CommonName) || (len(out.Subject.OrganizationalUnit) > 0 && strings.Contains(out.Subject.OrganizationalUnit[0], "Domain Control Validated")) {
			if len(out.Subject.Locality) == 0 && len(out.Subject.Province) == 0 && len(out.Subject.PostalCode) == 0 {
				validationLevel = DV
			}
		} else if len(out.Subject.Organization) > 0 && out.Subject.Organization[0] == "Persona Not Validated" && strings.Contains(out.Issuer.CommonName, "StartCom") {
			validationLevel = DV
		}
	}
	out.ValidationLevel = validationLevel
	return nil
}

// parsePolicyConstraintsExtension parses a policyConstraints extension
// (RFC 5280, 4.2.1.11) into out.
func parsePolicyConstraintsExtension(out *Certificate, der []byte) error {
	val := cryptobyte.String(der)
	if !val.ReadASN1(&val, cryptobyte_asn1.SEQUENCE) {
		return errors.New("x509: invalid policy constraints extension")
	}
	if val.PeekASN1Tag(cryptobyte_asn1.Tag(0).ContextSpecific()) {
		var v int64
		if !val.ReadASN1Int64WithTag(&v, cryptobyte_asn1.Tag(0).ContextSpecific()) {
			return errors.New("x509: invalid policy constraints extension")
		}
		if int64(int(v)) != v {
			return errors.New("x509: policy constraints requireExplicitPolicy field overflows int")
		}
		out.RequireExplicitPolicy = int(v)
		out.RequireExplicitPolicyZero = out.RequireExplicitPolicy == 0
	}
	if val.PeekASN1Tag(cryptobyte_asn1.Tag(1).ContextSpecific()) {
		var v int64
		if !val.ReadASN1Int64WithTag(&v, cryptobyte_asn1.Tag(1).ContextSpecific()) {
			return errors.New("x509: invalid policy constraints extension")
		}
		if int64(int(v)) != v {
			return errors.New("x509: policy constraints inhibitPolicyMapping field overflows int")
		}
		out.InhibitPolicyMapping = int(v)
		out.InhibitPolicyMappingZero = out.InhibitPolicyMapping == 0
	}
	return nil
}

// parsePolicyMappingsExtension parses a policyMappings extension
// (RFC 5280, 4.2.1.5) into out.
func parsePolicyMappingsExtension(out *Certificate, der []byte) error {
	val := cryptobyte.String(der)
	if !val.ReadASN1(&val, cryptobyte_asn1.SEQUENCE) {
		return errors.New("x509: invalid policy mappings extension")
	}
	var mappings []PolicyMapping
	for !val.Empty() {
		var s cryptobyte.String
		var issuer, subject cryptobyte.String
		if !val.ReadASN1(&s, cryptobyte_asn1.SEQUENCE) ||
			!s.ReadASN1(&issuer, cryptobyte_asn1.OBJECT_IDENTIFIER) ||
			!s.ReadASN1(&subject, cryptobyte_asn1.OBJECT_IDENTIFIER) {
			return errors.New("x509: invalid policy mappings extension")
		}
		mappings = append(mappings, PolicyMapping{OID{issuer}, OID{subject}})
	}
	out.PolicyMappings = mappings
	return nil
}

func maxValidationLevel(a, b CertValidationLevel) CertValidationLevel {
	if a > b {
		return a
	}
	return b
}

func getMaxCertValidationLevel(oids []asn1.ObjectIdentifier) CertValidationLevel {
	maxOID := UnknownValidationLevel
	for _, oid := range oids {
		if _, ok := ExtendedValidationOIDs[oid.String()]; ok {
			return EV
		} else if _, ok := OrganizationValidationOIDs[oid.String()]; ok {
			maxOID = maxValidationLevel(maxOID, OV)
		} else if _, ok := DomainValidationOIDs[oid.String()]; ok {
			maxOID = maxValidationLevel(maxOID, DV)
		}
	}
	return maxOID
}

func parseSignedCertificateTimestampList(out *Certificate, ext pkix.Extension) error {
	var scts []byte
	if _, err := asn1.Unmarshal(ext.Value, &scts); err != nil {
		return err
	}
	// Skip the 2-byte list length.
	if len(scts) < 2 {
		return errors.New("malformed SCT extension: incomplete length field")
	}
	scts = scts[2:]
	headerLength := 2
	for {
		switch len(scts) {
		case 0:
			return nil
		case 1:
			return errors.New("malformed SCT extension: trailing data")
		default:
			sctLength := int(scts[1]) + (int(scts[0]) << 8) + headerLength
			if !(sctLength <= len(scts)) {
				return errors.New("malformed SCT extension: incomplete SCT")
			}
			sct, err := ct.DeserializeSCT(bytes.NewReader(scts[headerLength:sctLength]))
			if err != nil {
				return fmt.Errorf("malformed SCT extension: SCT parse err: %w", err)
			}
			out.SignedCertificateTimestampList = append(out.SignedCertificateTimestampList, sct)
			scts = scts[sctLength:]
		}
	}
}

// signatureUsesNonFIPSHash reports whether algo uses a hash (MD5, SHA-1) that
// panics in FIPS 140-only mode.
func signatureUsesNonFIPSHash(algo SignatureAlgorithm) bool {
	switch algo {
	case MD2WithRSA, MD5WithRSA, SHA1WithRSA, DSAWithSHA1, ECDSAWithSHA1:
		return true
	}
	return false
}

// spkiSubjectFingerprint hashes the SubjectPublicKeyInfo and Subject to
// identify a CA independently of its certificate.
func spkiSubjectFingerprint(spki, subject []byte) CertificateFingerprint {
	h := sha256.New()
	h.Write(spki)
	h.Write(subject)
	return h.Sum(nil)
}

// fingerprintWithoutCT returns the SHA-256 fingerprint of the TBSCertificate
// with the CT poison and SCT list extensions removed, or nil if it cannot be
// re-encoded.
func fingerprintWithoutCT(rawTBS []byte) CertificateFingerprint {
	var tbs tbsCertificate
	if rest, err := asn1.Unmarshal(rawTBS, &tbs); err != nil || len(rest) != 0 {
		return nil
	}
	tbs.Raw = nil
	extensions := make([]pkix.Extension, 0, len(tbs.Extensions))
	for _, ext := range tbs.Extensions {
		if ext.Id.Equal(oidExtensionCTPrecertificatePoison) || ext.Id.Equal(oidExtensionSignedCertificateTimestampList) {
			continue
		}
		extensions = append(extensions, ext)
	}
	tbs.Extensions = extensions
	der, err := asn1.Marshal(tbs)
	if err != nil {
		return nil
	}
	return SHA256Fingerprint(der)
}

// readOptionalUniqueID reads an optional IMPLICIT [tag] UniqueIdentifier
// BIT STRING from der.
func readOptionalUniqueID(der *cryptobyte.String, tag uint8) (asn1.BitString, bool) {
	var raw cryptobyte.String
	var present bool
	if !der.ReadOptionalASN1(&raw, &present, cryptobyte_asn1.Tag(tag).ContextSpecific()) {
		return asn1.BitString{}, false
	}
	if !present {
		return asn1.BitString{}, true
	}
	if len(raw) == 0 || raw[0] > 7 || (len(raw) == 1 && raw[0] != 0) {
		return asn1.BitString{}, false
	}
	paddingBits := int(raw[0])
	return asn1.BitString{
		Bytes:     append([]byte(nil), raw[1:]...),
		BitLength: (len(raw)-1)*8 - paddingBits,
	}, true
}
