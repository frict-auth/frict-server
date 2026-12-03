// Package appattest verifies Apple App Attest attestations and assertions,
// following Apple's "Validating apps that connect to your server"
// (developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).
// Step numbers in comments are that page's.
package appattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"slices"
	"time"
)

// appleRootPEM is the Apple App Attestation Root CA, from
// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
// (SHA-256 fingerprint 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32).
//
//go:embed Apple_App_Attestation_Root_CA.pem
var appleRootPEM []byte

// AppleRoots holds only the Apple App Attestation Root CA.
func AppleRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(appleRootPEM) {
		panic("appattest: embedded Apple root does not parse")
	}
	return pool
}

// Environment is the App Attest environment a key belongs to, from its
// attestation's aaguid.
type Environment string

const (
	Production  Environment = "production"
	Development Environment = "development"
)

var aaguids = map[string]Environment{
	"appattest\x00\x00\x00\x00\x00\x00\x00": Production,
	"appattestdevelop":                      Development,
}

// Validation categories (apple_validation_category_01), from Apple's
// LightweightCodeRequirements ValidationCategory.
const (
	CategoryTestFlight  = 2
	CategoryDevelopment = 3
	CategoryAppStore    = 4
)

// Rejection reasons, stable codes for the security log.
const (
	ReasonMalformed          = "malformed"
	ReasonUntrustedChain     = "untrusted_chain"
	ReasonNonceMismatch      = "nonce_mismatch"
	ReasonKeyIDMismatch      = "key_id_mismatch"
	ReasonAppID              = "app_id"
	ReasonCounter            = "counter"
	ReasonEnvironment        = "environment"
	ReasonCredentialID       = "credential_id"
	ReasonValidationCategory = "validation_category"
	ReasonAssertionSignature = "assertion_signature"
)

// Rejection is an attestation or assertion that doesn't hold.
type Rejection struct {
	Reason string
	Detail string
}

func (r *Rejection) Error() string { return "app attest: " + r.Reason + ": " + r.Detail }

func reject(reason, format string, a ...any) error {
	return &Rejection{reason, fmt.Sprintf(format, a...)}
}

// Verifier checks App Attest objects. Roots are the trusted roots: in
// production, AppleRoots. AppIDs are the accepted App IDs, "TEAMID.bundleid";
// with none, every attestation is refused. A development key (aaguid
// appattestdevelop) and a development-signed app are accepted only with
// AllowDevelopment.
type Verifier struct {
	Roots            *x509.CertPool
	AppIDs           []string
	AllowDevelopment bool
}

// Key is an attested App Attest key.
type Key struct {
	Public      *ecdsa.PublicKey
	AppID       string
	Environment Environment
	// BundleVersion is apple_bundle_version_01, or "" if the attestation
	// carries none.
	BundleVersion string
}

// oidNonce holds the nonce in the credential certificate (step 4).
var oidNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// authData field offsets (WebAuthn §6.1, Apple's "Verify the attestation").
const (
	rpIDHashLen    = 32
	counterAt      = 33
	aaguidAt       = 37
	credIDLenAt    = 53
	credIDAt       = 55
	assertionDataN = 37
)

// Attest verifies attestation, the attestation object for the key keyID,
// made with clientDataHash, at now.
func (v *Verifier) Attest(now time.Time, keyID, attestation, clientDataHash []byte) (Key, error) {
	certs, authData, err := decodeAttestation(attestation)
	if err != nil {
		return Key{}, reject(ReasonMalformed, "%v", err)
	}
	ad, err := parseAuthData(authData)
	if err != nil {
		return Key{}, reject(ReasonMalformed, "authData: %v", err)
	}
	// 1. x5c chains from credCert to Apple's App Attest root.
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return Key{}, reject(ReasonUntrustedChain, "%v", err)
	}
	// 2–4. nonce = SHA256(authData || clientDataHash) is credCert's
	// 1.2.840.113635.100.8.2 octet string.
	nonce := sha256.Sum256(slices.Concat(authData, clientDataHash))
	certNonce, err := credCertNonce(certs[0])
	if err != nil {
		return Key{}, reject(ReasonMalformed, "credCert nonce: %v", err)
	}
	if !bytes.Equal(certNonce, nonce[:]) {
		return Key{}, reject(ReasonNonceMismatch, "credCert attests another challenge or authData")
	}
	// 5. SHA256 of credCert's public key, X9.62 uncompressed, is the key ID.
	pub, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return Key{}, reject(ReasonMalformed, "credCert key is not P-256")
	}
	point, err := pub.ECDH()
	if err != nil {
		return Key{}, reject(ReasonMalformed, "credCert key: %v", err)
	}
	if h := sha256.Sum256(point.Bytes()); !bytes.Equal(h[:], keyID) {
		return Key{}, reject(ReasonKeyIDMismatch, "credCert certifies another key")
	}
	// 6. RP ID is SHA256 of an accepted App ID.
	appID, ok := v.appIDOf(ad.rpIDHash)
	if !ok {
		return Key{}, reject(ReasonAppID, "RP ID matches none of %d App IDs", len(v.AppIDs))
	}
	// 7. counter is 0.
	if ad.counter != 0 {
		return Key{}, reject(ReasonCounter, "counter %d, want 0", ad.counter)
	}
	// 8. aaguid names the environment.
	env, ok := aaguids[string(ad.aaguid)]
	if !ok || (env == Development && !v.AllowDevelopment) {
		return Key{}, reject(ReasonEnvironment, "aaguid %q", ad.aaguid)
	}
	// 9. credentialId is the key ID.
	if !bytes.Equal(ad.credID, keyID) {
		return Key{}, reject(ReasonCredentialID, "credentialId is not the key ID")
	}
	// 10. apple_validation_category_01 is a distribution channel we accept.
	if ad.category != nil {
		if !slices.Contains(v.categories(), *ad.category) {
			return Key{}, reject(ReasonValidationCategory, "validation category %d", *ad.category)
		}
	}
	// 11. apple_bundle_version_01 goes back to the caller to compare.
	return Key{Public: pub, AppID: appID, Environment: env, BundleVersion: ad.bundleVersion}, nil
}

func (v *Verifier) appIDOf(rpIDHash []byte) (string, bool) {
	for _, id := range v.AppIDs {
		if h := sha256.Sum256([]byte(id)); bytes.Equal(h[:], rpIDHash) {
			return id, true
		}
	}
	return "", false
}

func (v *Verifier) categories() []uint32 {
	if v.AllowDevelopment {
		return []uint32{CategoryTestFlight, CategoryAppStore, CategoryDevelopment}
	}
	return []uint32{CategoryTestFlight, CategoryAppStore}
}

// Assert verifies assertion, made by k over clientData, as the first
// assertion after k's attestation. Steps from "Verify the assertion".
func (k Key) Assert(assertion, clientData []byte) error {
	sig, authData, err := decodeAssertion(assertion)
	if err != nil {
		return reject(ReasonMalformed, "assertion: %v", err)
	}
	// 1–3. The signature is over nonce = SHA256(authenticatorData ||
	// SHA256(clientData)), as ECDSA with SHA-256 signs a message.
	clientDataHash := sha256.Sum256(clientData)
	nonce := sha256.Sum256(slices.Concat(authData, clientDataHash[:]))
	digest := sha256.Sum256(nonce[:])
	if !ecdsa.VerifyASN1(k.Public, digest[:], sig) {
		return reject(ReasonAssertionSignature, "the assertion does not sign this request")
	}
	// 4. RP ID is the attested App ID's.
	if h := sha256.Sum256([]byte(k.AppID)); !bytes.Equal(authData[:rpIDHashLen], h[:]) {
		return reject(ReasonAppID, "assertion RP ID is not %s", k.AppID)
	}
	// 5. counter is above the attestation's 0.
	if c := binary.BigEndian.Uint32(authData[counterAt:aaguidAt]); c == 0 {
		return reject(ReasonCounter, "assertion counter 0, want above 0")
	}
	return nil
}

func decodeAttestation(b []byte) ([]*x509.Certificate, []byte, error) {
	v, err := decodeCBORAll(b)
	if err != nil {
		return nil, nil, err
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, nil, fmt.Errorf("attestation is %T, want a map", v)
	}
	if f, _ := m.get("fmt"); f != "apple-appattest" {
		return nil, nil, fmt.Errorf("fmt %v, want apple-appattest", f)
	}
	authData, err := m.bytesAt("authData")
	if err != nil {
		return nil, nil, err
	}
	st, _ := m.get("attStmt")
	stmt, ok := st.(cborMap)
	if !ok {
		return nil, nil, fmt.Errorf("attStmt is %T, want a map", st)
	}
	if _, err := stmt.bytesAt("receipt"); err != nil {
		return nil, nil, err
	}
	x, _ := stmt.get("x5c")
	x5c, ok := x.([]any)
	if !ok || len(x5c) < 2 {
		return nil, nil, fmt.Errorf("x5c is not an array of at least 2 certificates")
	}
	certs := make([]*x509.Certificate, len(x5c))
	for i, c := range x5c {
		der, ok := c.([]byte)
		if !ok {
			return nil, nil, fmt.Errorf("x5c[%d] is %T, want a byte string", i, c)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return nil, nil, fmt.Errorf("x5c[%d]: %v", i, err)
		}
	}
	return certs, authData, nil
}

func decodeAssertion(b []byte) (sig, authData []byte, err error) {
	v, err := decodeCBORAll(b)
	if err != nil {
		return nil, nil, err
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, nil, fmt.Errorf("assertion is %T, want a map", v)
	}
	if sig, err = m.bytesAt("signature"); err != nil {
		return nil, nil, err
	}
	if authData, err = m.bytesAt("authenticatorData"); err != nil {
		return nil, nil, err
	}
	if len(authData) < assertionDataN {
		return nil, nil, fmt.Errorf("authenticatorData is %d bytes, want at least %d", len(authData), assertionDataN)
	}
	return sig, authData, nil
}

func credCertNonce(c *x509.Certificate) ([]byte, error) {
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidNonce) {
			continue
		}
		var seq struct {
			Nonce []byte `asn1:"explicit,tag:1"`
		}
		rest, err := asn1.Unmarshal(e.Value, &seq)
		if err != nil {
			return nil, err
		}
		if len(rest) != 0 {
			return nil, fmt.Errorf("%d bytes after the sequence", len(rest))
		}
		return seq.Nonce, nil
	}
	return nil, fmt.Errorf("no extension %v", oidNonce)
}

type authData struct {
	rpIDHash      []byte
	counter       uint32
	aaguid        []byte
	credID        []byte
	category      *uint32
	bundleVersion string
}

// parseAuthData reads an attestation's authenticator data: the fixed
// fields, the credential ID, the COSE key (skipped: step 5 checks credCert's
// key instead) and the optional extensions map.
func parseAuthData(b []byte) (authData, error) {
	var ad authData
	if len(b) < credIDAt {
		return ad, fmt.Errorf("%d bytes", len(b))
	}
	ad.rpIDHash = b[:rpIDHashLen]
	ad.counter = binary.BigEndian.Uint32(b[counterAt:aaguidAt])
	ad.aaguid = b[aaguidAt:credIDLenAt]
	n := int(binary.BigEndian.Uint16(b[credIDLenAt:credIDAt]))
	if len(b) < credIDAt+n {
		return ad, fmt.Errorf("credentialId truncated")
	}
	ad.credID = b[credIDAt : credIDAt+n]
	_, rest, err := decodeCBOR(b[credIDAt+n:])
	if err != nil {
		return ad, fmt.Errorf("credentialPublicKey: %v", err)
	}
	if len(rest) == 0 {
		return ad, nil
	}
	ext, err := decodeCBORAll(rest)
	if err != nil {
		return ad, fmt.Errorf("extensions: %v", err)
	}
	m, ok := ext.(cborMap)
	if !ok {
		return ad, fmt.Errorf("extensions are %T, want a map", ext)
	}
	if v, ok := m.get("apple_validation_category_01"); ok {
		c, ok := v.([]byte)
		if !ok || len(c) != 4 {
			return ad, fmt.Errorf("apple_validation_category_01 is not a 4-byte UInt32")
		}
		cat := binary.LittleEndian.Uint32(c)
		ad.category = &cat
	}
	if v, ok := m.get("apple_bundle_version_01"); ok {
		if ad.bundleVersion, ok = v.(string); !ok {
			return ad, fmt.Errorf("apple_bundle_version_01 is %T, want a text string", v)
		}
	}
	return ad, nil
}
