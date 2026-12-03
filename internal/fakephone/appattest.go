package fakephone

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

// IOSAppID is the App ID ("TEAMID.bundleid") fake iPhones attest.
const IOSAppID = "FAKETEAM42.app.frict.ios"

// SharedAppleCA stands in for Apple's App Attestation root and CA for every
// fake iPhone in a process.
var SharedAppleCA = sync.OnceValues(func() (*CA, error) {
	return NewCA(time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))
})

// AppAttest says what an iPhone's App Attest objects claim. The zero value
// is not useful: start from DefaultAppAttest.
type AppAttest struct {
	CA          *CA
	AppID       string
	Development bool // aaguid appattestdevelop instead of production's
	// AttestCounter is the attestation's counter; Apple's is 0.
	AttestCounter uint32
	// CredentialID, when set, replaces the key ID as authData's
	// credentialId.
	CredentialID []byte
	// Category is apple_validation_category_01 and BundleVersion
	// apple_bundle_version_01; with both zero the authData has no
	// extensions.
	Category      uint32
	BundleVersion string
	// Challenge, when set, replaces the activation code the attestation's
	// clientDataHash covers.
	Challenge string
	// AssertCounter is the assertion's counter; the first is 1.
	AssertCounter uint32
	// ClientDataUserID and ClientDataApprovalKey, when set, replace the
	// user_id and approval_key in the client data the assertion signs.
	ClientDataUserID      string
	ClientDataApprovalKey string
}

// DefaultAppAttest is an App Store build of IOSAppID under SharedAppleCA,
// in production, at AppVersion.
func DefaultAppAttest() (AppAttest, error) {
	ca, err := SharedAppleCA()
	return AppAttest{CA: ca, AppID: IOSAppID, Category: 4, BundleVersion: strconv.Itoa(AppVersion), AssertCounter: 1}, err
}

// NewIOS is a Phone that enrolls with App Attest.
func NewIOS() (*Phone, error) {
	p, err := New()
	if err != nil {
		return nil, err
	}
	aa, err := DefaultAppAttest()
	p.AppAttest = &aa
	return p, err
}

// AppAttestClientData is what an iPhone's enrollment assertion signs:
// "frict-app-attest-enroll-v1\n<user_id>\n<activation_code>\n<device_key>\n<approval_key>".
func AppAttestClientData(userID, code, deviceKey, approvalKey string) []byte {
	return []byte("frict-app-attest-enroll-v1\n" + userID + "\n" + code + "\n" + deviceKey + "\n" + approvalKey)
}

// appAttestBody is the enroll body of an iPhone: a fresh App Attest key,
// its attestation over the activation code, and an assertion over the
// enrollment.
func (p *Phone) appAttestBody(a Activation) ([]byte, error) {
	dk, err := spki(&p.DeviceKey.PublicKey)
	if err != nil {
		return nil, err
	}
	ak, err := spki(&p.ApprovalKey.PublicKey)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	aa := p.AppAttest
	challenge := a.Code
	if aa.Challenge != "" {
		challenge = aa.Challenge
	}
	cdh := sha256.Sum256([]byte(challenge))
	keyID, att, err := aa.Attest(key, cdh[:])
	if err != nil {
		return nil, err
	}
	userID, signedAK := a.UserID, ak
	if aa.ClientDataUserID != "" {
		userID = aa.ClientDataUserID
	}
	if aa.ClientDataApprovalKey != "" {
		signedAK = aa.ClientDataApprovalKey
	}
	assertion, err := aa.Assert(key, AppAttestClientData(userID, a.Code, dk, signedAK))
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"activation_code": a.Code,
		"device_key":      dk,
		"approval_key":    ak,
		"app_attest": map[string]string{
			"key_id":      b64(string(keyID)),
			"attestation": b64(string(att)),
			"assertion":   b64(string(assertion)),
		},
		"fid": p.FID,
	})
}

// Attest returns key's ID and the attestation object App Attest makes for
// it with clientDataHash.
func (a AppAttest) Attest(key *ecdsa.PrivateKey, clientDataHash []byte) (keyID, attestation []byte, err error) {
	point, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, nil, err
	}
	id := sha256.Sum256(point.Bytes())
	keyID = id[:]
	aaguid := "appattest\x00\x00\x00\x00\x00\x00\x00"
	if a.Development {
		aaguid = "appattestdevelop"
	}
	rp := sha256.Sum256([]byte(a.AppID))
	authData := append([]byte{}, rp[:]...)
	authData = append(authData, 0x40) // AT: attested credential data
	authData = binary.BigEndian.AppendUint32(authData, a.AttestCounter)
	authData = append(authData, aaguid...)
	credID := keyID
	if a.CredentialID != nil {
		credID = a.CredentialID
	}
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(credID)))
	authData = append(authData, credID...)
	raw := point.Bytes() // 0x04 || x || y
	authData = append(authData, cborMapOf(
		cborUint(1), cborUint(2), // kty EC2
		cborUint(3), cborNeg(-7), // alg ES256
		cborNeg(-1), cborUint(1), // crv P-256
		cborNeg(-2), cborBytes(raw[1:33]),
		cborNeg(-3), cborBytes(raw[33:]),
	)...)
	var ext [][]byte
	if a.BundleVersion != "" {
		ext = append(ext, cborText("apple_bundle_version_01"), cborText(a.BundleVersion))
	}
	if a.Category != 0 {
		ext = append(ext, cborText("apple_validation_category_01"), cborBytes(binary.LittleEndian.AppendUint32(nil, a.Category)))
	}
	if len(ext) > 0 {
		authData = append(authData, cborMapOf(ext...)...)
	}
	nonce := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash...))
	nonceExt, err := asn1.Marshal(struct {
		Nonce []byte `asn1:"explicit,tag:1"`
	}{nonce[:]})
	if err != nil {
		return nil, nil, err
	}
	leaf := &x509.Certificate{
		SerialNumber:       randomSerial(),
		Subject:            pkix.Name{CommonName: "fakephone App Attest credential"},
		NotBefore:          time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2039, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 840, 113635, 100, 4, 24}},
		ExtraExtensions:    []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}, Value: nonceExt}},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, a.CA.Intermediate, &key.PublicKey, a.CA.interKey)
	if err != nil {
		return nil, nil, err
	}
	attestation = cborMapOf(
		cborText("fmt"), cborText("apple-appattest"),
		cborText("attStmt"), cborMapOf(
			cborText("x5c"), cborArrayOf(cborBytes(der), cborBytes(a.CA.Intermediate.Raw)),
			cborText("receipt"), cborBytes([]byte("fakephone receipt")),
		),
		cborText("authData"), cborBytes(authData),
	)
	return keyID, attestation, nil
}

// Assert returns the assertion App Attest makes with key over clientData.
func (a AppAttest) Assert(key *ecdsa.PrivateKey, clientData []byte) ([]byte, error) {
	rp := sha256.Sum256([]byte(a.AppID))
	authData := append(rp[:], 0x00)
	authData = binary.BigEndian.AppendUint32(authData, a.AssertCounter)
	cdh := sha256.Sum256(clientData)
	nonce := sha256.Sum256(append(append([]byte{}, authData...), cdh[:]...))
	digest := sha256.Sum256(nonce[:])
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	return cborMapOf(
		cborText("signature"), cborBytes(sig),
		cborText("authenticatorData"), cborBytes(authData),
	), nil
}

// A CBOR (RFC 8949) encoder for the definite-length items App Attest uses.

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= 0xff:
		return []byte{major<<5 | 24, byte(n)}
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func cborUint(n uint64) []byte  { return cborHead(0, n) }
func cborNeg(n int64) []byte    { return cborHead(1, uint64(-1-n)) }
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

func cborArrayOf(items ...[]byte) []byte {
	out := cborHead(4, uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// cborMapOf encodes alternating keys and values.
func cborMapOf(kv ...[]byte) []byte {
	out := cborHead(5, uint64(len(kv)/2))
	for _, it := range kv {
		out = append(out, it...)
	}
	return out
}
