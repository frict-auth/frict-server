package appattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/frict-auth/frict-server/internal/fakephone"
)

var t0 = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

// appleSample is the attestation in Apple's Attestation Object Validation
// Guide, made under Apple's real root.
type appleSample struct {
	AppID          string `json:"app_id"`
	ClientDataHash string `json:"client_data_hash"`
	KeyID          string `json:"key_id"`
	Attestation    string `json:"attestation"`
	Nonce          string `json:"nonce"`
}

func loadAppleSample(t *testing.T) (s appleSample, keyID, att []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/apple_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	keyID, err = base64.StdEncoding.DecodeString(s.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	att, err = base64.StdEncoding.DecodeString(s.Attestation)
	if err != nil {
		t.Fatal(err)
	}
	return s, keyID, att
}

// sampleTime is inside the sample credential certificate's validity,
// 2026-04-20T18:13:12Z to 2026-04-23T18:13:12Z.
var sampleTime = time.Date(2026, 4, 21, 0, 0, 0, 0, time.UTC)

// TestAppleSample: Apple's sample passes every step under the pinned root
// up to its validation category, 1 (an operating system executable), which
// Frict refuses. Each earlier step's intermediate value is Apple's.
func TestAppleSample(t *testing.T) {
	s, keyID, att := loadAppleSample(t)
	certs, authData, err := decodeAttestation(att)
	if err != nil {
		t.Fatal(err)
	}
	nonce := sha256.Sum256(append(append([]byte{}, authData...), s.ClientDataHash...))
	certNonce, err := credCertNonce(certs[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(nonce[:]); got != s.Nonce || !bytes.Equal(certNonce, nonce[:]) {
		t.Errorf("nonce %s, credCert %x; Apple's is %s", got, certNonce, s.Nonce)
	}
	ad, err := parseAuthData(authData)
	if err != nil {
		t.Fatal(err)
	}
	if ad.counter != 0 || ad.category == nil || *ad.category != 1 || ad.bundleVersion != "1" || !bytes.Equal(ad.credID, keyID) {
		t.Errorf("authData counter %d, category %v, bundle version %q, credentialId %x", ad.counter, ad.category, ad.bundleVersion, ad.credID)
	}

	v := &Verifier{Roots: AppleRoots(), AppIDs: []string{"FAKETEAM42.app.frict.ios", s.AppID}}
	_, err = v.Attest(sampleTime, keyID, att, []byte(s.ClientDataHash))
	wantReason(t, err, ReasonValidationCategory)

	// Every reason below comes from a step before the category: these show
	// the sample reaches it only by passing them.
	_, err = (&Verifier{Roots: AppleRoots(), AppIDs: []string{"1234567890.com.example.other"}}).Attest(sampleTime, keyID, att, []byte(s.ClientDataHash))
	wantReason(t, err, ReasonAppID)
	_, err = v.Attest(sampleTime.AddDate(0, 0, 3), keyID, att, []byte(s.ClientDataHash))
	wantReason(t, err, ReasonUntrustedChain)
	_, err = v.Attest(sampleTime, keyID, att, []byte("another_server_challenge"))
	wantReason(t, err, ReasonNonceMismatch)
	ca, err := fakephone.SharedAppleCA()
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&Verifier{Roots: pool(ca.Root), AppIDs: v.AppIDs}).Attest(sampleTime, keyID, att, []byte(s.ClientDataHash))
	wantReason(t, err, ReasonUntrustedChain)
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	var r *Rejection
	if !errors.As(err, &r) || r.Reason != reason {
		t.Errorf("got %v, want rejection %s", err, reason)
	}
}

type vector struct {
	key            *ecdsa.PrivateKey
	keyID, att     []byte
	clientDataHash []byte
}

func makeVector(t *testing.T, a fakephone.AppAttest) vector {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cdh := sha256.Sum256([]byte("ACTIVATIONCODE"))
	keyID, att, err := a.Attest(key, cdh[:])
	if err != nil {
		t.Fatal(err)
	}
	return vector{key, keyID, att, cdh[:]}
}

func testVerifier(t *testing.T) (*Verifier, fakephone.AppAttest) {
	t.Helper()
	a, err := fakephone.DefaultAppAttest()
	if err != nil {
		t.Fatal(err)
	}
	return &Verifier{Roots: pool(a.CA.Root), AppIDs: []string{"OTHERTEAM1.app.frict.ios", fakephone.IOSAppID}}, a
}

func TestAttest(t *testing.T) {
	v, a := testVerifier(t)
	vec := makeVector(t, a)
	k, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public.Equal(&vec.key.PublicKey) || k.AppID != fakephone.IOSAppID || k.Environment != Production || k.BundleVersion != "1000" {
		t.Errorf("got %+v", k)
	}
}

func TestAttestRejects(t *testing.T) {
	other, err := fakephone.NewCA(time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, reason string
		change       func(*fakephone.AppAttest, *Verifier)
	}{
		{"another root", ReasonUntrustedChain, func(a *fakephone.AppAttest, _ *Verifier) { a.CA = other }},
		{"another App ID", ReasonAppID, func(a *fakephone.AppAttest, _ *Verifier) { a.AppID = "FAKETEAM42.app.frict.other" }},
		{"no App IDs", ReasonAppID, func(_ *fakephone.AppAttest, v *Verifier) { v.AppIDs = nil }},
		{"counter not 0", ReasonCounter, func(a *fakephone.AppAttest, _ *Verifier) { a.AttestCounter = 1 }},
		{"development key", ReasonEnvironment, func(a *fakephone.AppAttest, _ *Verifier) { a.Development = true }},
		{"another credential ID", ReasonCredentialID, func(a *fakephone.AppAttest, _ *Verifier) { a.CredentialID = make([]byte, 32) }},
		{"development-signed app", ReasonValidationCategory, func(a *fakephone.AppAttest, _ *Verifier) { a.Category = CategoryDevelopment }},
		{"ad-hoc app", ReasonValidationCategory, func(a *fakephone.AppAttest, _ *Verifier) { a.Category = 5 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, a := testVerifier(t)
			c.change(&a, v)
			vec := makeVector(t, a)
			_, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
			wantReason(t, err, c.reason)
		})
	}

	t.Run("another challenge", func(t *testing.T) {
		v, a := testVerifier(t)
		vec := makeVector(t, a)
		other := sha256.Sum256([]byte("OTHERCODE"))
		_, err := v.Attest(t0, vec.keyID, vec.att, other[:])
		wantReason(t, err, ReasonNonceMismatch)
	})
	t.Run("another key ID", func(t *testing.T) {
		v, a := testVerifier(t)
		vec := makeVector(t, a)
		_, err := v.Attest(t0, make([]byte, 32), vec.att, vec.clientDataHash)
		wantReason(t, err, ReasonKeyIDMismatch)
	})
	t.Run("credential certificate expired", func(t *testing.T) {
		v, a := testVerifier(t)
		vec := makeVector(t, a)
		_, err := v.Attest(time.Date(2039, 6, 1, 0, 0, 0, 0, time.UTC), vec.keyID, vec.att, vec.clientDataHash)
		wantReason(t, err, ReasonUntrustedChain)
	})
	t.Run("truncated", func(t *testing.T) {
		v, a := testVerifier(t)
		vec := makeVector(t, a)
		_, err := v.Attest(t0, vec.keyID, vec.att[:len(vec.att)-1], vec.clientDataHash)
		wantReason(t, err, ReasonMalformed)
	})
}

func TestAttestDevelopment(t *testing.T) {
	for _, c := range []struct {
		name    string
		change  func(*fakephone.AppAttest)
		wantEnv Environment
	}{
		{"development key", func(a *fakephone.AppAttest) { a.Development = true }, Development},
		{"development-signed app", func(a *fakephone.AppAttest) { a.Development, a.Category = true, CategoryDevelopment }, Development},
		{"production key still accepted", func(*fakephone.AppAttest) {}, Production},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, a := testVerifier(t)
			v.AllowDevelopment = true
			c.change(&a)
			vec := makeVector(t, a)
			k, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
			if err != nil || k.Environment != c.wantEnv {
				t.Errorf("got %+v, %v; want environment %s", k, err, c.wantEnv)
			}
		})
	}
}

// TestAttestWithoutExtensions: an attestation with no extensions map is
// accepted, with no bundle version.
func TestAttestWithoutExtensions(t *testing.T) {
	v, a := testVerifier(t)
	a.Category, a.BundleVersion = 0, ""
	vec := makeVector(t, a)
	k, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
	if err != nil || k.BundleVersion != "" {
		t.Errorf("got %+v, %v", k, err)
	}
}

func TestAssert(t *testing.T) {
	clientData := []byte("frict-app-attest-enroll-v1\nDU...\nCODE\nDK\nAK")
	for _, c := range []struct {
		name, reason string
		change       func(*fakephone.AppAttest)
		signed       []byte
	}{
		{"valid", "", func(*fakephone.AppAttest) {}, clientData},
		{"over other client data", ReasonAssertionSignature, func(*fakephone.AppAttest) {}, []byte("frict-app-attest-enroll-v1\nDU...\nCODE\nDK\nAK2")},
		{"another App ID", ReasonAppID, func(a *fakephone.AppAttest) { a.AppID = "OTHERTEAM1.app.frict.ios" }, clientData},
		{"counter 0", ReasonCounter, func(a *fakephone.AppAttest) { a.AssertCounter = 0 }, clientData},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, a := testVerifier(t)
			vec := makeVector(t, a)
			k, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
			if err != nil {
				t.Fatal(err)
			}
			c.change(&a)
			assertion, err := a.Assert(vec.key, c.signed)
			if err != nil {
				t.Fatal(err)
			}
			err = k.Assert(assertion, clientData)
			if c.reason == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			wantReason(t, err, c.reason)
		})
	}
	t.Run("another key", func(t *testing.T) {
		v, a := testVerifier(t)
		vec := makeVector(t, a)
		k, err := v.Attest(t0, vec.keyID, vec.att, vec.clientDataHash)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := a.Assert(makeVector(t, a).key, clientData)
		if err != nil {
			t.Fatal(err)
		}
		wantReason(t, k.Assert(assertion, clientData), ReasonAssertionSignature)
	})
	t.Run("short authenticator data", func(t *testing.T) {
		k := Key{AppID: fakephone.IOSAppID}
		wantReason(t, k.Assert([]byte{0xa2, 0x69, 's', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', 0x40,
			0x71, 'a', 'u', 't', 'h', 'e', 'n', 't', 'i', 'c', 'a', 't', 'o', 'r', 'D', 'a', 't', 'a', 0x41, 0}, clientData), ReasonMalformed)
	})
}

// TestAppleRootsPinned: AppleRoots is the root Apple publishes, by its
// SHA-256 fingerprint.
func TestAppleRootsPinned(t *testing.T) {
	block, _ := pem.Decode(appleRootPEM)
	if block == nil {
		t.Fatal("no PEM block")
	}
	const want = "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"
	if got := sha256.Sum256(block.Bytes); hex.EncodeToString(got[:]) != want {
		t.Fatalf("embedded root fingerprint %x, want %s", got, want)
	}
}
