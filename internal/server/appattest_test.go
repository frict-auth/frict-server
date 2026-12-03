package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/frict-auth/frict-server/internal/appattest"
	"github.com/frict-auth/frict-server/internal/fakephone"
	"github.com/frict-auth/frict-server/internal/store"
)

// testAppAttest trusts fakephone's Apple stand-in root and accepts its App
// ID, in production.
func testAppAttest(t *testing.T) *appattest.Verifier {
	t.Helper()
	ca, err := fakephone.SharedAppleCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Root)
	return &appattest.Verifier{Roots: roots, AppIDs: []string{fakephone.IOSAppID}}
}

func newIOSPhone(t *testing.T) *fakephone.Phone {
	t.Helper()
	return must[*fakephone.Phone](t)(fakephone.NewIOS())
}

// TestIOSEnroll: an iPhone enrolls with App Attest, is stored as iOS with
// its App Attest objects, and then polls and answers like any device.
func TestIOSEnroll(t *testing.T) {
	f := newFixture(t)
	a := f.enroll("alice")
	phone := newIOSPhone(t)
	r := must[*http.Request](t)(phone.EnrollRequest(a, f.now()))
	body := must[[]byte](t)(io.ReadAll(r.Body))
	r.Body = io.NopCloser(bytes.NewReader(body))
	wantStatus(t, "enroll", f.serve(r), http.StatusOK, `{"username":"alice"}`)

	d, err := f.st.DeviceOf(context.Background(), a.UserID)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		AppAttest json.RawMessage `json:"app_attest"`
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if d.Platform != store.IOS || !bytes.Equal(d.Attestation, sent.AppAttest) || d.AppVersion != fakephone.AppVersion {
		t.Fatalf("stored device: platform %s, version %d, attestation %s; want ios, %d, %s", d.Platform, d.AppVersion, d.Attestation, fakephone.AppVersion, sent.AppAttest)
	}
	if got := f.status(a); got != "success" {
		t.Fatalf("enroll_status = %q, want success", got)
	}
	f.wantPushed(a, phone)
}

// TestIOSEnrollRejects: each App Attest object that doesn't hold is a 401
// that leaves the code unspent, with one security line naming the reason.
func TestIOSEnrollRejects(t *testing.T) {
	other, err := fakephone.NewCA(time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	otherKey := spkiString(t, newPhone(t))
	for _, c := range []struct {
		name, reason string
		change       func(*fakephone.AppAttest)
	}{
		{"wrong root", appattest.ReasonUntrustedChain, func(a *fakephone.AppAttest) { a.CA = other }},
		{"wrong rpId", appattest.ReasonAppID, func(a *fakephone.AppAttest) { a.AppID = "FAKETEAM42.app.frict.other" }},
		{"wrong challenge", appattest.ReasonNonceMismatch, func(a *fakephone.AppAttest) { a.Challenge = "ANOTHERCODE" }},
		{"nonzero counter", appattest.ReasonCounter, func(a *fakephone.AppAttest) { a.AttestCounter = 1 }},
		{"development aaguid in production", appattest.ReasonEnvironment, func(a *fakephone.AppAttest) { a.Development = true }},
		{"development-signed app in production", appattest.ReasonValidationCategory, func(a *fakephone.AppAttest) { a.Category = appattest.CategoryDevelopment }},
		{"assertion not covering the approval key", appattest.ReasonAssertionSignature, func(a *fakephone.AppAttest) { a.ClientDataApprovalKey = otherKey }},
		{"assertion not covering user_id", appattest.ReasonAssertionSignature, func(a *fakephone.AppAttest) { a.ClientDataUserID = "DU" + strings.Repeat("A", 26) }},
		{"assertion counter 0", appattest.ReasonCounter, func(a *fakephone.AppAttest) { a.AssertCounter = 0 }},
		{"attested bundle version is not the header's", reasonBundleVersion, func(a *fakephone.AppAttest) { a.BundleVersion = "999" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, logs := newLoggedFixture(t)
			a := f.enroll("alice")
			phone := newIOSPhone(t)
			c.change(phone.AppAttest)
			skip := lineCount(logs)
			f.rejectEnroll(must[*http.Request](t)(phone.EnrollRequest(a, f.now())), a)
			if got := f.status(a); got != "waiting" {
				t.Fatalf("after a rejected App Attest: %q, want waiting", got)
			}
			lines := securityLines(t, logs, skip)
			if len(lines) != 1 {
				t.Fatalf("%d security lines, want 1: %v", len(lines), lines)
			}
			want := map[string]any{"event": "attestation_rejected", "endpoint": fakephone.EnrollPath, "reason": c.reason, "key": "app_attest", "user_id": a.UserID}
			for k, v := range want {
				if lines[0][k] != v {
					t.Errorf("security line %v: %s = %v, want %v", lines[0], k, lines[0][k], v)
				}
			}
		})
	}
}

// TestIOSEnrollDevelopment: with development allowed, a development key of
// a development-signed app enrolls.
func TestIOSEnrollDevelopment(t *testing.T) {
	f := newFixture(t)
	f.srv.appAttest.AllowDevelopment = true
	a := f.enroll("alice")
	phone := newIOSPhone(t)
	phone.AppAttest.Development, phone.AppAttest.Category = true, appattest.CategoryDevelopment
	wantStatus(t, "enroll", f.serve(must[*http.Request](t)(phone.EnrollRequest(a, f.now()))), http.StatusOK, `{"username":"alice"}`)
}

// TestEnrollNeedsExactlyOneAttestation: a body with both attestation and
// app_attest, or neither, is a malformed enroll body.
func TestEnrollNeedsExactlyOneAttestation(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(m map[string]any, android, ios map[string]any)
	}{
		{"both", func(m, android, _ map[string]any) { m["attestation"] = android["attestation"] }},
		{"neither", func(m, _, _ map[string]any) { delete(m, "app_attest") }},
		{"app_attest null", func(m, _, _ map[string]any) { m["app_attest"] = nil }},
		{"app_attest missing assertion", func(m, _, ios map[string]any) {
			delete(ios["app_attest"].(map[string]any), "assertion")
			m["app_attest"] = ios["app_attest"]
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, logs := newLoggedFixture(t)
			a := f.enroll("alice")
			phone := newIOSPhone(t)
			ios := decodeBody(t, must[*http.Request](t)(phone.EnrollRequest(a, f.now())))
			m := decodeBody(t, must[*http.Request](t)(phone.EnrollRequest(a, f.now())))
			android := map[string]any{}
			if err := json.Unmarshal(must[[]byte](t)(newPhone(t).EnrollBody(a.Code)), &android); err != nil {
				t.Fatal(err)
			}
			c.edit(m, android, ios)
			body := must[[]byte](t)(json.Marshal(m))
			skip := lineCount(logs)
			f.rejectEnroll(must[*http.Request](t)(fakephone.SignedRequest("https://"+host, fakephone.EnrollPath, a.UserID, f.now().Unix(), body, phone.DeviceKey)), a)
			lines := securityLines(t, logs, skip)
			if len(lines) != 1 || lines[0]["reason"] != "bad_enroll_body" {
				t.Fatalf("security lines %v, want one bad_enroll_body", lines)
			}
		})
	}
}

func decodeBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	m := map[string]any{}
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func spkiString(t *testing.T, p *fakephone.Phone) string {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal(must[[]byte](t)(p.EnrollBody("X")), &m); err != nil {
		t.Fatal(err)
	}
	return m["approval_key"].(string)
}

// TestMinAppVersionPerPlatform: each device is held to its own platform's
// minimum, at enrollment, on signed requests and at /auth.
func TestMinAppVersionPerPlatform(t *testing.T) {
	logs := &syncBuffer{}
	f := newFixtureMin(t, time.Minute, testSafeguards, nil, store.MinAppVersions{Android: 2000, IOS: 1000}, slog.New(slog.NewJSONHandler(logs, nil)))

	android := f.enroll("alice")
	wantStatus(t, "Android 1000 enrolls", f.serve(must[*http.Request](t)(newPhone(t).EnrollRequest(android, f.now()))),
		http.StatusUpgradeRequired, `{"error":"app_update_required","min_version":2000}`)

	a := f.enroll("bob")
	phone := newIOSPhone(t)
	wantStatus(t, "iOS 1000 enrolls", f.serve(must[*http.Request](t)(phone.EnrollRequest(a, f.now()))), http.StatusOK, `{"username":"bob"}`)
	f.wantPushed(a, phone)

	phone.AppVersion = 999
	wantStatus(t, "iOS 999 polls", f.serve(must[*http.Request](t)(phone.PendingRequest(a, f.now()))),
		http.StatusUpgradeRequired, `{"error":"app_update_required","min_version":1000}`)
	got := f.authResult(f.startAuth(context.Background(), a.UserID))
	if got["result"] != "deny" || !strings.Contains(got["status_msg"], "update it from the App Store") {
		t.Fatalf("/auth for an outdated iPhone = %v, want deny asking for an App Store update", got)
	}
	for _, want := range []string{
		`"msg":"app update required","endpoint":"/device/v1/pending","reason":"below_minimum","app_version":999,"min_app_version":1000,"user_id":"` + a.UserID + `","platform":"ios"`,
		`"msg":"push refused","user_id":"` + a.UserID + `","lock":"outdated","min_app_version":1000,"platform":"ios"`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %s:\n%s", want, logs)
		}
	}
}
