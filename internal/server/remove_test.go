package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/frict-auth/frict-server/internal/fakephone"
	"github.com/frict-auth/frict-server/internal/store"
)

// remove sends the phone's signed removal for a.
func (f *fixture) remove(a fakephone.Activation, phone *fakephone.Phone) *http.Request {
	f.t.Helper()
	return must[*http.Request](f.t)(phone.RemoveRequest(a, f.now()))
}

// wantEnrolled requires a to still have its device, and its pushes to work.
func (f *fixture) wantEnrolled(a fakephone.Activation, phone *fakephone.Phone) {
	f.t.Helper()
	if _, err := f.st.DeviceOf(context.Background(), a.UserID); err != nil {
		f.t.Fatalf("%s after a refused removal: %v, want its device kept", a.UserID, err)
	}
	f.wantPushed(a, phone)
}

// wantUnknownUser requires /auth for userID to get Duo's answer for an
// unknown user.
func (f *fixture) wantUnknownUser(userID string) {
	f.t.Helper()
	f.wantDuoFail(f.duo("/auth/v2/auth", authParams(userID), secret), 40002)
}

func (f *fixture) wantDuoFail(w interface {
	Result() *http.Response
}, code int) {
	f.t.Helper()
	resp := w.Result()
	var body struct {
		Stat string
		Code int
	}
	if resp.StatusCode != http.StatusBadRequest || json.NewDecoder(resp.Body).Decode(&body) != nil || body.Stat != "FAIL" || body.Code != code {
		f.t.Fatalf("/auth: %d %+v, want 400 FAIL code %d", resp.StatusCode, body, code)
	}
}

// TestRemoveDeletesEnrollmentAndLoginRecords: removal deletes the user's
// device and every challenge, answered or not; bob's are untouched. After
// it /auth for that user is Duo's unknown user, its activation is invalid,
// and its key verifies nothing; a second removal finds nothing to remove.
func TestRemoveDeletesEnrollmentAndLoginRecords(t *testing.T) {
	f := newFixture(t)
	a, phone := f.enrolledPhone("alice")
	b, bobPhone := f.enrolledPhone("bob")
	f.push(a, phone, "approve", "", "allow")
	f.push(a, phone, "deny", "not_me", "fraud")
	f.push(b, bobPhone, "approve", "", "allow")

	wantStatus(t, "remove", f.serve(f.remove(a, phone)), http.StatusOK, "{}")

	if n := f.challengeCount(a.UserID); n != 0 {
		t.Fatalf("alice's challenges after removal = %d, want 0", n)
	}
	if _, err := f.st.DeviceOf(context.Background(), a.UserID); !errors.Is(err, store.ErrNoDevice) {
		t.Fatalf("alice's device after removal: %v, want ErrNoDevice", err)
	}
	f.wantUnknownUser(a.UserID)
	if got := f.status(a); got != "invalid" {
		t.Fatalf("enroll_status after removal = %q, want invalid", got)
	}
	wantStatus(t, "poll after removal", f.serve(must[*http.Request](t)(phone.PendingRequest(a, f.now()))), http.StatusUnauthorized, `{"error":"unauthorized"}`)
	wantStatus(t, "second remove", f.serve(f.remove(a, phone)), http.StatusNotFound, `{"error":"not_found"}`)

	if n := f.challengeCount(b.UserID); n != 1 {
		t.Fatalf("bob's challenges after alice's removal = %d, want 1", n)
	}
	f.wantEnrolled(b, bobPhone)
}

// TestRemoveDuringPushEndsAuthAsUnknownUser: an /auth waiting on a push
// when its user is removed ends with Duo's unknown user, not an error.
func TestRemoveDuringPushEndsAuthAsUnknownUser(t *testing.T) {
	f := newFixtureTTL(t, time.Second)
	a, phone := f.enrolledPhone("alice")
	done := f.startAuth(context.Background(), a.UserID)
	f.pending(a, phone, 1)
	wantStatus(t, "remove", f.serve(f.remove(a, phone)), http.StatusOK, "{}")
	select {
	case w := <-done:
		f.wantDuoFail(w, 40002)
	case <-time.After(10 * time.Second):
		t.Fatal("/auth did not return within 10s")
	}
}

// TestRemoveOfAnUnknownUserIsNotFound: a well-formed, fresh removal for a
// user ID with no enrolled device is 404, whoever signed it.
func TestRemoveOfAnUnknownUserIsNotFound(t *testing.T) {
	f := newFixture(t)
	a, phone := f.enrolledPhone("alice")
	for name, userID := range map[string]string{
		"never issued":            "DU" + strings.Repeat("A", 26),
		"issued, never activated": f.enroll("bob").UserID,
	} {
		r := must[*http.Request](t)(phone.RemoveRequest(fakephone.Activation{Host: host, UserID: userID}, f.now()))
		wantStatus(t, name, f.serve(r), http.StatusNotFound, `{"error":"not_found"}`)
	}
	f.wantEnrolled(a, phone)
}

// TestRemoveNeedsTheDevicesSignature: only the device_key's signature over
// this endpoint removes an enrollment. Nothing else does, and every refusal
// is 401, never the 404 that tells the app its enrollment is gone.
func TestRemoveNeedsTheDevicesSignature(t *testing.T) {
	f := newFixture(t)
	a, phone := f.enrolledPhone("alice")
	thief := newPhone(t)
	signedBy := func(key *fakephone.Phone, approval bool) *http.Request {
		k := key.DeviceKey
		if approval {
			k = key.ApprovalKey
		}
		return must[*http.Request](t)(fakephone.SignedRequest("https://"+host, fakephone.RemovePath, a.UserID, f.now().Unix(), []byte("{}"), k))
	}
	unsigned := f.remove(a, phone)
	unsigned.Header.Del("Authorization")
	bogus := f.remove(a, phone)
	bogus.Header.Set("Authorization", "Frict-P256 "+a.UserID+":"+strconv.FormatInt(f.now().Unix(), 10)+":MEUCIQ")
	for name, r := range map[string]*http.Request{
		"unsigned":            unsigned,
		"bogus signature":     bogus,
		"another phone's key": signedBy(thief, false),
		"the approval_key":    signedBy(phone, true),
		"signed for pending":  signedForPath(t, phone, a, fakephone.RemovePath, fakephone.PendingPath, []byte("{}"), f.now()),
		"signed for fid":      signedForPath(t, phone, a, fakephone.RemovePath, fakephone.FIDPath, []byte("{}"), f.now()),
		"stale":               must[*http.Request](t)(phone.RemoveRequest(a, f.now().Add(-6*time.Minute))),
		"from the future":     must[*http.Request](t)(phone.RemoveRequest(a, f.now().Add(6*time.Minute))),
	} {
		wantStatus(t, name, f.serve(r), http.StatusUnauthorized, `{"error":"unauthorized"}`)
	}
	f.wantEnrolled(a, phone)
}

func TestRemoveRejectsABody(t *testing.T) {
	f := newFixture(t)
	a, phone := f.enrolledPhone("alice")
	r := must[*http.Request](t)(fakephone.SignedRequest("https://"+host, fakephone.RemovePath, a.UserID, f.now().Unix(), []byte(`{"user_id":"x"}`), phone.DeviceKey))
	wantStatus(t, "remove with a field", f.serve(r), http.StatusBadRequest, `{"error":"bad_request"}`)
	f.wantEnrolled(a, phone)
}

// heldClose holds CloseChallenge until release is closed, as a slow
// database write holds the /auth that the device's answer woke.
type heldClose struct {
	Store
	release chan struct{}
}

func (h heldClose) CloseChallenge(ctx context.Context, id []byte) (store.Outcome, error) {
	<-h.release
	return h.Store.CloseChallenge(ctx, id)
}

// TestRemoveRightAfterAnswerKeepsTheAnswer: a phone removed right after it
// answers, before the woken /auth reads the store, still gets its answer
// to Authentik, fraud for not_me. The next /auth is Duo's unknown user.
func TestRemoveRightAfterAnswerKeepsTheAnswer(t *testing.T) {
	tests := []struct {
		decision, reason string
		result, status   string
	}{
		{"approve", "", "allow", "allow"},
		{"deny", "cancel", "deny", "deny"},
		{"deny", "not_me", "deny", "fraud"},
	}
	for _, tc := range tests {
		t.Run(tc.decision+" "+tc.reason, func(t *testing.T) {
			f := newFixture(t)
			release := make(chan struct{})
			releaseClose := sync.OnceFunc(func() { close(release) })
			defer releaseClose()
			f.srv = New(f.verifier(), heldClose{f.st, release}, time.Minute, testSafeguards, LoopbackProxies, nil, testAttestation(t, f.revocation), testAppAttest(t), store.MinAppVersions{}, slog.New(slog.DiscardHandler))
			f.h = f.srv.Handler()
			a, phone := f.enrolledPhone("alice")
			done := f.startAuth(context.Background(), a.UserID)
			id := f.pending(a, phone, 1)[0]

			wantStatus(t, "answer", f.answer(a, phone, id, tc.decision, tc.reason), http.StatusOK, "{}")
			wantStatus(t, "remove", f.serve(f.remove(a, phone)), http.StatusOK, "{}")
			if n := f.challengeCount(a.UserID); n != 0 {
				t.Fatalf("alice's challenges after removal = %d, want 0", n)
			}
			releaseClose()
			wantResult(t, f.authResult(done), tc.result, tc.status)
			f.wantUnknownUser(a.UserID)
		})
	}
}
