// Package server routes Frict's HTTP API: Duo's Auth API for Authentik on
// /auth/v2/*, the device API on /device/v1/*, and /healthz.
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/frict-auth/frict-server/internal/appattest"
	"github.com/frict-auth/frict-server/internal/attest"
	"github.com/frict-auth/frict-server/internal/devicesig"
	"github.com/frict-auth/frict-server/internal/duosig"
	"github.com/frict-auth/frict-server/internal/push"
	"github.com/frict-auth/frict-server/internal/store"
)

const (
	maxBodyBytes = 64 << 10

	// ActivationValidity is how long an activation code from /auth/v2/enroll
	// can enroll a device. Authentik sends no valid_secs.
	ActivationValidity = 15 * time.Minute

	// PollInterval is how many seconds a device waits between polls of
	// /device/v1/pending.
	PollInterval = 5
)

type Store interface {
	Ping(ctx context.Context) error
	CreateEnrollment(ctx context.Context, userID, username, code string, now, expires time.Time) error
	EnrollmentStatusOf(ctx context.Context, userID, code string, now time.Time) (store.EnrollmentStatus, error)
	Enroll(ctx context.Context, code, claimedUserID string, d store.Device) (string, error)
	DeviceOf(ctx context.Context, userID string) (store.Device, error)
	SetFID(ctx context.Context, userID, fid string) error
	SetAppVersion(ctx context.Context, userID string, version int) error
	ClearFID(ctx context.Context, userID, fid string) error
	StartPush(ctx context.Context, c store.Challenge, lim store.Limits) (store.Lock, error)
	PendingChallenges(ctx context.Context, userID string, now time.Time) ([]store.Challenge, error)
	PendingChallenge(ctx context.Context, id []byte, userID string, now time.Time) (store.Challenge, error)
	AnswerChallenge(ctx context.Context, id []byte, userID string, answer store.Outcome, now time.Time, notMe store.NotMe) error
	CloseChallenge(ctx context.Context, id []byte) (store.Outcome, error)
	RemoveUser(ctx context.Context, userID string) error
}

// Safeguards limit pushes and say when not_me denies pause them
// (docs/design.md Safeguards). Durations are whole seconds.
type Safeguards struct {
	// PushCap pushes since a user's last successful login, after which
	// the user gets one push per PushCooldown.
	PushCap      int
	PushCooldown time.Duration
	// NotMeCount not_me denies within NotMeWindow stop pushes to that
	// user for Pause.
	NotMeCount  int
	NotMeWindow time.Duration
	Pause       time.Duration
}

// Server serves one Authentik Duo stage. The verifier's Host is the API
// hostname devices are sent to, and its Now is the server's clock.
type Server struct {
	verifier     duosig.Verifier
	store        Store
	challengeTTL time.Duration
	safeguards   Safeguards
	trusted      []netip.Prefix
	sender       push.Sender
	attest       *attest.Verifier
	appAttest    *appattest.Verifier
	// minAppVersions are the least app versions served per platform.
	minAppVersions store.MinAppVersions
	log            *slog.Logger

	pushes sync.WaitGroup

	mu       sync.Mutex
	answered map[string]chan store.Outcome // challenge ID -> its answer, sent once
}

// New returns a Server whose pushes expire challengeTTL after /auth/v2/auth
// creates them. challengeTTL is whole seconds, since the store keeps
// timestamps in seconds. Forwarding headers name the client only on
// requests from a trusted proxy. A nil sender sends no pushes: devices poll.
// att checks each Android enrollment's key attestations, appAtt each iOS
// enrollment's App Attest objects. Devices whose app is older than their
// platform's minimum are asked to update.
func New(v duosig.Verifier, st Store, challengeTTL time.Duration, sg Safeguards, trusted []netip.Prefix, sender push.Sender, att *attest.Verifier, appAtt *appattest.Verifier, minAppVersions store.MinAppVersions, log *slog.Logger) *Server {
	return &Server{verifier: v, store: st, challengeTTL: challengeTTL, safeguards: sg, trusted: trusted, sender: sender, attest: att, appAttest: appAtt, minAppVersions: minAppVersions, log: log, answered: map[string]chan store.Outcome{}}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.Handle("POST /auth/v2/enroll", s.duoSigned(s.duoEnroll))
	mux.Handle("POST /auth/v2/enroll_status", s.duoSigned(s.duoEnrollStatus))
	mux.Handle("POST /auth/v2/auth", s.duoSigned(s.duoAuth))
	mux.HandleFunc("POST /device/v1/enroll", s.deviceEnroll)
	mux.HandleFunc("POST /device/v1/pending", s.devicePending)
	mux.HandleFunc("POST /device/v1/challenge", s.deviceChallenge)
	mux.HandleFunc("POST /device/v1/answer", s.deviceAnswer)
	mux.HandleFunc("POST /device/v1/fid", s.deviceFID)
	mux.HandleFunc("POST /device/v1/remove", s.deviceRemove)
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Error("healthz: store unavailable", "err", err)
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, "ok\n")
}

// duoSigned answers 401 unless the request carries a valid sig v5 signature
// from the configured Authentik Duo stage, then hands next the request with
// its body intact.
func (s *Server) duoSigned(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			s.security(r, evDuoRequest, "unreadable_body", "")
			duoFail(w, http.StatusBadRequest, 40002, "Invalid request body")
			return
		}
		if err := s.verifier.Verify(r, body); err != nil {
			s.security(r, evDuoSignature, duoReason(err), duoUserID(body))
			duoFail(w, http.StatusUnauthorized, 40103, "Invalid signature in request credentials")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next(w, r)
	})
}

// duoParams decodes the JSON object of string parameters duo_client sends.
func duoParams(r *http.Request) (map[string]string, error) {
	p := map[string]string{}
	err := json.NewDecoder(r.Body).Decode(&p)
	return p, err
}

// duoEnroll answers duo_client's Auth.enroll with a new user and a single-use
// activation code for it. activation_code is the app link, which Authentik
// renders as a link; activation_barcode is a QR code of the link as a PNG data
// URL, which Authentik renders as an image source.
func (s *Server) duoEnroll(w http.ResponseWriter, r *http.Request) {
	p, err := duoParams(r)
	if err != nil || p["username"] == "" {
		s.security(r, evDuoRequest, "bad_params", "")
		duoFail(w, http.StatusBadRequest, 40002, "Missing required request parameters: username")
		return
	}
	userID := "DU" + rand.Text()
	code := rand.Text()
	now := s.verifier.Now()
	if err := s.store.CreateEnrollment(r.Context(), userID, p["username"], code, now, now.Add(ActivationValidity)); err != nil {
		s.log.Error("enroll: store", "err", err)
		duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
		return
	}
	s.log.Info("enrollment created", "user_id", userID, "username", p["username"])
	link := ActivationLink(s.verifier.Host, userID, code)
	barcode, err := qrDataURL(link)
	if err != nil {
		s.log.Error("enroll: qr", "err", err)
		duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
		return
	}
	duoOK(w, map[string]any{
		"activation_barcode": barcode,
		"activation_code":    link,
		"user_id":            userID,
		"username":           p["username"],
		"valid_secs":         int(ActivationValidity / time.Second),
	})
}

// duoEnrollStatus answers duo_client's Auth.enroll_status, whose
// activation_code is the link duoEnroll returned.
func (s *Server) duoEnrollStatus(w http.ResponseWriter, r *http.Request) {
	p, err := duoParams(r)
	if err != nil || p["user_id"] == "" || p["activation_code"] == "" {
		s.security(r, evDuoRequest, "bad_params", p["user_id"])
		duoFail(w, http.StatusBadRequest, 40002, "Missing required request parameters: user_id, activation_code")
		return
	}
	status := store.EnrollmentInvalid
	if code, ok := codeFromLink(p["activation_code"]); ok {
		status, err = s.store.EnrollmentStatusOf(r.Context(), p["user_id"], code, s.verifier.Now())
		if err != nil {
			s.log.Error("enroll_status: store", "err", err)
			duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
			return
		}
	}
	s.log.Info("enroll_status", "user_id", p["user_id"], "status", string(status))
	duoOK(w, status)
}

// ActivationLink is the app link for an activation: what the enrollment QR
// code encodes.
func ActivationLink(apiHost, userID, code string) string {
	q := url.Values{"host": {apiHost}, "user_id": {userID}, "code": {code}}
	return "frict://enroll?" + q.Encode()
}

func codeFromLink(link string) (string, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "frict" || u.Host != "enroll" {
		return "", false
	}
	code := u.Query().Get("code")
	return code, code != ""
}

// enrollRequest carries exactly one of Attestation (Android) and AppAttest
// (iOS).
type enrollRequest struct {
	ActivationCode string          `json:"activation_code"`
	DeviceKey      string          `json:"device_key"`
	ApprovalKey    string          `json:"approval_key"`
	Attestation    json.RawMessage `json:"attestation"`
	AppAttest      json.RawMessage `json:"app_attest"`
	FID            string          `json:"fid"`
}

// enrollReply's username is for the app to show; nothing server-side keys on it.
type enrollReply struct {
	Username string `json:"username"`
}

// deviceEnroll registers a phone's keys for the user its activation code was
// issued to. The signature is checked against the body's device_key, then
// the attestation, then the app version, before the code is spent; the
// header's user_id must be the code's user.
func (s *Server) deviceEnroll(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		s.security(r, evDeviceRequest, "unreadable_body", devicesig.ClaimedUserID(r.Header.Get("Authorization")))
		deviceFail(w, http.StatusBadRequest, "bad_request")
		return
	}
	now := s.verifier.Now()
	var req enrollRequest
	var dev store.Device
	var chains attestationChains
	var aa appAttestObjects
	userID, err := devicesig.Verify(r, body, now, func(string) (*ecdsa.PublicKey, error) {
		var key *ecdsa.PublicKey
		var perr error
		req, dev, chains, aa, key, perr = parseEnroll(body)
		return key, perr
	})
	if err != nil {
		event, reason := deviceRejection(err)
		s.security(r, event, reason, devicesig.ClaimedUserID(r.Header.Get("Authorization")))
		deviceFail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if dev.Platform == store.IOS {
		if reason := s.verifyAppAttest(r, now, userID, req, aa); reason != "" {
			s.security(r, evAttestation, reason, userID, "key", "app_attest")
			deviceFail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	} else {
		err = s.attest.Verify(r.Context(), now, []byte(req.ActivationCode),
			attest.Key{Name: "device_key", SPKI: dev.DeviceKey, Chain: chains.DeviceKey},
			attest.Key{Name: "approval_key", SPKI: dev.ApprovalKey, Chain: chains.ApprovalKey, UserAuth: true})
		var rejected *attest.Rejection
		switch {
		case errors.As(err, &rejected):
			s.security(r, evAttestation, rejected.Reason, userID, "key", rejected.Key)
			deviceFail(w, http.StatusUnauthorized, "unauthorized")
			return
		case err != nil:
			s.log.Error("device enroll: attestation", "err", err)
			deviceFail(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
	}
	version, reason := appVersion(r)
	if !s.appCurrent(w, r, userID, version, reason, dev.Platform) {
		return
	}
	dev.EnrolledAt = now
	dev.AppVersion = version
	username, err := s.store.Enroll(r.Context(), req.ActivationCode, userID, dev)
	switch {
	case errors.Is(err, store.ErrActivationInvalid), errors.Is(err, store.ErrActivationUsed), errors.Is(err, store.ErrUserMismatch):
		event, reason := deviceRejection(err)
		s.security(r, event, reason, userID)
		deviceFail(w, http.StatusUnauthorized, "unauthorized")
		return
	case err != nil:
		s.log.Error("device enroll: store", "err", err)
		deviceFail(w, http.StatusInternalServerError, "internal")
		return
	}
	s.log.Info("device enrolled", "user_id", userID)
	writeJSON(w, http.StatusOK, enrollReply{Username: username})
}

// verifyAppAttest checks an iOS enrollment: the App Attest key's
// attestation over the activation code, then its assertion over
// enrollClientData. It returns the rejection reason, or "" if both hold.
func (s *Server) verifyAppAttest(r *http.Request, now time.Time, userID string, req enrollRequest, aa appAttestObjects) string {
	codeHash := sha256.Sum256([]byte(req.ActivationCode))
	key, err := s.appAttest.Attest(now, aa.KeyID, aa.Attestation, codeHash[:])
	if err == nil {
		err = key.Assert(aa.Assertion, enrollClientData(userID, req.ActivationCode, req.DeviceKey, req.ApprovalKey))
	}
	var rejected *appattest.Rejection
	if errors.As(err, &rejected) {
		return rejected.Reason
	}
	if err != nil {
		return appattest.ReasonMalformed
	}
	if key.BundleVersion != "" && key.BundleVersion != r.Header.Get(AppVersionHeader) {
		return reasonBundleVersion
	}
	return ""
}

// reasonBundleVersion: the attested apple_bundle_version_01 is not the
// request's Frict-App-Version.
const reasonBundleVersion = "bundle_version"

// enrollClientData is what an iPhone's App Attest assertion signs at
// enrollment, joined by "\n": a tag, the header's user_id, the activation
// code and both public keys as the body carries them.
func enrollClientData(userID, code, deviceKey, approvalKey string) []byte {
	return []byte("frict-app-attest-enroll-v1\n" + userID + "\n" + code + "\n" + deviceKey + "\n" + approvalKey)
}

var errBadEnroll = errors.New("malformed enroll body")

// parseEnroll decodes an enroll body and returns the device it describes,
// its Android keys' attestation chains or its iOS App Attest objects, and
// its device_key, which must have signed the request.
func parseEnroll(body []byte) (enrollRequest, store.Device, attestationChains, appAttestObjects, *ecdsa.PublicKey, error) {
	var req enrollRequest
	var chains attestationChains
	var aa appAttestObjects
	fail := func(format string, a ...any) (enrollRequest, store.Device, attestationChains, appAttestObjects, *ecdsa.PublicKey, error) {
		return req, store.Device{}, chains, aa, nil, fmt.Errorf("%w: %s", errBadEnroll, fmt.Sprintf(format, a...))
	}
	if err := decodeStrict(body, &req); err != nil {
		return fail("%v", err)
	}
	if req.ActivationCode == "" || req.FID == "" {
		return fail("activation_code and fid are required")
	}
	deviceDER, deviceKey, err := parseP256(req.DeviceKey)
	if err != nil {
		return fail("device_key: %v", err)
	}
	approvalDER, _, err := parseP256(req.ApprovalKey)
	if err != nil {
		return fail("approval_key: %v", err)
	}
	dev := store.Device{DeviceKey: deviceDER, ApprovalKey: approvalDER, FID: req.FID}
	switch {
	case (req.Attestation == nil) == (req.AppAttest == nil):
		return fail("want exactly one of attestation and app_attest")
	case req.Attestation != nil:
		if chains, err = parseAttestation(req.Attestation); err != nil {
			return fail("attestation: %v", err)
		}
		dev.Attestation, dev.Platform = req.Attestation, store.Android
	default:
		if aa, err = parseAppAttest(req.AppAttest); err != nil {
			return fail("app_attest: %v", err)
		}
		dev.Attestation, dev.Platform = req.AppAttest, store.IOS
	}
	return req, dev, chains, aa, deviceKey, nil
}

// appAttestObjects are an iPhone's App Attest key ID, the key's attestation
// object and its assertion over the enrollment.
type appAttestObjects struct {
	KeyID, Attestation, Assertion []byte
}

// parseAppAttest decodes app_attest's three base64url fields, each
// required. appattest.Verifier checks what they hold.
func parseAppAttest(raw json.RawMessage) (appAttestObjects, error) {
	var a struct {
		KeyID       string `json:"key_id"`
		Attestation string `json:"attestation"`
		Assertion   string `json:"assertion"`
	}
	if err := decodeStrict(raw, &a); err != nil {
		return appAttestObjects{}, err
	}
	var out appAttestObjects
	for _, f := range []struct {
		name string
		in   string
		dst  *[]byte
	}{{"key_id", a.KeyID, &out.KeyID}, {"attestation", a.Attestation, &out.Attestation}, {"assertion", a.Assertion, &out.Assertion}} {
		b, err := base64.RawURLEncoding.Strict().DecodeString(f.in)
		if err != nil || len(b) == 0 {
			return appAttestObjects{}, fmt.Errorf("%s is not non-empty base64url", f.name)
		}
		*f.dst = b
	}
	return out, nil
}

// parseP256 decodes a base64url SPKI P-256 public key.
func parseP256(s string) ([]byte, *ecdsa.PublicKey, error) {
	der, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, nil, err
	}
	key, err := p256FromDER(der)
	return der, key, err
}

func p256FromDER(der []byte) (*ecdsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return key, nil
}

// decodeStrict decodes a JSON value from body into v, rejecting unknown
// fields.
func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// attestationChains are each key's certificates, DER, leaf first.
type attestationChains struct {
	DeviceKey, ApprovalKey [][]byte
}

// parseAttestation decodes a non-empty chain of base64url certificates for
// each key. attest.Verifier checks the certificates.
func parseAttestation(raw json.RawMessage) (attestationChains, error) {
	var a struct {
		DeviceKey   []string `json:"device_key"`
		ApprovalKey []string `json:"approval_key"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return attestationChains{}, err
	}
	decode := func(name string, chain []string) ([][]byte, error) {
		if len(chain) == 0 {
			return nil, fmt.Errorf("no chain for %s", name)
		}
		ders := make([][]byte, len(chain))
		for i, c := range chain {
			der, err := base64.RawURLEncoding.Strict().DecodeString(c)
			if err != nil || c == "" {
				return nil, fmt.Errorf("%s chain entry is not base64url", name)
			}
			ders[i] = der
		}
		return ders, nil
	}
	var c attestationChains
	var err error
	if c.DeviceKey, err = decode("device_key", a.DeviceKey); err != nil {
		return c, err
	}
	c.ApprovalKey, err = decode("approval_key", a.ApprovalKey)
	return c, err
}

// deviceFail writes a device API error.
func deviceFail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func duoOK(w http.ResponseWriter, response any) {
	writeJSON(w, http.StatusOK, map[string]any{"stat": "OK", "response": response})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// duoFail writes an error in the shape duo_client parses.
func duoFail(w http.ResponseWriter, status, code int, message string) {
	writeJSON(w, status, map[string]any{"stat": "FAIL", "code": code, "message": message})
}
