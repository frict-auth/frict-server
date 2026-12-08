package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/frict-auth/frict-server/internal/devicesig"
	"github.com/frict-auth/frict-server/internal/store"
)

// duoAuth answers duo_client's synchronous Auth.auth: it creates a challenge
// for the user's device and blocks until the device answers it, it expires,
// or the caller goes away. Authentik 2026.8.5 calls it with factor "auto"
// and reads only result (authenticator_validate/challenge.py:276-306).
func (s *Server) duoAuth(w http.ResponseWriter, r *http.Request) {
	p, err := duoParams(r)
	if err != nil {
		s.security(r, evDuoRequest, "bad_params", "")
		duoFail(w, http.StatusBadRequest, 40002, "Invalid request parameters")
		return
	}
	if p["async"] == "1" {
		s.security(r, evDuoRequest, "bad_params", p["user_id"])
		duoFail(w, http.StatusBadRequest, 40002, "Invalid request parameters: async is not supported")
		return
	}
	if p["factor"] != "auto" && p["factor"] != "push" {
		s.security(r, evDuoRequest, "bad_params", p["user_id"])
		duoFail(w, http.StatusBadRequest, 40002, "Invalid request parameters: factor must be auto or push")
		return
	}
	userID := p["user_id"]
	id := make([]byte, 16)
	rand.Read(id)
	now := s.verifier.Now()
	c := store.Challenge{
		ID:              id,
		UserID:          userID,
		DisplayUsername: p["display_username"],
		IPAddr:          p["ipaddr"],
		PushInfo:        p["pushinfo"],
		Type:            p["type"],
		CreatedAt:       now,
		ExpiresAt:       now.Add(s.challengeTTL),
	}
	answered := s.awaitAnswer(id)
	defer s.stopAwaiting(id)
	// Not cancelled with the request: a challenge, once stored, must reach
	// CloseChallenge below, or it stays pending for the device until it
	// expires.
	lock, err := s.store.StartPush(context.WithoutCancel(r.Context()), c, store.Limits{
		PushCap: s.safeguards.PushCap, Cooldown: s.safeguards.PushCooldown, MinAppVersions: s.minAppVersions,
	})
	switch {
	case errors.Is(err, store.ErrNoDevice):
		s.unknownUser(w, r, userID)
		return
	case err != nil:
		s.log.Error("auth: store", "err", err)
		duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
		return
	case lock == store.LockOutdated:
		dev, err := s.store.DeviceOf(r.Context(), userID)
		if err != nil {
			s.log.Error("auth: store", "err", err)
			duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
			return
		}
		s.log.Warn("push refused", "user_id", userID, "lock", string(lock), "min_app_version", s.minAppVersions.Of(dev.Platform), "platform", string(dev.Platform))
		duoOK(w, updateRequired(dev.Platform))
		return
	case lock != store.Unlocked:
		s.log.Warn("push refused", "user_id", userID, "lock", string(lock))
		duoOK(w, lockedOut(lock))
		return
	}
	s.log.Info("challenge created", "user_id", userID, "challenge_id", encodeID(id), "expires_in", s.challengeTTL.String())
	s.wake(userID, map[string]string{"challenge_id": encodeID(id), "user_id": userID})

	timer := time.NewTimer(s.challengeTTL)
	defer timer.Stop()
	var out store.Outcome
	select {
	case out = <-answered:
	case <-timer.C:
	case <-r.Context().Done():
	}
	if out.Status == "" {
		out, err = s.closeChallenge(r.Context(), id, answered)
	}
	if errors.Is(err, store.ErrChallengeNotFound) {
		s.unknownUser(w, r, userID)
		return
	}
	if err != nil {
		s.log.Error("auth: store", "err", err)
		duoFail(w, http.StatusInternalServerError, 50000, "Internal error")
		return
	}
	if r.Context().Err() != nil {
		s.log.Info("auth caller gone", "user_id", userID, "challenge_id", encodeID(id), "status", string(out.Status))
		return
	}
	s.log.Info("challenge closed", "user_id", userID, "challenge_id", encodeID(id), "status", string(out.Status), "reason", out.Reason)
	duoOK(w, duoResult(out))
}

// unknownUser answers /auth for a user_id with no device, never enrolled or
// removed, as Duo answers an unknown user: 400, code 40002.
func (s *Server) unknownUser(w http.ResponseWriter, r *http.Request, userID string) {
	s.security(r, evDuoRequest, "unknown_user", userID)
	duoFail(w, http.StatusBadRequest, 40002, "Invalid request parameters: user_id")
}

// duoResult is the /auth response for a challenge's outcome, in Duo's
// vocabulary (duo.com/docs/authapi, /auth status values). Authentik logs a
// deny's whole response in its login_failed event
// (authenticator_validate/challenge.py:292-305), so the status tells
// "not me" (fraud) apart from cancel (deny) and timeout there.
func duoResult(o store.Outcome) map[string]string {
	switch {
	case o.Status == store.ChallengeApproved:
		return map[string]string{"result": "allow", "status": "allow", "status_msg": "Success. Logging you in..."}
	case o.Status == store.ChallengeDenied && o.Reason == "not_me":
		return map[string]string{"result": "deny", "status": "fraud", "status_msg": "Login request reported as fraudulent."}
	case o.Status == store.ChallengeDenied:
		return map[string]string{"result": "deny", "status": "deny", "status_msg": "Login request denied."}
	default:
		return map[string]string{"result": "deny", "status": "timeout", "status_msg": "Login timed out."}
	}
}

// updateRequired is the /auth response for a device on platform whose app
// is below the minimum version. Authentik shows the user only "Duo denied
// access" and logs status_msg in its login_failed event.
func updateRequired(platform store.Platform) map[string]string {
	from := "Google Play"
	if platform == store.IOS {
		from = "the App Store"
	}
	return map[string]string{"result": "deny", "status": "deny",
		"status_msg": "Frict on the phone is out of date: update it from " + from + ", open it, then sign in again."}
}

// lockedOut is the /auth response when a safeguard refuses to push. Duo's
// Auth API documents status locked_out, "The user has been disabled due to
// authentication failures", with result deny (duo.com/docs/authapi, /auth
// response formats). status_msg says which safeguard, and Authentik records
// it in its login_failed event with the rest of the response.
func lockedOut(l store.Lock) map[string]string {
	msg := map[store.Lock]string{
		store.LockPaused: "Pushes paused after sign-ins were reported as fraudulent.",
		store.LockCapped: "Too many pushes since the last successful login; try again later.",
	}[l]
	return map[string]string{"result": "deny", "status": "locked_out", "status_msg": msg}
}

// closeChallenge expires challenge id if it is still pending and returns
// how it ended. A removal deletes an answered challenge before its /auth
// reads it, so an answer handed over on answered wins over the store's
// ErrChallengeNotFound.
func (s *Server) closeChallenge(ctx context.Context, id []byte, answered <-chan store.Outcome) (store.Outcome, error) {
	out, err := s.store.CloseChallenge(context.WithoutCancel(ctx), id)
	if errors.Is(err, store.ErrChallengeNotFound) {
		select {
		case out = <-answered:
			return out, nil
		default:
		}
	}
	return out, err
}

// awaitAnswer returns a channel deviceAnswer sends challenge id's answer
// on, before the device hears it was recorded.
func (s *Server) awaitAnswer(id []byte) <-chan store.Outcome {
	ch := make(chan store.Outcome, 1)
	s.mu.Lock()
	s.answered[string(id)] = ch
	s.mu.Unlock()
	return ch
}

func (s *Server) stopAwaiting(id []byte) {
	s.mu.Lock()
	delete(s.answered, string(id))
	s.mu.Unlock()
}

func (s *Server) wakeAuth(id []byte, out store.Outcome) {
	s.mu.Lock()
	if ch, ok := s.answered[string(id)]; ok {
		ch <- out
		delete(s.answered, string(id))
	}
	s.mu.Unlock()
}

func encodeID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func decodeID(s string) ([]byte, bool) {
	id, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return id, err == nil && len(id) == 16
}

// deviceSigned is deviceVerified, then records the app version the request
// carries and requires it to be at least the minimum.
func (s *Server) deviceSigned(w http.ResponseWriter, r *http.Request, keyOf func(store.Device) []byte) (userID string, body []byte, ok bool) {
	userID, body, dev, ok := s.deviceVerified(w, r, keyOf, unauthorized)
	if !ok {
		return "", nil, false
	}
	version, reason := appVersion(r)
	if version != dev.AppVersion {
		if err := s.store.SetAppVersion(r.Context(), userID, version); err != nil {
			s.log.Error("app version: store", "err", err)
			deviceFail(w, http.StatusInternalServerError, "internal")
			return "", nil, false
		}
	}
	if !s.appCurrent(w, r, userID, version, reason, dev.Platform) {
		return "", nil, false
	}
	return userID, body, true
}

// deviceVerified reads a device request's body and verifies its signature
// against the header user's stored key that keyOf picks. On failure it has
// already answered the request: unknownDevice when the header user has no
// enrolled device, 401 otherwise.
func (s *Server) deviceVerified(w http.ResponseWriter, r *http.Request, keyOf func(store.Device) []byte, unknownDevice deviceError) (userID string, body []byte, dev store.Device, ok bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		s.security(r, evDeviceRequest, "unreadable_body", devicesig.ClaimedUserID(r.Header.Get("Authorization")))
		deviceFail(w, http.StatusBadRequest, "bad_request")
		return "", nil, dev, false
	}
	userID, err = devicesig.Verify(r, body, s.verifier.Now(), func(userID string) (*ecdsa.PublicKey, error) {
		d, err := s.store.DeviceOf(r.Context(), userID)
		if err != nil {
			return nil, err
		}
		dev = d
		return p256FromDER(keyOf(d))
	})
	if err != nil {
		event, reason := deviceRejection(err)
		s.security(r, event, reason, devicesig.ClaimedUserID(r.Header.Get("Authorization")))
		answer := unauthorized
		if errors.Is(err, store.ErrNoDevice) {
			answer = unknownDevice
		}
		deviceFail(w, answer.status, answer.code)
		return "", nil, dev, false
	}
	return userID, body, dev, true
}

type deviceError struct {
	status int
	code   string
}

var (
	unauthorized = deviceError{http.StatusUnauthorized, "unauthorized"}
	notFound     = deviceError{http.StatusNotFound, "not_found"}
)

func deviceKey(d store.Device) []byte   { return d.DeviceKey }
func approvalKey(d store.Device) []byte { return d.ApprovalKey }

// devicePending lists the user's pending challenges.
func (s *Server) devicePending(w http.ResponseWriter, r *http.Request) {
	userID, body, ok := s.deviceSigned(w, r, deviceKey)
	if !ok {
		return
	}
	if err := decodeStrict(body, &struct{}{}); err != nil {
		s.badRequest(w, r, userID)
		return
	}
	cs, err := s.store.PendingChallenges(r.Context(), userID, s.verifier.Now())
	if err != nil {
		s.log.Error("pending: store", "err", err)
		deviceFail(w, http.StatusInternalServerError, "internal")
		return
	}
	ids := []string{}
	for _, c := range cs {
		ids = append(ids, encodeID(c.ID))
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_ids": ids, "poll_interval": PollInterval})
}

// badRequest answers a verified device request whose body is malformed.
func (s *Server) badRequest(w http.ResponseWriter, r *http.Request, userID string) {
	s.security(r, evDeviceRequest, "bad_request", userID)
	deviceFail(w, http.StatusBadRequest, "bad_request")
}

type challengeRequest struct {
	ChallengeID string `json:"challenge_id"`
}

// deviceChallenge returns what a pending challenge asks the user to
// approve.
func (s *Server) deviceChallenge(w http.ResponseWriter, r *http.Request) {
	userID, body, ok := s.deviceSigned(w, r, deviceKey)
	if !ok {
		return
	}
	var req challengeRequest
	id, valid := []byte(nil), false
	if err := decodeStrict(body, &req); err == nil {
		id, valid = decodeID(req.ChallengeID)
	}
	if !valid {
		s.badRequest(w, r, userID)
		return
	}
	c, err := s.store.PendingChallenge(r.Context(), id, userID, s.verifier.Now())
	if errors.Is(err, store.ErrChallengeNotFound) {
		s.security(r, evDeviceRequest, "challenge_not_found", userID)
		deviceFail(w, http.StatusNotFound, "not_found")
		return
	} else if err != nil {
		s.log.Error("challenge: store", "err", err)
		deviceFail(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": encodeID(c.ID),
		"username":     c.DisplayUsername,
		"ipaddr":       c.IPAddr,
		"pushinfo":     c.PushInfo,
		"type":         c.Type,
		"created":      c.CreatedAt.Unix(),
		"expires":      c.ExpiresAt.Unix(),
	})
}

type answerRequest struct {
	ChallengeID string `json:"challenge_id"`
	Decision    string `json:"decision"`
	Reason      string `json:"reason"`
}

// parseAnswer maps an answer body to the challenge it names and the outcome
// it asks for: approve with no reason, or deny with not_me or cancel.
func parseAnswer(body []byte) ([]byte, store.Outcome, bool) {
	var req answerRequest
	if err := decodeStrict(body, &req); err != nil {
		return nil, store.Outcome{}, false
	}
	id, ok := decodeID(req.ChallengeID)
	if !ok {
		return nil, store.Outcome{}, false
	}
	switch {
	case req.Decision == "approve" && req.Reason == "":
		return id, store.Outcome{Status: store.ChallengeApproved}, true
	case req.Decision == "deny" && (req.Reason == "not_me" || req.Reason == "cancel"):
		return id, store.Outcome{Status: store.ChallengeDenied, Reason: req.Reason}, true
	}
	return nil, store.Outcome{}, false
}

// deviceAnswer records the user's approve or deny, signed with the
// approval_key, and wakes the /auth call waiting on it.
func (s *Server) deviceAnswer(w http.ResponseWriter, r *http.Request) {
	userID, body, ok := s.deviceSigned(w, r, approvalKey)
	if !ok {
		return
	}
	id, answer, ok := parseAnswer(body)
	if !ok {
		s.badRequest(w, r, userID)
		return
	}
	notMe := store.NotMe{Count: s.safeguards.NotMeCount, Window: s.safeguards.NotMeWindow, Pause: s.safeguards.Pause}
	err := s.store.AnswerChallenge(r.Context(), id, userID, answer, s.verifier.Now(), notMe)
	switch {
	case errors.Is(err, store.ErrChallengeNotFound):
		s.security(r, evDeviceRequest, "challenge_not_found", userID)
		deviceFail(w, http.StatusNotFound, "not_found")
		return
	case errors.Is(err, store.ErrChallengeNotPending):
		s.security(r, evDeviceRequest, "challenge_not_pending", userID)
		deviceFail(w, http.StatusConflict, "not_pending")
		return
	case err != nil:
		s.log.Error("answer: store", "err", err)
		deviceFail(w, http.StatusInternalServerError, "internal")
		return
	}
	s.log.Info("challenge answered", "user_id", userID, "challenge_id", encodeID(id), "status", string(answer.Status), "reason", answer.Reason)
	s.wakeAuth(id, answer)
	writeJSON(w, http.StatusOK, struct{}{})
}
