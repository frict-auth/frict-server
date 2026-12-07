package server

import (
	"errors"
	"net/http"

	"github.com/frict-auth/frict-server/internal/store"
)

// deviceRemove deletes the user's enrollment and everything stored for it,
// signed with the device_key, whatever the app's version. From then on /auth/v2/auth for that user_id
// gets Duo's answer for an unknown user, and the device's key verifies
// nothing. A user with no enrolled device gets 404, never enrolled or
// already removed.
func (s *Server) deviceRemove(w http.ResponseWriter, r *http.Request) {
	userID, body, _, ok := s.deviceVerified(w, r, deviceKey, notFound)
	if !ok {
		return
	}
	if err := decodeStrict(body, &struct{}{}); err != nil {
		s.badRequest(w, r, userID)
		return
	}
	err := s.store.RemoveUser(r.Context(), userID)
	switch {
	case errors.Is(err, store.ErrNoDevice):
		s.security(r, evDeviceSignature, "unknown_device", userID)
		deviceFail(w, notFound.status, notFound.code)
		return
	case err != nil:
		s.log.Error("remove: store", "err", err)
		deviceFail(w, http.StatusInternalServerError, "internal")
		return
	}
	s.log.Info("device removed", "user_id", userID)
	writeJSON(w, http.StatusOK, struct{}{})
}
