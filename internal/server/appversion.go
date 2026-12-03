package server

import (
	"net/http"
	"strconv"

	"github.com/frict-auth/frict-server/internal/store"
)

// AppVersionHeader carries the app's version on every device request: its
// versionCode on Android, its CFBundleVersion on iOS. It is not signed: it
// decides only whether to ask for an update.
const AppVersionHeader = "Frict-App-Version"

// MaxAppVersion is the largest versionCode Google Play accepts, and the
// largest version on either platform.
const MaxAppVersion = 2100000000

// appVersion is r's versionCode, or 0 with why there is none: "missing" or
// "malformed".
func appVersion(r *http.Request) (int, string) {
	vs := r.Header.Values(AppVersionHeader)
	if len(vs) == 0 {
		return 0, "missing"
	}
	v, err := strconv.Atoi(vs[0])
	if len(vs) > 1 || err != nil || v < 1 || v > MaxAppVersion || vs[0] != strconv.Itoa(v) {
		return 0, "malformed"
	}
	return v, ""
}

// appCurrent answers 426 and returns false when platform has a minimum app
// version and version, read from r with appVersion, is below it.
func (s *Server) appCurrent(w http.ResponseWriter, r *http.Request, userID string, version int, reason string, platform store.Platform) bool {
	minimum := s.minAppVersions.Of(platform)
	if version >= minimum {
		return true
	}
	if reason == "" {
		reason = "below_minimum"
	}
	s.log.Warn("app update required", "endpoint", r.URL.Path, "reason", reason, "app_version", version,
		"min_app_version", minimum, "user_id", userID, "platform", string(platform))
	writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "app_update_required", "min_version": minimum})
	return false
}
