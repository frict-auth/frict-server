//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/frict-auth/frict-server/internal/fakephone"
)

// TestIOSEnrollNeedsApplesRoot: frict-server accepts fakephone's App ID, but
// its App Attest chain ends in a test root, not Apple's, so the iPhone's
// enrollment is refused at the chain, the first check.
func TestIOSEnrollNeedsApplesRoot(t *testing.T) {
	act, err := activationViaDuoAPI("iris-" + t.Name())
	if err != nil {
		t.Fatal(err)
	}
	phone, err := fakephone.NewIOS()
	if err != nil {
		t.Fatal(err)
	}
	if status, body := enrollPhone(phone, act); status != http.StatusUnauthorized || body != `{"error":"unauthorized"}` {
		t.Fatalf("iPhone enroll: %d %s, want 401 unauthorized", status, body)
	}
	out, err := composeCmd("logs", "--no-color", "frict-server").CombinedOutput()
	if err != nil {
		t.Fatalf("frict-server logs: %v\n%s", err, out)
	}
	want := `event=attestation_rejected endpoint=/device/v1/enroll reason=untrusted_chain key=app_attest user_id=` + act.UserID
	if !strings.Contains(string(out), want) {
		t.Errorf("frict-server logged no %q", want)
	}
}
