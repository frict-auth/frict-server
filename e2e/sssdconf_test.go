package e2e

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// settings returns the non-comment, non-blank lines of an sssd.conf.
func settings(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// TestTunedSSSDIsDefaultsPlusPinnedLines keeps the e2e comparison honest:
// the tuned config is the default one plus exactly these settings, appended
// to its last section ([domain/frict]).
func TestTunedSSSDIsDefaultsPlusPinnedLines(t *testing.T) {
	defaults := settings(t, "sssd/sssd-defaults.conf")
	tuned := settings(t, "sssd/sssd.conf")
	want := append(slices.Clone(defaults), "sudo_provider = none", "ldap_opt_timeout = 90",
		"filter_users = root, breakglass", "filter_groups = root, breakglass")
	if !slices.Equal(tuned, want) {
		t.Fatalf("sssd.conf must be sssd-defaults.conf plus the pinned settings\nwant:  %q\ntuned: %q", want, tuned)
	}
}
