//go:build fcmlive

package push

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// bodyLog keeps a copy of each response body FCM sends back.
type bodyLog struct {
	bodies []string
}

func (l *bodyLog) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	l.bodies = append(l.bodies, string(b))
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

// TestFCMLive sends validate_only messages to an FID no device holds, with
// the access token CI minted through workload identity federation. FCM checks
// a message's content before its target: the control's reserved data key
// gets 400 INVALID_ARGUMENT, so 404 UNREGISTERED for the Android and iOS
// messages means FCM accepted their content and the token may send for the
// project. An auth or IAM problem surfaces as 401 or 403 instead.
func TestFCMLive(t *testing.T) {
	token, project := os.Getenv("FCM_ACCESS_TOKEN"), os.Getenv("FCM_PROJECT_ID")
	if token == "" || project == "" {
		t.Fatal("FCM_ACCESS_TOKEN and FCM_PROJECT_ID must be set")
	}
	data := map[string]string{"challenge_id": "AAAAAAAAAAAAAAAAAAAAAA", "user_id": "DUAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	for _, tc := range []struct {
		name string
		m    Message
		want string
	}{
		{"android", Message{Data: data}, "HTTP 404 UNREGISTERED"},
		{"ios", Message{Data: data, IOS: true}, "HTTP 404 UNREGISTERED"},
		{"control: reserved data key", Message{Data: map[string]string{"from": "x"}}, "HTTP 400 INVALID_ARGUMENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &bodyLog{}
			f := NewFCM(FCMBaseURL, project,
				tokenFunc(func(context.Context) (string, error) { return token, nil }),
				&http.Client{Timeout: 30 * time.Second, Transport: log})
			f.ValidateOnly = true
			tc.m.FID = "cFrictCiNotARealFid00A"
			_, err := f.Send(context.Background(), tc.m)
			for _, b := range log.bodies {
				t.Logf("FCM response body: %s", b)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Send = %v; want %s", err, tc.want)
			}
		})
	}
}
