//go:build fcmlive

package push

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"testing"
)

// Temporary probe: which content errors does FCM report before the FID lookup?
func TestFCMLiveProbe(t *testing.T) {
	token, project := os.Getenv("FCM_ACCESS_TOKEN"), os.Getenv("FCM_PROJECT_ID")
	fid := `"fid":"cFrictCiNotARealFid00A"`
	for name, msg := range map[string]string{
		"baseline-android": `{` + fid + `,"data":{"challenge_id":"AAAA","user_id":"DUBBBB"},"android":{"priority":"high"}}`,
		"ios-alert":        `{` + fid + `,"data":{"challenge_id":"AAAA","user_id":"DUBBBB"},"android":{"priority":"high"},"apns":{"headers":{"apns-priority":"10","apns-push-type":"alert"},"payload":{"aps":{"alert":{"body":"Tap to approve or deny","title":"Sign-in request"}},"challenge_id":"AAAA","user_id":"DUBBBB"}}}`,
		"data-from":        `{` + fid + `,"data":{"from":"x"},"android":{"priority":"high"}}`,
		"data-google":      `{` + fid + `,"data":{"google.x":"x"},"android":{"priority":"high"}}`,
		"prio-abc":         `{` + fid + `,"data":{"a":"b"},"apns":{"headers":{"apns-priority":"abc"}}}`,
		"prio10-dataonly":  `{` + fid + `,"data":{"a":"b"},"apns":{"headers":{"apns-priority":"10"},"payload":{"aps":{"content-available":1}}}}`,
		"aps-string":       `{` + fid + `,"data":{"a":"b"},"apns":{"payload":{"aps":"x"}}}`,
		"android-prio-bad": `{` + fid + `,"data":{"a":"b"},"android":{"priority":"urgent"}}`,
		"android-ttl-bad":  `{` + fid + `,"data":{"a":"b"},"android":{"ttl":"-5s"}}`,
	} {
		body := `{"validate_only":true,"message":` + msg + `}`
		req, _ := http.NewRequest("POST", FCMBaseURL+"/v1/projects/"+project+"/messages:send", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Logf("PROBE %s: HTTP %d %s", name, resp.StatusCode, bytes.Join(bytes.Fields(b), []byte(" ")))
	}
}
