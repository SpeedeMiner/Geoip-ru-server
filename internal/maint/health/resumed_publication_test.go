package health

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
)

func TestCompletedPublicationPin(t *testing.T) {
	tag, sha, digest := "geoip-v41-snapshot-500.1", strings.Repeat("a", 40), strings.Repeat("b", 64)
	log := fmt.Sprintf("2026-12-15T10:00:00Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED %s %s %s\n2026-12-15T10:01:00Z PUBLICATION_GENERATION: VERIFIED %s %s\n", tag, sha, digest, tag, sha)
	for _, tc := range []struct {
		name, conclusion, log string
		ok                    bool
	}{
		{"verified resumed publication", "success", log, true},
		{"failed step", "failure", log, false},
		{"missing evidence", "success", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/example/repo/actions/runs/501/attempts/2/jobs":
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":999,"name":"publish","status":"completed","conclusion":"success","steps":[{"name":%q,"conclusion":"success"},{"name":%q,"conclusion":%q}]}]}`, cas.StageStepName, cas.CompleteStepName, tc.conclusion)
				case "/repos/example/repo/actions/jobs/999/logs":
					fmt.Fprint(w, tc.log)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pin, err := completedPublicationPin(server.Client(), server.URL, "example/repo", "", 501, 2)
			if (err == nil) != tc.ok {
				t.Fatalf("pin=%+v err=%v", pin, err)
			}
			if tc.ok && pin != (cas.Pin{SnapshotTag: tag, ReleaseCommit: sha, ManifestSHA256: digest}) {
				t.Fatalf("unexpected pin: %+v", pin)
			}
		})
	}
}
