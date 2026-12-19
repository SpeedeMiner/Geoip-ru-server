package cas

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	ProductionWorkflowPath = ".github/workflows/geoip-v41.yml"
	CompleteStepName       = "Mark publication generation VERIFIED and clear pending ref"
	StageStepName          = "Stage the versioned snapshot tag"
	SourceCatalogPath      = ".github/data/v41-upstream-sources.json"
)

var (
	positiveIDRe    = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	candidateLineRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED (\S+) (\S+) (\S+)$`)
	verifiedLineRe  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z PUBLICATION_GENERATION: VERIFIED (\S+) (\S+)$`)
	httpStatusErrRe = regexp.MustCompile(`\bHTTP ([45][0-9]{2})\b`)
	provHeader      = []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}
)

// ResolutionFailure carries only safe static diagnostic labels.
type ResolutionFailure struct {
	Reason string
}

func (e *ResolutionFailure) Error() string { return e.Reason }

func newResolutionFailure(reason string) error {
	return &ResolutionFailure{Reason: reason}
}

// IncompletePublicationLog indicates a completed job whose log markers are not yet readable.
type IncompletePublicationLog struct {
	Reason string
}

func (e *IncompletePublicationLog) Error() string { return e.Reason }

// WorkflowRun represents the minimal GitHub Actions run metadata used by Resolve.
type WorkflowRun struct {
	ID         int64  `json:"id"`
	RunAttempt int64  `json:"run_attempt"`
	Path       string `json:"path"`
	HeadBranch string `json:"head_branch"`
	HeadSHA    string `json:"head_sha"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	HeadRepository struct {
		FullName string `json:"full_name"`
	} `json:"head_repository"`
}

func positiveID(v int64) (int64, error) {
	if v <= 0 || !positiveIDRe.MatchString(strconv.FormatInt(v, 10)) {
		return 0, newResolutionFailure("invalid Actions identity")
	}
	return v, nil
}

// PublicationPin extracts and cross-checks the unique CANDIDATE_VERIFIED / VERIFIED marker pair.
func PublicationPin(log string) (Pin, error) {
	lines := strings.Split(strings.ReplaceAll(log, "\r\n", "\n"), "\n")
	type stagedMatch struct {
		idx int
		pin Pin
	}
	type verifiedMatch struct {
		idx    int
		tag    string
		commit string
	}
	var staged []stagedMatch
	var finished []verifiedMatch
	for i, line := range lines {
		if m := candidateLineRe.FindStringSubmatch(line); m != nil {
			staged = append(staged, stagedMatch{idx: i, pin: Pin{m[1], m[2], m[3]}})
		} else if m := verifiedLineRe.FindStringSubmatch(line); m != nil {
			finished = append(finished, verifiedMatch{idx: i, tag: m[1], commit: m[2]})
		}
	}
	if len(staged) > 1 || len(finished) > 1 {
		return Pin{}, newResolutionFailure("ambiguous publication markers")
	}
	if len(staged) == 0 || len(finished) == 0 {
		return Pin{}, &IncompletePublicationLog{Reason: "missing publication markers"}
	}
	s := staged[0]
	f := finished[0]
	if err := ValidatePin(s.pin); err != nil {
		return Pin{}, newResolutionFailure("invalid publication marker pin")
	}
	if s.idx >= f.idx || s.pin.SnapshotTag != f.tag || s.pin.ReleaseCommit != f.commit {
		return Pin{}, newResolutionFailure("publication marker identity mismatch")
	}
	return s.pin, nil
}

// EligibleRun reports whether a workflow run is a trusted completed production run on main.
func EligibleRun(run WorkflowRun) bool {
	return (run.Path == ProductionWorkflowPath || run.Path == ProductionWorkflowPath+"@refs/heads/main") &&
		run.HeadBranch == "main" &&
		run.HeadRepository.FullName == Repo &&
		run.Repository.FullName == Repo &&
		(run.Event == "push" || run.Event == "schedule" || run.Event == "workflow_dispatch") &&
		run.Status == "completed" &&
		run.Conclusion == "success"
}

func readEvidence[T any](stage string, tr Transport, stdout io.Writer, fetch func() (string, error), decode func(string) (T, error)) (T, error) {
	var zero T
	for poll := range 4 {
		raw, err := fetch()
		if err == nil {
			var val T
			val, err = decode(raw)
			if err == nil {
				return val, nil
			}
			var inc *IncompletePublicationLog
			var rf *ResolutionFailure
			if errors.As(err, &rf) && !errors.As(err, &inc) {
				return zero, rf
			}
		}
		reason := "TransportError"
		var inc *IncompletePublicationLog
		var syntaxErr *json.SyntaxError
		if errors.As(err, &inc) {
			reason = "IncompletePublicationLog"
		} else if errors.As(err, &syntaxErr) {
			reason = "JSONDecodeError"
		} else if m := httpStatusErrRe.FindStringSubmatch(err.Error()); m != nil {
			reason = "HTTP " + m[1]
		}
		if poll == 3 {
			return zero, newResolutionFailure(fmt.Sprintf("%s: %s after 4 reads", stage, reason))
		}
		if stdout != nil {
			fmt.Fprintf(stdout, "CAS evidence not ready: %s (%s); retry %d/3\n", stage, reason, poll+1)
		}
		tr.Sleep(10 * time.Second)
	}
	return zero, newResolutionFailure(stage + ": exhausted retries")
}

func apiGET[T any](path string, tr Transport, stdout io.Writer) (T, error) {
	stage := "production attempt metadata"
	if strings.HasPrefix(path, "commits/") {
		stage = "release commit metadata"
	} else if strings.Contains(path, "/jobs?") {
		stage = "production job inventory"
	}
	return readEvidence(stage, tr, stdout, func() (string, error) {
		out, errOut, _, err := tr.GH("api", "repos/"+Repo+"/"+path)
		if err != nil {
			if m := httpStatusErrRe.FindStringSubmatch(errOut); m != nil {
				return "", fmt.Errorf("gh HTTP %s", m[1])
			}
			return "", err
		}
		return out, nil
	}, func(raw string) (T, error) {
		var v T
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return v, err
		}
		return v, nil
	})
}

// Resolve verifies a completed production Actions run and returns its exact publication Pin,
// or nil if the publish job was legitimately skipped.
func Resolve(run WorkflowRun, tr Transport, stdout io.Writer) (*Pin, error) {
	if !EligibleRun(run) {
		return nil, newResolutionFailure("untrusted or incomplete production run")
	}
	runID, err := positiveID(run.ID)
	if err != nil {
		return nil, err
	}
	attempt, err := positiveID(run.RunAttempt)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("actions/runs/%d/attempts/%d", runID, attempt)
	actual, err := apiGET[WorkflowRun](base, tr, stdout)
	if err != nil {
		return nil, err
	}
	if !EligibleRun(actual) || actual.ID != runID || actual.RunAttempt != attempt || actual.HeadSHA != run.HeadSHA {
		return nil, newResolutionFailure("production attempt changed")
	}
	type jobStep struct {
		Name       string `json:"name"`
		Conclusion string `json:"conclusion"`
	}
	type actionJob struct {
		ID         int64     `json:"id"`
		Name       string    `json:"name"`
		Status     string    `json:"status"`
		Conclusion string    `json:"conclusion"`
		Steps      []jobStep `json:"steps"`
	}
	type jobList struct {
		TotalCount int         `json:"total_count"`
		Jobs       []actionJob `json:"jobs"`
	}
	jobs, err := apiGET[jobList](base+"/jobs?per_page=100", tr, stdout)
	if err != nil {
		return nil, err
	}
	if jobs.TotalCount != len(jobs.Jobs) {
		return nil, newResolutionFailure("incomplete production job inventory")
	}
	var publishJobs []actionJob
	for _, j := range jobs.Jobs {
		if j.Name == "publish" {
			publishJobs = append(publishJobs, j)
		}
	}
	if len(publishJobs) != 1 {
		return nil, newResolutionFailure("missing or ambiguous publication job")
	}
	job := publishJobs[0]
	if job.Conclusion == "skipped" {
		return nil, nil
	}
	if job.Status != "completed" || job.Conclusion != "success" {
		return nil, newResolutionFailure("publication did not succeed")
	}
	for _, stepName := range []string{StageStepName, CompleteStepName} {
		var matched []jobStep
		for _, st := range job.Steps {
			if st.Name == stepName {
				matched = append(matched, st)
			}
		}
		if len(matched) != 1 || matched[0].Conclusion != "success" {
			return nil, newResolutionFailure("publication verification step did not succeed")
		}
	}
	jobID, err := positiveID(job.ID)
	if err != nil {
		return nil, err
	}
	pin, err := readEvidence("publication job log", tr, stdout, func() (string, error) {
		return tr.DownloadJobLog(fmt.Sprintf("actions/jobs/%d/logs", jobID))
	}, PublicationPin)
	if err != nil {
		return nil, err
	}
	type commitResp struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
	}
	meta, err := apiGET[commitResp]("commits/"+pin.ReleaseCommit, tr, stdout)
	if err != nil {
		return nil, err
	}
	var trailers []string
	for _, line := range strings.Split(strings.ReplaceAll(meta.Commit.Message, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "V41-Manifest-SHA256:") {
			trailers = append(trailers, line)
		}
	}
	wantTrailer := "V41-Manifest-SHA256: " + pin.ManifestSHA256
	if meta.SHA != pin.ReleaseCommit || !slices.Equal(trailers, []string{wantTrailer}) {
		return nil, newResolutionFailure("release commit manifest digest mismatch")
	}
	return &pin, nil
}

// ResolveDispatch resolves either a manual pin or a completed automatic production Actions attempt.
func ResolveDispatch(runID, attempt string, manualPin Pin, tr Transport, stdout io.Writer) (*Pin, error) {
	if runID == "" && attempt == "" {
		if err := ValidatePin(manualPin); err != nil {
			return nil, newResolutionFailure(err.Error())
		}
		return &manualPin, nil
	}
	if !positiveIDRe.MatchString(runID) || !positiveIDRe.MatchString(attempt) ||
		manualPin.SnapshotTag != "" || manualPin.ReleaseCommit != "" || manualPin.ManifestSHA256 != "" {
		return nil, newResolutionFailure("exact production run and attempt required without manual pins")
	}
	wantID, _ := strconv.ParseInt(runID, 10, 64)
	wantAttempt, _ := strconv.ParseInt(attempt, 10, 64)
	path := fmt.Sprintf("actions/runs/%s/attempts/%s", runID, attempt)
	for poll := range 13 {
		run, err := apiGET[WorkflowRun](path, tr, stdout)
		if err != nil {
			return nil, err
		}
		if run.ID != wantID || run.RunAttempt != wantAttempt {
			return nil, newResolutionFailure("production attempt changed")
		}
		if run.Status == "completed" {
			return Resolve(run, tr, stdout)
		}
		if poll < 12 {
			tr.Sleep(10 * time.Second)
		}
	}
	return nil, newResolutionFailure("production attempt did not complete before CAS resolution timeout")
}

// CheckExportProvenance verifies the provenance TSV covers the exact expected snapshot inventory.
func CheckExportProvenance(provenancePath string, memberGroups [][]string) error {
	expected := map[string]bool{replay.IPverseArchiveName: true}
	count := 1
	for _, group := range memberGroups {
		for _, name := range group {
			expected[name] = true
			count++
		}
	}
	if len(expected) != count {
		return errors.New("colliding public snapshot members")
	}
	raw, err := os.ReadFile(provenancePath)
	if err != nil {
		return err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil || !slices.Equal(header, provHeader) {
		return errors.New("unsupported public export provenance schema")
	}
	seen := make(map[string]bool, len(expected))
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil || len(row) != 6 {
			return errors.New("malformed public export provenance")
		}
		name := row[1]
		if !expected[name] || seen[name] {
			return errors.New("unexpected or duplicate snapshot member")
		}
		seen[name] = true
	}
	if len(seen) != len(expected) {
		return errors.New("incomplete public snapshot inventory")
	}
	return nil
}

// AuthorizeExport validates only assets already published in the exact verified public snapshot.
func AuthorizeExport(idx Index, stagedDir string, tr Transport) error {
	asset := func(name string) string {
		return filepath.Join(stagedDir, ObjectName(idx.Objects[name]))
	}
	manifest, err := replay.ParseAndValidateReleaseManifest(asset(replay.ReleaseManifestName), idx.ReleaseManifestSHA256, true)
	if err != nil {
		return err
	}
	upstreamScope, err := replay.UpstreamBundleScopeForPolicy(asset("geoip_RU_v41_manifest.json"), manifest.Assets["geoip_RU_v41_manifest.json"])
	if err != nil {
		return err
	}
	if upstreamScope != replay.BundleScopeUpstream && upstreamScope != replay.BundleScopeCoreUpstream && upstreamScope != replay.BundleScopeNativeUpstream {
		return errors.New("unsupported public CAS upstream scope")
	}
	blockScope, err := replay.BlockBundleScopeForPolicy(asset("geoip_RU_v41_manifest.json"), manifest.Assets["geoip_RU_v41_manifest.json"])
	if err != nil {
		return err
	}
	if (upstreamScope == replay.BundleScopeCoreUpstream || upstreamScope == replay.BundleScopeNativeUpstream) && blockScope != replay.BundleScopeCoreBlock {
		return errors.New("Core upstream requires Core block scope")
	}
	catalogPath := ""
	if upstreamScope == replay.BundleScopeNativeUpstream {
		if manifest.Schema != replay.SchemaRIS {
			return errors.New("native upstream requires RIS-bound schema")
		}
	} else {
		catalogPath = filepath.Join(stagedDir, "source-catalog.json")
		found, err := tr.PublicFetch(RawBase+"/"+manifest.SourceCommit+"/"+SourceCatalogPath, catalogPath, 65536, false)
		if err != nil || !found {
			if err == nil {
				err = errors.New("missing source catalog")
			}
			return err
		}
	}
	upstreamMembers, _, err := replay.ResolveBundleMembers(upstreamScope, catalogPath)
	if err != nil {
		return err
	}
	provenance := asset("geoip_RU_input_provenance.tsv")
	regSel, err := replay.SelectedMembers(provenance, replay.RegistryBundleMembers)
	if err != nil {
		return err
	}
	upSel, err := replay.SelectedMembers(provenance, upstreamMembers)
	if err != nil {
		return err
	}
	blockMembers, _, err := replay.ResolveBundleMembers(blockScope, "")
	if err != nil {
		return err
	}
	blkSel, err := replay.SelectedMembers(provenance, blockMembers)
	if err != nil {
		return err
	}
	if err := CheckExportProvenance(provenance, [][]string{regSel, upSel, blkSel}); err != nil {
		return err
	}
	ipverse := asset(replay.IPverseArchiveName)
	if err := replay.VerifyIPverseArchive(provenance, ipverse); err != nil {
		return err
	}
	if err := replay.ValidateIPverseArchive(ipverse, replay.IPverseMinBytes, replay.IPverseMinRecords, replay.IPverseDefaultMaxExpanded); err != nil {
		return err
	}
	if _, err := replay.VerifyBundle(provenance, asset("v41-registry-inputs.tar.gz"), replay.BundleScopeRegistry, ""); err != nil {
		return err
	}
	if _, err := replay.VerifyBundle(provenance, asset("v41-upstream-inputs.tar.gz"), upstreamScope, catalogPath); err != nil {
		return err
	}
	if _, err := replay.VerifyBundle(provenance, asset("v41-block-inputs.tar.gz"), blockScope, ""); err != nil {
		return err
	}
	if manifest.Schema == replay.SchemaRIS {
		tmp, terr := os.MkdirTemp("", "cas-ris-auth-*")
		if terr != nil {
			return terr
		}
		defer os.RemoveAll(tmp)
		if err := replay.RestoreRIS(asset(replay.RISInputsName), idx.Objects[replay.RISInputsName].SHA256, filepath.Join(tmp, "ris")); err != nil {
			return err
		}
	}
	return nil
}
