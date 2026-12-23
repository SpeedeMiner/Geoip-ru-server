package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// The fixture supplies the minimum complete native inventories while retaining
// the repository's reviewed registries and the real policy validation paths.
func unifiedReplayFixture(t *testing.T) (string, string) {
	t.Helper()
	inputs := t.TempDir()
	data, err := filepath.Abs(filepath.Join("..", "..", ".github", "data"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) {
		t.Helper()
		path := filepath.Join(inputs, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"afrinic", "apnic", "arin", "lacnic", "ripencc"}
	for index, name := range names {
		var b strings.Builder
		fmt.Fprintf(&b, "2|%s|20261223|16|20200101|20261223|+0000\n", name)
		fmt.Fprintf(&b, "%s|*|asn|*|10|summary\n%s|*|ipv4|*|3|summary\n%s|*|ipv6|*|3|summary\n", name, name, name)
		offset := 0
		for _, country := range []struct {
			code  string
			count int
		}{{"RU", 5}, {"BY", 3}, {"KZ", 2}} {
			for j := 0; j < country.count; j++ {
				asn := 3900000000 + index*10 + offset
				fmt.Fprintf(&b, "%s|%s|asn|%d|1|20200101|allocated\n", name, country.code, asn)
				offset++
			}
		}
		for j, country := range []string{"RU", "BY", "KZ"} {
			fmt.Fprintf(&b, "%s|%s|ipv4|11.%d.%d.0|256|20200101|allocated\n", name, country, index, j)
			fmt.Fprintf(&b, "%s|%s|ipv6|2a00:%x::|32|20200101|allocated\n", name, country, 1+index*3+j)
		}
		filename := "delegated-" + name + "-latest"
		if name == "arin" {
			filename = "delegated-arin-extended-latest"
		}
		write(filename, []byte(b.String()))
	}
	for _, family := range []int{4, 6} {
		var b strings.Builder
		b.WriteString("Address Block,Globally Reachable\n")
		n, private := 19, 15
		if family == 6 {
			n, private = 16, 10
		}
		for i := 0; i < n; i++ {
			prefix := fmt.Sprintf("192.0.2.%d/32", i)
			if family == 6 {
				prefix = fmt.Sprintf("2001:db8::%x/128", i)
			}
			fmt.Fprintf(&b, "%s,%t\n", prefix, i >= private)
		}
		write(fmt.Sprintf("iana-ipv%d-special-registry.csv", family), []byte(b.String()))
	}
	write("antifilter-subnet.lst", []byte("203.0.113.0/24\n"))
	write("telegram-official-cidrs.txt", []byte(strings.Join(replay.TelegramPrefixes, "\n")+"\n"))
	archive := func(name string, members map[string][]byte) {
		t.Helper()
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		// The caller uses this helper only for a single RIS member.
		for path, body := range members {
			if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		write(name, buf.Bytes())
	}
	ris := []byte(`{"schema":1,"min_peers_seeing":5,"sources":{"4":{"status":"unknown"},"6":{"status":"unknown"}}}`)
	write("ris/riswhois-manifest.json", ris)
	archive("v41-riswhois-inputs.tar.gz", map[string][]byte{"riswhois-manifest.json": ris})
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(asn int, v4, v6 []string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"asn": asn, "metadata": map[string]any{}, "prefixes": map[string]any{"ipv4": v4, "ipv6": v6}})
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("as/%d/aggregated.json", asn), Mode: 0644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 50; i++ {
		add(3900000000+i, []string{fmt.Sprintf("12.%d.0.0/16", i)}, []string{fmt.Sprintf("2a01:%x::/32", i+1)})
	}
	serviceRows, err := os.ReadFile(filepath.Join(data, "v42-verified-service-overlay.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(serviceRows), "\n")[1:] {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 2 {
			continue
		}
		var asn int
		if _, err := fmt.Sscanf(fields[0], "AS%d", &asn); err != nil {
			t.Fatal(err)
		}
		add(asn, []string{fmt.Sprintf("14.0.%d.0/24", i)}, []string{})
	}
	add(13238, []string{"15.0.0.0/24"}, []string{"2a02:abcd::/48"})
	global := make([]string, 10000)
	for i := range global {
		global[i] = fmt.Sprintf("8.%d.%d.%d/32", i>>16, (i>>8)&255, i&255)
	}
	add(13335, global, []string{})
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	write("as-ip-blocks.tar.gz", buf.Bytes())
	var prov strings.Builder
	prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	files := []string{"as-ip-blocks.tar.gz", "antifilter-subnet.lst", "telegram-official-cidrs.txt", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv",
		"delegated-afrinic-latest", "delegated-apnic-latest", "delegated-arin-extended-latest", "delegated-lacnic-latest", "delegated-ripencc-latest"}
	for _, name := range files {
		body, err := os.ReadFile(filepath.Join(inputs, name))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&prov, "source\t%s\thttps://example.org/%s\t%x\t%d\tdownloaded\n", name, name, sha256.Sum256(body), len(body))
	}
	write("geoip_RU_input_provenance.tsv", []byte(prov.String()))
	return inputs, data
}

func TestUnifiedReplayBuildParity(t *testing.T) {
	inputs, data := unifiedReplayFixture(t)
	root := t.TempDir()
	separate, unified := filepath.Join(root, "separate-replay"), filepath.Join(root, "unified-replay")
	buildA, buildB := filepath.Join(root, "build-a"), filepath.Join(root, "build-b")
	invoke := func(args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != exitOK {
			t.Fatalf("%v: exit %d: %s %s", args, code, stdout.String(), stderr.String())
		}
	}
	invoke("replay", "--inputs-dir", inputs, "--out-dir", separate, "--data-dir", data, "--as-of", "2026-12-23", "--core-blocks", "--native-upstream", "--strict-sha256=true", "--extract-normalized=true", "--build-index=true")
	build := func(flag, dir, out string) {
		invoke("build", "--inputs-dir", inputs, flag, dir, "--out-dir", out, "--data-dir", data, "--as-of", "2026-12-23", "--core-blocks", "--native-upstream", "--skip-mrs", "--emit-compat-reports=false")
	}
	build("--replay-dir", separate, buildA)
	build("--replay-out-dir", unified, buildB)
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, pair := range [][2]string{{filepath.Join(buildA, "geoip_RU.dat"), filepath.Join(buildB, "geoip_RU.dat")},
		{filepath.Join(separate, "replay-digests.json"), filepath.Join(unified, "replay-digests.json")}} {
		if !bytes.Equal(read(pair[0]), read(pair[1])) {
			t.Errorf("byte mismatch: %s and %s", pair[0], pair[1])
		}
	}
	var a, b struct {
		Stages map[string]json.RawMessage `json:"stages"`
	}
	if err := json.Unmarshal(read(filepath.Join(buildA, "build-manifest.json")), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read(filepath.Join(buildB, "build-manifest.json")), &b); err != nil {
		t.Fatal(err)
	}
	if len(a.Stages) != 13 || !reflect.DeepEqual(a.Stages, b.Stages) {
		t.Fatal("stage summaries differ")
	}
	for _, name := range []string{"loo-bgp-index/index-manifest.json", "normalized/manifest.json"} {
		if len(read(filepath.Join(unified, filepath.FromSlash(name)))) == 0 {
			t.Errorf("missing %s", name)
		}
	}
}

func TestBuildReplayFlagsMutuallyExclusive(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "--replay-dir", "a", "--replay-out-dir", "b"}, &stdout, &stderr)
	if code != exitIOError || !strings.Contains(stderr.String(), "cannot be combined") {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
}

func TestConcurrentReplayAndPreparedMutation(t *testing.T) {
	inputs, data := unifiedReplayFixture(t)
	root := t.TempDir()
	var wg sync.WaitGroup
	var errs [2]error
	var manifests [2]*replay.DigestsManifest
	var preparations [2]*policy.ReplayPreparation
	var dirs [2]string
	for i := range dirs {
		dirs[i] = filepath.Join(root, fmt.Sprintf("replay-%d", i))
		preparations[i] = policy.NewReplayPreparation()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := preparations[i]
			manifests[i], errs[i] = replay.Run(replay.Options{
				InputsDir: inputs, OutDir: dirs[i], DataDir: data, AsOf: "2026-12-23",
				StrictSHA256: true, BuildIndex: true, ExtractNorm: true, CoreBlocks: true, NativeUpstream: true,
				CapturePrepared: true, VisitRIR: p.VisitRIR, VisitIANA: p.VisitIANA,
			})
			if errs[i] == nil {
				errs[i] = p.Complete(manifests[i])
			}
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(manifests[0].Sets, manifests[1].Sets) ||
		!reflect.DeepEqual(manifests[0].BuildFiles, manifests[1].BuildFiles) {
		t.Fatal("concurrent replays differ")
	}
	path := filepath.Join(dirs[0], "geoip_RU_iana_non_global_prefixes.txt")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tampered\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = policy.RunBuild(policy.BuildOptions{InputsDir: inputs, DataDir: data, ReplayDir: dirs[0],
		AsOf: "2026-12-23", StrictSHA256: true, CoreBlocks: true, NativeUpstream: true, PreparedReplay: preparations[0]})
	if err == nil {
		t.Fatal("prepared replay accepted changed output")
	}
	_, err = policy.RunBuild(policy.BuildOptions{InputsDir: inputs, DataDir: data, ReplayDir: dirs[0],
		AsOf: "2026-12-23", StrictSHA256: true, CoreBlocks: true, NativeUpstream: true})
	if err == nil {
		t.Fatal("external replay accepted changed output")
	}
}
