package ciguard

import (
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Exercise the actual shell downloader without network access. Even a failed
// advisory request in the Core block profile violates the request inventory.
func TestBlockSourceDownloadProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash integration test runs on Linux CI")
	}
	script := filepath.Join(repoRoot(t), ".github", "scripts", "download_v41_build_inputs.sh")
	const subnet = "https://antifilter.download/list/subnet.lst"
	const telegram = "https://core.telegram.org/resources/cidr.txt"
	critical := []string{
		subnet, telegram,
		"https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest",
		"https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-latest",
		"https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
		"https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest",
		"https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
		"https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
		"https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
		"https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master",
	}
	advisory := []string{
		"BLOCKED_IP_RAW_INPUT=antifilter-ip.lst", "BLOCKED_IPRESOLVE_INPUT=antifilter-ipresolve.lst",
		"BLOCKED_BASELINE_INPUT=baseline.txt", "V38_PINNED_IP_INPUT=pinned-ip.lst",
		"V38_PINNED_IPRESOLVE_INPUT=pinned-resolver.lst", "V38_PINNED_SUBNET_INPUT=pinned-subnet.lst",
		"BLOCKED_IPSUM_INPUT=antifilter-ipsum.lst", "BLOCKED_COMMUNITY_INPUT=community.lst",
		"BLOCKED_REFILTER_INPUT=refilter.lst",
	}
	for _, tc := range []struct {
		name, profile, upstream, failURL string
		success                          bool
	}{
		{"core blocks", "core", "", "", true},
		{"full core", "core", "core", "", true},
		{"missing subnet", "core", "core", subnet, false},
		{"missing Telegram", "core", "core", telegram, false},
		{"historical default", "", "", "", true},
		{"unknown profile", "typo", "", "", false},
		{"mixed profile", "", "core", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin, data := filepath.Join(root, "bin"), filepath.Join(root, ".github", "data")
			for _, dir := range []string{bin, data} {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, body string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv"} {
				write(filepath.Join(data, name), "AS123\tfixture\n", 0644)
			}
			// The real shell checks the archive size and gzip framing.
			archive := filepath.Join(root, "fixture.gz")
			f, err := os.Create(archive)
			if err != nil {
				t.Fatal(err)
			}
			z, err := gzip.NewWriterLevel(f, gzip.NoCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := z.Write(make([]byte, 6<<20)); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			mockCTL := filepath.Join(bin, "geoip-ctl")
			write(mockCTL, `#!/usr/bin/env bash
set -euo pipefail
case "$1:$2" in
  fetch:upstream)
    if [[ "$4" == core-v42 ]]; then
      [[ "$3" == --profile && "$7" == --provenance && ! -e "$8" ]]
      printf '%0128d\n' 0 > "$LOYALSOLDIER_PRIVATE_INPUT"
      printf 'SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n' > "$8"
      printf 'PRIVATE\t%s\thttps://example.org/private\t%s\t%s\tdownloaded\n' "$LOYALSOLDIER_PRIVATE_INPUT" "$(sha256sum "$LOYALSOLDIER_PRIVATE_INPUT" | cut -d' ' -f1)" "$(wc -c < "$LOYALSOLDIER_PRIVATE_INPUT")" >> "$8"
      exit 0
    fi
    for file in "$HYDRA_INPUT" "$V2FLY_INPUT" "$V2FLY_SHA_INPUT" "$LOYALSOLDIER_RU_INPUT" "$LOYALSOLDIER_BY_INPUT" "$LOYALSOLDIER_PRIVATE_INPUT" "$W1ZARDZ_INPUT"; do
      printf '%0128d\n' 0 > "$file"
    done ;;
  validate:download|validate:telegram) ;;
  *) exit 2 ;;
esac
`, 0755)
			write(filepath.Join(bin, "curl"), `#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while (( $# )); do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "$url" >> "$TEST_URLS"
[[ "$url" != "$TEST_FAIL_URL" ]]
case "$url" in
  https://codeload.github.com/ipverse/*) cp "$TEST_ARCHIVE" "$out" ;;
  *) printf 'fixture\n' > "$out" ;;
esac
`, 0755)
			log := filepath.Join(root, "urls")
			write(log, "", 0644)
			cmd := exec.Command("bash", script)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GEOIP_CTL="+mockCTL, "GITHUB_ENV=", "V42_PIPELINE_MODE=v42", "V42_BLOCK_SOURCE_PROFILE="+tc.profile, "V42_UPSTREAM_SOURCE_PROFILE="+tc.upstream,
				"V41_DOWNLOAD_WORKERS=4", "TEST_URLS="+log, "TEST_FAIL_URL="+tc.failURL, "TEST_ARCHIVE="+archive,
				"COMPANY_ASN_REGISTRY=company-asns.tsv", "COMPANY_ASN_POLICY=company-policy.tsv",
				"INPUT_PROVENANCE=provenance.tsv", "INPUT_PROVENANCE_SHA=provenance.sha256",
				"TELEGRAM_OFFICIAL_INPUT=telegram-official-cidrs.txt", "AFRINIC_STATS=afrinic", "APNIC_STATS=apnic",
				"ARIN_STATS=arin", "LACNIC_STATS=lacnic", "RIPENCC_STATS=ripencc", "IANA_V4_CSV=iana4.csv", "IANA_V6_CSV=iana6.csv",
				"IPVERSE_BGP_ARCHIVE=as-ip-blocks.tar.gz", "BLOCKED_SUBNET_INPUT=antifilter-subnet.lst",
				"HYDRA_INPUT=hydra.dat", "V2FLY_INPUT=v2fly.dat", "V2FLY_SHA_INPUT=v2fly.sha256",
				"LOYALSOLDIER_RU_INPUT=ru.dat", "LOYALSOLDIER_BY_INPUT=by.dat", "LOYALSOLDIER_PRIVATE_INPUT=private.dat", "W1ZARDZ_INPUT=w1zardz.txt")
			for _, item := range advisory {
				if tc.profile == "" {
					cmd.Env = append(cmd.Env, item)
				} else {
					key, _, _ := strings.Cut(item, "=")
					cmd.Env = append(cmd.Env, key+"=")
				}
			}
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.success {
				t.Fatalf("unexpected result %v:\n%s", err, output)
			}
			raw, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			urls := strings.Fields(string(raw))
			want := len(critical)
			switch tc.profile {
			case "":
				want += len(advisory)
			case "typo":
				want = 0
			}
			if tc.name == "mixed profile" {
				want = 0
			}
			if len(urls) != want {
				t.Fatalf("unexpected request inventory: %v", urls)
			}
			if tc.profile == "core" {
				for _, url := range critical {
					if strings.Count(string(raw), url+"\n") != 1 {
						t.Fatalf("missing or duplicate critical request: %s", url)
					}
				}
			}
			if tc.success {
				prov, err := os.ReadFile(filepath.Join(root, "provenance.tsv"))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(prov), "\tantifilter-subnet.lst\t"+subnet+"\t") || !strings.Contains(string(prov), "\ttelegram-official-cidrs.txt\t"+telegram+"\t") {
					t.Fatal("missing critical provenance")
				}
				if tc.upstream == "core" {
					if strings.Count(string(prov), "SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n") != 1 || !strings.Contains(string(prov), "PRIVATE\tprivate.dat\t") {
						t.Fatal("Core provenance must contain exactly one header and the PRIVATE row")
					}
					for _, name := range []string{"hydra.dat", "v2fly.dat", "v2fly.sha256", "ru.dat", "by.dat", "w1zardz.txt"} {
						if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
							t.Fatalf("Core created upstream advisory %s", name)
						}
					}
				}
				for _, item := range advisory {
					_, name, _ := strings.Cut(item, "=")
					present := strings.Contains(string(prov), "\t"+name+"\t")
					_, err := os.Lstat(filepath.Join(root, name))
					if tc.profile == "core" && (present || !os.IsNotExist(err)) {
						t.Fatalf("Core created advisory evidence: %s", name)
					}
					if tc.profile == "" && (!present || err != nil) {
						t.Fatalf("historical evidence missing: %s", name)
					}
				}
			}
		})
	}
}
