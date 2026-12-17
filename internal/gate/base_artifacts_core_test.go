package gate

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestCoreBaseBlockEvidence(t *testing.T) {
	const subnet = "antifilter-subnet.lst"
	const registry = "v41-reviewed-rkn-ip-records.tsv"
	if baseBlockAdvisory(subnet) || baseBlockAdvisory("telegram-official-cidrs.txt") || baseBlockAdvisory(registry) {
		t.Fatal("critical block input classified as advisory")
	}
	for _, name := range replay.BlockBundleMembers {
		if name != subnet && !baseBlockAdvisory(name) {
			t.Fatalf("historical block input still required: %s", name)
		}
	}
	sha := strings.Repeat("a", 64)
	tgCount := strconv.Itoa(len(replay.TelegramPrefixes))
	header := strings.Join(blockFeedHeader, "\t") + "\n"
	subnetRow := subnet + "\tAVAILABLE\t1\t1\t1\t0\t0\n"
	registryRow := "reviewed-rkn-ip-record\tAVAILABLE\t0\t0\t0\t0\t0\n"
	tgRow := "runetfreedom-static-telegram\tCURATED\t" + tgCount + "\t" + tgCount + "\t" + tgCount + "\t0\t0\n"
	stats := header + subnetRow + registryRow + tgRow
	subnetSum := sha + "  " + subnet + "  source=" + subnet + "\n"
	registrySum := sha + "  " + registry + "  source=reviewed-rkn-ip-record\n"
	sums := subnetSum + registrySum
	for _, tc := range []struct {
		name, stats, sums, sha string
		ok                     bool
	}{
		{"core without advisories", stats, sums, sha, true},
		{"missing subnet", header + registryRow + tgRow, sums, sha, false},
		{"zero subnet", header + strings.Replace(subnetRow, "\t1\t0\t0", "\t0\t1\t0", 1) + registryRow + tgRow, sums, sha, false},
		{"missing registry", header + subnetRow + tgRow, sums, sha, false},
		{"missing Telegram", header + subnetRow + registryRow, sums, sha, false},
		{"duplicate Telegram", stats + tgRow, sums, sha, false},
		{"missing registry checksum", stats, subnetSum, sha, false},
		{"duplicate subnet checksum", stats, sums + subnetSum, sha, false},
		{"changed subnet digest", stats, sums, strings.Repeat("b", 64), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "stats.tsv")
			if err := os.WriteFile(path, []byte(tc.stats), 0600); err != nil {
				t.Fatal(err)
			}
			err := validateCoreBaseBlockEvidence(path, []byte(tc.sums), tc.sha)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}
