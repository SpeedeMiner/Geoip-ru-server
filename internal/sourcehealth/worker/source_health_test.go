package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"google.golang.org/protobuf/encoding/protowire"
)

func healthTar(t *testing.T, records ...string) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	for i, record := range records {
		header := tar.Header{Name: fmt.Sprintf("snapshot/as/%d/aggregated.json", i+1), Mode: 0600, Size: int64(len(record))}
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func gzipHealthTest(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	out := gzip.NewWriter(&buf)
	if _, err := out.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeHealthTest(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

const healthValidRecord = `{"asn":1,"metadata":{},"prefixes":{"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/32","::ffff:192.0.2.0/120"]}}`

func TestStrictHealthIPverse(t *testing.T) {
	raw := healthTar(t, healthValidRecord)
	limits := healthArchiveLimits{1, 1 << 20, 1}
	valid := gzipHealthTest(t, raw)
	brokenCRC := slices.Clone(valid)
	brokenCRC[len(brokenCRC)-8] ^= 1
	for _, tc := range []struct {
		name    string
		content []byte
		valid   bool
	}{
		{"valid", valid, true},
		{"missing second footer block", gzipHealthTest(t, raw[:len(raw)-512]), false},
		{"missing footer", gzipHealthTest(t, raw[:len(raw)-1024]), false},
		{"data after footer", gzipHealthTest(t, append(slices.Clone(raw), 1)), false},
		{"bad checksum", brokenCRC, false},
		{"truncated gzip", valid[:len(valid)-4], false},
		{"wrong ASN", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, `"asn":1`, `"asn":2`, 1))), false},
		{"wrong metadata", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, `"metadata":{}`, `"metadata":[]`, 1))), false},
		{"wrong family", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, "192.0.2.0/24", "2001:db8::/32", 1))), false},
		{"non-string record", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, `"192.0.2.0/24"`, "null", 1))), false},
		{"default", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, "192.0.2.0/24", "0.0.0.0/0", 1))), false},
		{"duplicate prefix", gzipHealthTest(t, healthTar(t, strings.Replace(healthValidRecord, `"192.0.2.0/24"`, `"192.0.2.0/24","192.0.2.0/24"`, 1))), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := readHealthIPverse(writeHealthTest(t, "ipverse.gz", tc.content), limits)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected parser result: %v", err)
			}
			if tc.valid && (len(result.prefixes) != 3 || len(result.assignments) != 3) {
				t.Fatal("incomplete interval or origin inventory")
			}
		})
	}
	if _, err := readHealthIPverse(writeHealthTest(t, "ipverse.gz", valid), healthArchiveLimits{1, int64(len(raw) - 1), 1}); err == nil {
		t.Fatal("expanded size limit was ignored")
	}
}

func TestIPverseGlobalPAXMetadata(t *testing.T) {
	for _, key := range []string{"comment", "path"} {
		t.Run(key, func(t *testing.T) {
			var data bytes.Buffer
			writer := tar.NewWriter(&data)
			if err := writer.WriteHeader(&tar.Header{
				Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader,
				PAXRecords: map[string]string{key: "archive metadata"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
			data.Write(healthTar(t, healthValidRecord))
			file := writeHealthTest(t, "ipverse.gz", gzipHealthTest(t, data.Bytes()))
			_, err := readHealthIPverse(file, healthArchiveLimits{1, 1 << 20, 1})
			if (err == nil) != (key == "comment") {
				t.Fatalf("unexpected global PAX parser result: %v", err)
			}
		})
	}
}

func healthField(number protowire.Number, data []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), data)
}

func healthTestDAT(name string, cidrs ...[]byte) []byte {
	entry := healthField(1, []byte(name))
	for _, cidr := range cidrs {
		entry = append(entry, healthField(2, cidr)...)
	}
	return healthField(1, entry)
}

func TestStrictHealthDAT(t *testing.T) {
	cidr := append(healthField(1, []byte{192, 0, 2, 0}), 16, 24)
	valid := healthTestDAT("ru", cidr)
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"valid", valid, true},
		{"duplicate", healthTestDAT("RU", cidr, cidr), false},
		{"inverse", healthField(1, append(append(healthField(1, []byte("RU")), healthField(2, cidr)...), 24, 1)), false},
		{"default", healthTestDAT("RU", append(healthField(1, []byte{0, 0, 0, 0}), 16, 0)), false},
		{"host bits", healthTestDAT("RU", append(healthField(1, []byte{192, 0, 2, 1}), 16, 24)), false},
		{"truncated", valid[:len(valid)-1], false},
		{"unknown root", append(slices.Clone(valid), 16, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventory, err := readHealthDAT(healthDATSpec{"source.dat", writeHealthTest(t, "source.dat", tc.data), []string{"RU"}})
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected parser result: %v", err)
			}
			if tc.valid && len(inventory["source.dat:RU"]) != 1 {
				t.Fatal("missing DAT network")
			}
		})
	}
}

func TestSourceHealthRawBindingsAndParsers(t *testing.T) {
	const iana = "iana-ipv4-special-registry.csv"
	header := "Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n"
	entries := "192.0.0.9/32 [1],Test,RFC,2026,,True,True,True,True [2],False\n" +
		"192.0.0.0/24,Test,RFC,2026,,True,True,True,False,False\n"
	data := []byte("\ufeff" + header + entries)
	path := writeHealthTest(t, iana, data)
	bindings := map[string]string{iana: path}
	provenance := writeHealthTest(t, "provenance.tsv", []byte(fmt.Sprintf(
		"SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\nfixture\t%s\thttps://example.test\t%x\t%d\tdownloaded\n",
		iana, sha256.Sum256(data), len(data))))
	if err := bindHealthRawInputs(provenance, bindings); err != nil {
		t.Fatal(err)
	}
	groups, err := readHealthIANA(healthBlockSpec{iana, path}, 4)
	if err != nil || len(groups[iana+":True"]) != 1 || len(groups[iana+":False"]) != 1 {
		t.Fatalf("valid IANA buckets: %v, %v", groups, err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "True [2]", "Fail [2]", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := bindHealthRawInputs(provenance, bindings); err == nil {
		t.Fatal("same-length IANA mutation passed the SHA-256 binding")
	}
	if _, err := readHealthIANA(healthBlockSpec{iana, path}, 4); err == nil {
		t.Fatal("invalid IANA reachability was accepted")
	}
}

func TestStrictHealthRIRPools(t *testing.T) {
	const name = "delegated-arin-extended-latest"
	const header = "2|arin|1|5|20260101|20260101|+0000\n" +
		"arin|*|asn|*|1|summary\narin|*|ipv4|*|2|summary\narin|*|ipv6|*|2|summary\n"
	const records = "arin|US|asn|100|1|20260101|assigned\n" +
		"arin|US|ipv4|192.0.2.0|256|20260101|assigned\n" +
		"arin|US|ipv6|2001:db8::|48|20260101|assigned\n" +
		"arin||ipv4|2.0.0.0|33554432|20260101|available\n" +
		"arin||ipv6|2000::|12|20260101|reserved\n"
	path := writeHealthTest(t, name, []byte(header+records))
	spec := healthRIRSpec{Name: name, Path: path, Registry: "arin"}
	groups, asns, err := readHealthRIR(spec)
	if err != nil || len(asns) != 1 || len(groups[name+":available"]) != 1 || len(groups[name+":reserved"]) != 1 {
		t.Fatalf("valid RIR pools rejected: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(header, "|1|5|", "|1|6|", 1) + records,
		strings.Replace(header, "ipv4|*|2", "ipv4|*|1", 1) + records,
		header + records + records,
		header + strings.Replace(records, "2.0.0.0|33554432", "0.0.0.0|4294967296", 1),
		header + strings.Replace(records, "|available", "|assigned", 1),
		header + strings.Replace(records, "|reserved", "|unknown", 1),
		header + strings.Replace(records, "2000::|12", "2000::1|12", 1),
	} {
		spec.Path = writeHealthTest(t, name, []byte(bad))
		if _, _, err := readHealthRIR(spec); err == nil {
			t.Fatal("invalid RIR pool inventory accepted")
		}
	}
	spec.Path = path
	data := []byte(header + records)
	provenance := writeHealthTest(t, "provenance.tsv", []byte(fmt.Sprintf(
		"SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\nfixture\t%s\thttps://example.test\t%x\t%d\tdownloaded\n",
		name, sha256.Sum256(data), len(data))))
	snapshot := healthSnapshotSpec{
		Prefixes: writeHealthTest(t, "empty.tsv", nil), RIR: []healthRIRSpec{spec},
		Provenance: provenance, BoundPaths: map[string]string{name: path},
	}
	if _, err := loadHealthSnapshot(snapshot, healthArchiveLimits{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "2.0.0.0", "4.0.0.0", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHealthSnapshot(snapshot, healthArchiveLimits{}); err == nil {
		t.Fatal("same-length RIR mutation passed the SHA-256 binding")
	}
}

func TestSourceHealthConcurrentResult(t *testing.T) {
	old := writeHealthTest(t, "old.tsv", []byte("derived\tTelegram\t192.0.2.0/24\nderived\tTelegram\t2001:db8::/32\n"))
	new := writeHealthTest(t, "new.tsv", []byte("derived\tTelegram\t192.0.2.128/25\nderived\tTelegram\t2001:db8::/32\n"))
	controls := []byte("address\texpected\n192.0.2.1\tPROXY\n192.0.2.129\tPROXY\n2001:db8::1\tPROXY\n198.51.100.1\tDIRECT\n10.0.0.1\tPRIVATE\n")
	req := sourceHealthRequest{
		Snapshots:    [2]healthSnapshotSpec{{Prefixes: old}, {Prefixes: new}},
		SentinelPath: writeHealthTest(t, "controls.tsv", controls),
		SentinelSHA:  fmt.Sprintf("%x", sha256.Sum256(controls)),
		GuardPath:    writeHealthTest(t, "guard.tsv", []byte("ASN\tEVIDENCE_URL\tIPVERSE_EVIDENCE\tIPVERSE_OWNER\tPOLICY\tPROVIDER\n12389\turl\tevidence\towner\tDENY_GEOIP_ONLY\tprovider\n")),
	}
	var expected []byte
	for range 5 {
		result, err := compareSourceHealth(req, healthArchiveLimits{}, [2]int{})
		if err != nil {
			t.Fatal(err)
		}
		row := result.Derived[0]
		if row.Removed != "128" || result.DerivedSentinels[0].LostControls != 1 || result.DerivedSentinels[0].PreviousControls != 2 {
			t.Fatalf("unexpected sentinel or coverage delta: %+v", row)
		}
		if result.Derived[1].Removed != "0" || result.RIS[0].(healthRISUnknownRow).PreviousAvailable || result.RIS[1].(healthRISUnknownRow).CurrentAvailable {
			t.Fatal("IPv6 coverage changed or unavailable RIS reported as available")
		}
		actual, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if expected != nil && !bytes.Equal(actual, expected) {
			t.Fatal("parallel result is nondeterministic")
		}
		expected = actual
	}
	req.Snapshots[0].IPverse = writeHealthTest(t, "bad.tar.gz", []byte("corrupt"))
	req.Snapshots[1].DAT = []healthDATSpec{{Name: "candidate.dat", Path: "/missing"}}
	_, err := compareSourceHealth(req, healthArchiveLimits{}, [2]int{})
	if failure, ok := err.(*healthWorkerError); !ok || failure.Source != healthIPverseName {
		t.Fatal("failed workers did not return the first input error")
	}
	req.SentinelSHA = strings.Repeat("0", 64)
	_, err = compareSourceHealth(req, healthArchiveLimits{}, [2]int{})
	if failure, ok := err.(*healthWorkerError); !ok || failure.Code != "INPUT_BINDING_MISMATCH" {
		t.Fatal("wrong routing fixture digest was accepted")
	}
}

func TestHealthSentinelsRejectScopedIPv6(t *testing.T) {
	for _, address := range []string{"2001:4860::88", "2001:4860::88%eth0", "2001:4860::88%eth0/64"} {
		t.Run(address, func(t *testing.T) {
			data := []byte("address\texpected\n" + address + "\tDIRECT\n8.8.8.8\tPROXY\n10.0.0.1\tPRIVATE\n")
			controls, err := readHealthSentinels(writeHealthTest(t, "controls.tsv", data), fmt.Sprintf("%x", sha256.Sum256(data)))
			if strings.Contains(address, "%") {
				if err == nil {
					t.Fatal("accepted scoped sentinel")
				}
				return
			}
			if err != nil || len(controls["DIRECT"]) != 1 || controls["DIRECT"][0].String() != address {
				t.Fatalf("unexpected valid sentinel result: %v, %v", controls, err)
			}
		})
	}
}

func TestNativePrivateUsesBoundIANAAndBuiltins(t *testing.T) {
	dir := filepath.Join("..", "..", "policy", "testdata", "private-parity")
	snap := healthSnapshotSpec{
		Prefixes: writeHealthTest(t, "empty.tsv", nil), Materialize: true, NativePrivate: true,
		IANA: [2]*healthBlockSpec{{Name: "iana-v4", Path: filepath.Join(dir, "iana-v4.csv")}, {Name: "iana-v6", Path: filepath.Join(dir, "iana-v6.csv")}},
	}
	result, err := loadHealthSnapshot(snap, healthArchiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	var prefixes []netip.Prefix
	for p := range result.inventory[0]["IANA:PRIVATE"] {
		prefixes = append(prefixes, p)
	}
	space, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	if space.V4.Count() != "592708862" || space.V6.Count() != "4325545831231176725068219651071148031" {
		t.Fatalf("unexpected PRIVATE counts %s %s", space.V4.Count(), space.V6.Count())
	}
	snap.NativePrivate = false
	if _, err := loadHealthSnapshot(snap, healthArchiveLimits{}); err == nil {
		t.Fatal("accepted a non-native PRIVATE profile")
	}
	snap.NativePrivate = true
	snap.IANA[1] = nil
	if _, err := loadHealthSnapshot(snap, healthArchiveLimits{}); err == nil {
		t.Fatal("accepted incomplete IANA inventory")
	}
}

func TestNativePrivatePublicationRole(t *testing.T) {
	role, err := healthRoutingRole("IANA:PRIVATE")
	if err != nil || role != "ROUTING_CRITICAL" {
		t.Fatalf("PRIVATE role: %q %v", role, err)
	}
}
