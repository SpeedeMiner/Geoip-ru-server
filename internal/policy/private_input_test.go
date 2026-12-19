package policy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"google.golang.org/protobuf/proto"
)

func TestReadPolicyPrivateRejectsInverseMatch(t *testing.T) {
	for _, inverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("inverse=%t", inverse), func(t *testing.T) {
			dir := t.TempDir()
			snapshot := policySnapshot{Files: make(map[string]policyInputFile)}
			write := func(name string, data []byte) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				snapshot.Files[name] = policyInputFile{path, fmt.Sprintf("%x", sha256.Sum256(data))}
			}
			raw, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{
				{CountryCode: "PRIVATE", InverseMatch: inverse, Cidr: []*router.CIDR{{Ip: []byte{8, 8, 8, 0}, Prefix: 24}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			write("loyalsoldier-private", raw)
			var v4, v6 strings.Builder
			v4.WriteString("Address Block,Globally Reachable\n")
			v6.WriteString("Address Block,Globally Reachable\n")
			for i := 0; i < 15; i++ {
				fmt.Fprintf(&v4, "10.%d.0.0/16,False\n", i)
			}
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&v4, "9.%d.0.0/16,True\n", i)
			}
			for i := 0; i < 10; i++ {
				fmt.Fprintf(&v6, "fd00:%x::/32,False\n", i)
			}
			for i := 0; i < 6; i++ {
				fmt.Fprintf(&v6, "2001:4860:%x::/48,True\n", i)
			}
			write("iana-v4", []byte(v4.String()))
			write("iana-v6", []byte(v6.String()))
			private, _, err := readPolicyPrivate(snapshot)
			if inverse {
				if err == nil {
					t.Fatal("inverse PRIVATE was accepted as positive coverage")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requirePolicySpace(t, private.intersect(policyTestSpace("8.8.8.0/24")), "8.8.8.0/24")
		})
	}
}
