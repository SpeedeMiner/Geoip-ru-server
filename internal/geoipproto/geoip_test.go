package geoipproto

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestGeoIPWireInteroperability(t *testing.T) {
	// A GeoIPList with a RU /24, inverse flag and an unknown future field.
	wire := []byte{0x0a, 0x13, 0x0a, 0x02, 'R', 'U', 0x12, 0x08, 0x0a, 0x04, 1, 2, 3, 0, 0x10, 0x18, 0x18, 0x01, 0xf8, 0x07, 0x07}
	var list GeoIPList
	if err := proto.Unmarshal(wire, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Entry) != 1 || list.Entry[0].CountryCode != "RU" || !list.Entry[0].InverseMatch || len(list.Entry[0].Cidr) != 1 || list.Entry[0].Cidr[0].Prefix != 24 || !bytes.Equal(list.Entry[0].Cidr[0].Ip, []byte{1, 2, 3, 0}) {
		t.Fatal("wrong decoded GeoIP fields")
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(&list)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatalf("wire round trip: %x, %v", encoded, err)
	}
}
