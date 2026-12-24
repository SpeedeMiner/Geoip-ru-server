package worker

import (
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func parsePythonCIDR(raw string) (netip.Prefix, int, bool, error) {
	return bgpindex.ParsePythonCIDR(raw)
}

func parseJSONStrictInt(raw json.RawMessage) (int64, bool) {
	return bgpindex.ParseJSONStrictInt(raw)
}

func isASCIIString(s string) bool { return bgpindex.IsASCIIString(s) }

func withoutIntegerSeparators(token string) (string, error) {
	return bgpindex.WithoutIntegerSeparators(token)
}

func parsePythonInt64(token string) (int64, error) {
	token, err := withoutIntegerSeparators(token)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(token, 10, 64)
}
