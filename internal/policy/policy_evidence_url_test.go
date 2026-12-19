package policy

import "testing"

func TestPolicyEvidenceURLAddressScope(t *testing.T) {
	for _, url := range []string{
		"https://127.0.0.1/evidence", "https://[::1]/evidence",
		"https://10.0.0.1/evidence", "https://[fe80::1]/evidence",
		"https://0.0.0.0/evidence", "https://224.0.0.1/evidence",
		"https://[::ffff:127.0.0.1]/evidence",
		"https://192.0.2.1/evidence", "https://100.64.0.1/evidence",
		"https://[2001:db8::1]/evidence",
	} {
		if policyEvidenceURL(url) {
			t.Errorf("accepted %s", url)
		}
	}
	if !policyEvidenceURL("https://example.org/evidence") {
		t.Error("rejected public hostname")
	}
	for _, url := range []string{"https://8.8.8.8/evidence", "https://[2606:4700:4700::1111]/evidence"} {
		if !policyEvidenceURL(url) {
			t.Errorf("rejected public IP: %s", url)
		}
	}
}
