package audit_test

import (
	"reflect"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit"
	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
)

func TestHealthCDNFilesMatchAuditInventory(t *testing.T) {
	if got := mainthealth.HealthCDNFiles(); !reflect.DeepEqual(got, audit.CDNFiles) {
		t.Fatalf("health CDN inventory differs from audit.CDNFiles:\nhealth=%v\naudit=%v", got, audit.CDNFiles)
	}
}
