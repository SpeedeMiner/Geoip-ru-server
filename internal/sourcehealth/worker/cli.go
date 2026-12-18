package worker

import "fmt"

// Run executes one of the bound Source Health worker requests.
func Run(command string, args []string) error {
	switch command {
	case "source-health-availability":
		return runHealthAvailabilityCLI(args)
	case "source-health-inventory":
		return runSourceHealthCLI(args)
	case "source-health-publication":
		return runHealthPublicationCLI(args)
	default:
		return fmt.Errorf("unknown source health worker command %q", command)
	}
}
