package policy

import (
	"errors"
	"fmt"
	"strings"
)

func loadPolicyInputs(path, digest string) (policyInputs, error) {
	sets := make(policyInputs, len(policyOperands))
	empty := make(map[string]bool)
	known := make(map[string]bool, len(policyOperands))
	for _, operand := range policyOperands {
		known[operand.name] = true
	}
	err := scanPolicyFile(path, digest, maxPolicyInputBytes, func(line string) error {
		key, value, ok := strings.Cut(line, "\t")
		if !ok || !known[key] {
			return errors.New("unknown or missing policy operand")
		}
		return readPolicyPrefix(sets, empty, key, value)
	})
	if err != nil {
		return nil, err
	}
	for _, operand := range policyOperands {
		space, ok := sets[operand.name]
		if !ok {
			return nil, fmt.Errorf("missing policy operand %q", operand.name)
		}
		sets[operand.name] = normalizePolicySpace(space)
	}
	for _, name := range []string{"ipv6-rir", "ipv6-ipverse", "ipv6-ris"} {
		if len(sets[name][1]) == 0 || len(sets[name][0]) != 0 {
			return nil, fmt.Errorf("incomplete IPv6 guard evidence for %q", name)
		}
	}
	return sets, nil
}

func comparePolicySpace(stage, kind string, got, want policySpace) []policyMismatch {
	goOnly, pythonOnly := got.subtract(want), want.subtract(got)
	if goOnly.empty() && pythonOnly.empty() {
		return nil
	}
	return []policyMismatch{{stage, kind,
		[2]string{goOnly[0].size(), goOnly[1].size()},
		[2]string{pythonOnly[0].size(), pythonOnly[1].size()}}}
}
