package worker

import "io"

func parseHealthHostFeed(input io.Reader) (healthPrefixSet, error) {
	prefixes, err := parseHealthBlock(input, healthHostSource)
	if err != nil {
		return nil, err
	}
	if len(prefixes) < 1000 {
		return nil, &healthWorkerError{"INVALID_HOST_FEED", healthHostSource}
	}
	for prefix := range prefixes {
		if prefix.Bits() != 32 {
			return nil, &healthWorkerError{"INVALID_HOST_FEED", healthHostSource}
		}
	}
	return prefixes, nil
}
