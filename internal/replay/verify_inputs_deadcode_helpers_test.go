package replay

import ()

func requiredReplayInputs() []string {
	required := []string{
		"as-ip-blocks.tar.gz", "iana-ipv4-special-registry.csv", "iana-ipv6-special-registry.csv",
		"antifilter-subnet.lst", "telegram-official-cidrs.txt",
	}
	for _, name := range rirNames {
		required = append(required, rirFileNames[name])
	}
	return required
}

func buildReplayFiles(replayDir string, inputs map[string]string) (map[string]string, error) {
	return buildReplayFilesInventory(replayDir, inputs, true)
}
