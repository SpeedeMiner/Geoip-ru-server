package replay

import (
	"os"
	"path/filepath"
)

// CoreNormalizedRawDir contains derived IANA inputs bound to the verified generation.
const CoreNormalizedRawDir = "core-normalized-raw"

var coreNormalizedNames = []string{
	"geoip_RU_iana_non_global_prefixes.txt",
	"geoip_RU_iana_global_exceptions.txt",
}

func verifyReplayInventory(inputsDir, lockPath string, strict, extractNorm, coreBlocks, coreUpstream bool, nativeOpt ...bool) (int, error) {
	native := len(nativeOpt) != 0 && nativeOpt[0]
	return verifyReplayInventoryCached(inputsDir, lockPath, strict, extractNorm, coreBlocks, coreUpstream, native, nil)
}

func verifyReplayInventoryCached(inputsDir, lockPath string, strict, extractNorm, coreBlocks, coreUpstream, native bool, cache *FileHashCache) (int, error) {
	if coreUpstream || !native || !strict || !extractNorm || !coreBlocks {
		return 0, errIntegrity("complete Core inventory requires strict native Core normalized replay")
	}
	raw, err := readFileBounded(filepath.Join(inputsDir, sourceProvenance), MaxProvenanceBytes)
	if err != nil {
		return 0, errIntegrity("read Core provenance: %v", err)
	}
	wanted, err := snapshotProvenance(raw, BundleScopeCoreBlock, BundleScopeNativeUpstream)
	if err != nil {
		return 0, errIntegrity("Core input inventory: %v", err)
	}
	// Reject any unexpected files alongside a rewritten provenance.
	for _, members := range snapshotMembers {
		for _, name := range members {
			if _, ok := wanted[name]; !ok {
				if _, err := os.Lstat(filepath.Join(inputsDir, name)); !os.IsNotExist(err) {
					return 0, errIntegrity("unexpected advisory file in Core inventory: %s", name)
				}
			}
		}
	}
	for name := range retiredUpstreamSet {
		if _, err := os.Lstat(filepath.Join(inputsDir, name)); !os.IsNotExist(err) {
			return 0, errIntegrity("unexpected retired file in Core inventory: %s", name)
		}
	}
	required := make([]string, 0, len(wanted))
	for name, spec := range wanted {
		path := filepath.Join(inputsDir, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != spec.Size {
			return 0, errIntegrity("missing, non-regular or wrong-sized Core input: %s", name)
		}
		required = append(required, name)
	}
	// Verify provenance even if an additional lock is supplied.
	n, err := verifyProvenanceTSVProfileCached(inputsDir, nil, false, cache, required...)
	if err != nil {
		return 0, err
	}
	if lockPath != "" {
		_, err = verifyLockedInputsProfileCached(inputsDir, lockPath, true, nil, false, cache, required...)
	} else if _, statErr := os.Lstat(filepath.Join(inputsDir, "inputs.lock.json")); !os.IsNotExist(statErr) {
		_, err = verifyLockedInputsProfileCached(inputsDir, "", true, nil, false, cache, required...)
	}
	return n, err
}

func buildInputBindingsInventory(inputsDir, dataDir, lockPath string, coreBlocks, coreUpstream bool, nativeOpt ...bool) (map[string]string, error) {
	native := len(nativeOpt) != 0 && nativeOpt[0]
	return buildInputBindingsInventoryCached(inputsDir, dataDir, lockPath, coreBlocks, coreUpstream, native, nil)
}

func buildInputBindingsInventoryCached(inputsDir, dataDir, lockPath string, coreBlocks, coreUpstream, native bool, cache *FileHashCache) (map[string]string, error) {
	out, err := buildInputBindingsProfileCached(inputsDir, dataDir, lockPath, coreBlocks, cache)
	if err != nil || (!coreUpstream && !native) {
		return out, err
	}
	if coreUpstream || !native {
		return nil, errIntegrity("native Core bindings require native upstream profile")
	}
	bindings := map[string]string{"raw/" + sourceProvenance: filepath.Join(inputsDir, sourceProvenance)}
	for key, path := range bindings {
		if err := bindBuildFile(out, key, path, cache); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func stageCoreNormalizedRaw(_ string, replayDir string) error {
	dir := filepath.Join(replayDir, CoreNormalizedRawDir)
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	for _, name := range coreNormalizedNames {
		if err := copyFile(filepath.Join(replayDir, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func bindCoreNormalizedRaw(out, _ map[string]string, dir string, cache ...*FileHashCache) error {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(coreNormalizedNames) {
		return errIntegrity("unexpected Core normalized raw inventory")
	}
	for _, name := range coreNormalizedNames {
		key := CoreNormalizedRawDir + "/" + name
		if err := bindBuildFile(out, key, filepath.Join(dir, name), cache...); err != nil {
			return err
		}
		want := out[name]
		if want == "" || out[key] != want {
			return errIntegrity("Core normalized raw binding mismatch: %s", name)
		}
	}
	return nil
}
