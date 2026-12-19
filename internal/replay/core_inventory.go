package replay

import (
	"os"
	"path/filepath"
)

// CoreNormalizedRawDir contains derived IANA and optional historical PRIVATE
// inputs. They are bound back to the verified generation, not trusted copies.
const CoreNormalizedRawDir = "core-normalized-raw"

var coreNormalizedNames = []string{
	"loyalsoldier-private.dat",
	"geoip_RU_iana_non_global_prefixes.txt",
	"geoip_RU_iana_global_exceptions.txt",
}

func verifyReplayInventory(inputsDir, lockPath string, strict, extractNorm, coreBlocks, coreUpstream bool, nativeOpt ...bool) (int, error) {
	native := len(nativeOpt) != 0 && nativeOpt[0]
	if native && coreUpstream {
		return 0, errIntegrity("conflicting upstream profiles")
	}
	if !coreUpstream && !native {
		return verifyLockedInputsProfile(inputsDir, lockPath, strict, nil, coreBlocks, replayRequiredInputs(extractNorm, coreBlocks)...)
	}
	if !strict || !extractNorm || !coreBlocks {
		return 0, errIntegrity("complete Core inventory requires strict Core normalized replay")
	}
	raw, err := readFileBounded(filepath.Join(inputsDir, sourceProvenance), MaxProvenanceBytes)
	if err != nil {
		return 0, errIntegrity("read Core provenance: %v", err)
	}
	scope := BundleScopeCoreUpstream
	if native {
		scope = BundleScopeNativeUpstream
	}
	wanted, _, err := snapshotProvenance(raw, BundleScopeCoreBlock, scope)
	if err != nil {
		return 0, errIntegrity("Core input inventory: %v", err)
	}
	// Do not accept a historical directory with only its provenance rewritten.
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
	n, err := verifyProvenanceTSVProfile(inputsDir, nil, false, required...)
	if err != nil {
		return 0, err
	}
	if lockPath != "" {
		_, err = verifyLockedInputsProfile(inputsDir, lockPath, true, nil, false, required...)
	} else if _, statErr := os.Lstat(filepath.Join(inputsDir, "inputs.lock.json")); !os.IsNotExist(statErr) {
		_, err = verifyLockedInputsProfile(inputsDir, "", true, nil, false, required...)
	}
	return n, err
}

func buildInputBindingsInventory(inputsDir, dataDir, lockPath string, coreBlocks, coreUpstream bool, nativeOpt ...bool) (map[string]string, error) {
	native := len(nativeOpt) != 0 && nativeOpt[0]
	out, err := buildInputBindingsProfile(inputsDir, dataDir, lockPath, coreBlocks)
	if err != nil || (!coreUpstream && !native) {
		return out, err
	}
	bindings := map[string]string{"raw/" + sourceProvenance: filepath.Join(inputsDir, sourceProvenance)}
	if !native {
		catalog := filepath.Join(dataDir, "v41-upstream-sources.json")
		if _, err := os.Lstat(catalog); os.IsNotExist(err) {
			catalog = filepath.Join(inputsDir, "v41-upstream-sources.json")
		}
		if _, _, err := ResolveBundleMembers(BundleScopeCoreUpstream, catalog); err != nil {
			return nil, errIntegrity("Core catalog: %v", err)
		}
		bindings["registry/v41-upstream-sources.json"] = catalog
		bindings["raw/loyalsoldier-private.dat"] = filepath.Join(inputsDir, "loyalsoldier-private.dat")
	}
	for key, path := range bindings {
		if err := bindBuildFile(out, key, path); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func stageCoreNormalizedRaw(inputsDir, replayDir string) error {
	dir := filepath.Join(replayDir, CoreNormalizedRawDir)
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	for _, name := range coreNormalizedNames {
		root := replayDir
		if name == "loyalsoldier-private.dat" {
			root = inputsDir
		}
		if name == "loyalsoldier-private.dat" {
			if _, err := os.Lstat(filepath.Join(root, name)); os.IsNotExist(err) {
				continue
			}
		}
		if err := copyFile(filepath.Join(root, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func bindCoreNormalizedRaw(out, inputs map[string]string, dir string) error {
	for _, name := range coreNormalizedNames {
		if name == "loyalsoldier-private.dat" && inputs["raw/"+name] == "" {
			if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				return errIntegrity("unexpected historical Core raw input: %s", name)
			}
			continue
		}
		key := CoreNormalizedRawDir + "/" + name
		if err := bindBuildFile(out, key, filepath.Join(dir, name)); err != nil {
			return err
		}
		want := out[name]
		if name == "loyalsoldier-private.dat" {
			want = inputs["raw/"+name]
		}
		if want == "" || out[key] != want {
			return errIntegrity("Core normalized raw binding mismatch: %s", name)
		}
	}
	return nil
}
