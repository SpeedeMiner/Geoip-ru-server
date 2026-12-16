# Wave 15A after the Go v42 cutover

The required fixtures are `48506923416.1` and `49033687449.1`. They use the current Go v42 Authoritative Core and the unchanged Source LOO golden fixtures. The PR #192 result remains the acceptance record for the production Python v42 to Go v42 build migration.

The old matrix contained 22 variants per v42 fixture plus three historical baseline jobs. The table covers every row of that matrix. The eight new audit checks run for both fixtures. Some active checks live in Wave 0, native policy tests, or the candidate replay job because those entry points exercise the production behavior.

| Former cases | Current check or retirement |
| --- | --- |
| `baseline` for both v42 fixtures | `client-parity`, exact IPv4/IPv6 RU and PRIVATE interval comparison, eight-file comparison against the independently pinned release manifest, and double-run compilation. |
| `baseline` for `47549538380.1` | Retired with the pre-v42 reference profile. Its published bytes remain available under the existing snapshot tag. |
| `A`, `B`, `C`, `D`, `E` | The refusal raised by the archived extractor is retired. The current replay requires the actual v42 input inventory; `input-integrity` verifies it and `missing-input` exercises a live native refusal on a private copy. Wave 0 golden covers the reviewed advisory source counterfactuals. |
| `F-materialized`, `F-raw` | Wave 0 Go Source LOO verifies current resolver behavior and interval fingerprints. Repeating the Python oracle is retired. |
| `F-alias`, `F-no-alias` | The archived Python preparer probes are retired. Go snapshot restore verifies the authenticated resolver alias and restores its hard link; the current raw replay and golden Source LOO still consume these inputs. An independent-empty preparer comparison remains unported. |
| `G` | Combined deletion against the retired preparer is retired. The current v42 required-input allowlist and strict lock verification run on the two Core fixtures. |
| `H-by`, `H-ru` | Archived downloader probes are retired. Candidate ingestion and staging still run the existing transport and integrity checks. This change does not claim Go A/B acceptance for the downloader. |
| `I-same-length`, `I-truncation`, `I-critical` | `input-corruption` uses a real critical input and changes one byte at constant size. Native replay tests cover SHA-256 binding; snapshot archive tests cover truncation through the pinned size and archive reader. Original raw-source-specific error strings are retired. |
| `I-sidecar` | `client-corruption` and `manifest-corruption` exercise independent digest and manifest binding; release restore checks the expected client sidecar digests. The old v2fly downloader keeps its existing upstream sidecar validation. |
| `J` | Archived reports accepted a stale observation to show that a byte check could not establish freshness. That historical negative control is retired. Go policy tests check the actual HOLD expiry and recovery rules, and current replay carries any verified HOLD context through the production build. |
| `K-built-in`, `K-iana-only` | Pre-v42 literal PRIVATE branches are retired. `srs-parity`, normal Go build verification, the golden Source LOO and the policy precedence tests check current PRIVATE and RU coverage. |
| `L-ipverse-missing` | Strict current replay binds ipverse as mandatory and refuses missing/different locked inputs. |
| `L-fallback` | Historical diagnostic comparison of two origins feeds did not authorize substituting one for the other. The current replay binds ipverse and the RIS bundle independently; Go BGP/RIS and policy guard tests continue to cover admission behavior. |
| `L-ris-loss` | Current Wave 0 golden and native policy tests exercise RIS loss and IPv6 guard specificity. |

The checked-in plan has four shards per fixture and uses three serial Windows measurements per case. The median case timings were packed longest-first within each fixture. These measures exclude fixture download and native build setup. CI publishes Linux timings for the same checks, with the fixtures restored once per snapshot job.

The existing publication staging, source health, Locked Inputs CAS and other production checks remain part of the workflow. The standalone materialized-CIDR comparison does not yet replace F-043-v2 raw inventory, RIS, sentinel, record, or publication baseline orchestration.
