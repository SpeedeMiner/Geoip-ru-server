# Independent historical controls for Wave 15

Historical observations only. No live policy changes, new admission or CI benchmark.

## Offline reference and profiling

[Snapshot 49033687449.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1), source `620f8f10ef1dd1dc55d2ec912d4fb3e0f61e9b81`, review date 2026-12-12. Release manifest SHA-256: `a33b1706d6b936f326678680d41c1067b97e0ba7a21a0d2f17d2b54ea215e69d`.

- WSL2, 4 CPUs, isolated non-root replay; Python 3.12.16, Go 1.26.10, sing-box 1.13.12, mihomo 1.19.34. 28 restored inputs; four client binaries and four checksum files matched. Overlay, hard policy, Global Guard and Telegram checks passed, IPv6 guard applied. No eligible BYOIP.
- Sequential wall times: build 737.82 s, overlay 389.13 s, release gate 714.42 s. In a separate 11 ms CPU sampling run the client files and quality report still matched. Global Guard verification appeared in 65.75% of overlay samples (27,358 total); full raw inventory appeared in 47.56% of release gate samples (46,527 total). Inclusive samples overlap; these are neither savings nor measurements of the change in [#168](https://github.com/SpeedeMiner/Geoip-ru-server/pull/168).

## Search for a joint positive fixture

For the 83 published `geoip-v41-snapshot-*` releases from [registry introduction](https://github.com/SpeedeMiner/Geoip-ru-server/commit/cbdf224cf7e82a436ef8afe91a193473bf7259df) through `49097840391.1`, the tag copy of `geoip_RU_v41_manifest.json` matched the SHA-256 digest of its corresponding release asset (83/83). This is the policy manifest, not the release manifest above.

For each manifest, compare `input_sha256.reviewed_corporate_byoip` with the [header-only registry](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/data/v41-reviewed-corporate-byoip.tsv) digest `26fbdaee0787e3170f28cf10aa3285ff0cf6d4d86fc147b90301236a741d194c`. All 83 matched. Group by `source_profile`; compare `global_infrastructure_guard.mask_sha256` with SHA-256 of empty bytes and cross-check `removed_addresses` for both families. Missing evidence is not an empty mask.

| Profile | Empty P10 | Nonempty P10 | Unavailable |
| --- | ---: | ---: | ---: |
| v42-authoritative-core | 71 | 0 | 0 |
| v42-pruned | 0 | 1 | 0 |
| Legacy / unspecified | 0 | 8 | 3 |

[Pruned 47699174477.1](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6d734a26ab9ac3bbf2ccab5e610b38aee3b60026/geoip_RU_v41_manifest.json#L1761-L1765) removed 52,979 IPv4 addresses; [Core 47784497722.1](https://github.com/SpeedeMiner/Geoip-ru-server/blob/a61900370cf48ae4384bdb3dbc489a94eb5c7834/geoip_RU_v41_manifest.json#L1405-L1408) removed none. The Hydra digest was unchanged but its role changed; ipverse inputs also changed. This is not a controlled ablation. Neither this transition nor a synthetic HOLD test satisfies the real joint BYOIP/P10 requirement in [#161](https://github.com/SpeedeMiner/Geoip-ru-server/pull/161). No replay of all 83 snapshots is claimed.
