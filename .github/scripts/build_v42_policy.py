"""v42 single-pass entry point; the legacy builder remains available."""
import os
from pathlib import Path

import build_v41_overlay as policy
from v42_legacy_compat import run


def pipeline_mode(value):
    if value not in ("v42", "legacy"):
        raise ValueError(f"Unsupported V42_PIPELINE_MODE: {value!r}")
    return value


def main(*, observe=None):
    mode = pipeline_mode(os.environ.get("V42_PIPELINE_MODE", "v42"))
    if mode == "legacy":
        # The caller must first run the unchanged 25-argument Go builder.
        return policy.main(observe=observe)
    # Reject stale full-profile extraction before policy execution.
    base = Path(os.environ["OUTPUT_FILE"])
    if base.exists():
        raise ValueError("v42 requires a fresh build root without legacy base DAT")
    if os.environ.get("NORMALIZED_DIR"):
        from v42_normalized_inputs import NormalizedInputs
        from v42_sources import EXTRACT_RETIRED
        reader = NormalizedInputs(os.environ["NORMALIZED_DIR"])
        if any(source in EXTRACT_RETIRED for source, _ in reader.index):
            raise ValueError("legacy sources in reduced extraction")
    result = run(observe or (lambda stages: None), single_pass=True)
    if base.exists():
        raise ValueError("v42 unexpectedly wrote a legacy base DAT")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
