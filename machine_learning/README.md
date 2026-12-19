# Machine learning workspace

Phase 04 uses [url_lab](url_lab/) and the [URL PowerShell wrapper](../scripts/urls.ps1) with a separate uv lock and short Windows environment path. Use [the recorded commands](../docs/PHASE_04.md). The URL holdout is consumed. Do not rerun evaluation.

Use [the Phase 03 commands](../docs/CONTENT_ML_REPORT.md) from the repository root. The separate uv lock keeps CPU modeling dependencies out of the product and preserves the Phase 02 lock digest. The PowerShell wrapper imports [the shared feature contract](../backend/app/features.py), research mapping and snapshot verifier from the backend. The synthetic demo exercises plumbing only. No real classifier is approved.
