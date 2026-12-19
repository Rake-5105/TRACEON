# Dataset workspace

Review the [registry](../docs/DATASET_REGISTRY.md) and [Phase 02 protocol](../docs/PHASE_02.md). The ignored `raw/` directory holds verified source snapshots, `processed/<snapshot>/` holds local feature, label and membership files, and `private/` holds local diagnostics. Keep all row-level data out of Git and external tools. Run `.\scripts\prepare-data.ps1 -VerifyOnly` from the repository root to verify the reference snapshot.
