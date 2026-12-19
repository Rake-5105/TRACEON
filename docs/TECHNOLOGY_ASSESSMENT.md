# Proposed technology and dependency assessment

Phase 01 uses `uv` with `pyproject.toml` and `uv.lock` for Python, and npm with `package-lock.json` for the frontend. The lockfiles record versions and artifact integrity. The license review below uses installed package metadata and npm lock records.

| Area | Proposed choice | Assessment, risk and alternative |
|---|---|---|
| UI | React + TypeScript + Vite | Phase 01 uses a plain CSS stylesheet and a Vite development server. Tailwind is deferred. Recharts, Leaflet and Cytoscape belong with their dashboard views. |
| API | Python + FastAPI + Pydantic | Coherent typed API stack. Do not assume provider SDKs, DB drivers and CPU-bound parsers are non-blocking; isolate CPU/file work in bounded workers. Pin compatible Python/framework versions and test on Windows. |
| Persistence | PostgreSQL + SQLAlchemy + Alembic | Appropriate relational source of truth. Pick one SQLAlchemy generation/API and matching driver; validate migrations and JSONB behavior. Avoid a second database for graph/search in MVP. |
| Queue/cache | Redis + Celery | Owner-approved Phase 01 baseline. Redis supports broker and cache roles but is not the authoritative event store. Celery workers run in Linux containers, not native Windows. A diagnostic task only proves broker-to-worker execution; production event durability still requires PostgreSQL outbox/checkpoint design. |
| Content ML | scikit-learn, NumPy; pandas as needed | Strong CPU-first baselines. pandas is not required in serving if a streaming/parser approach is simpler. Share and version feature code between training and serving. |
| Structured ML | XGBoost optional | Compare with scikit-learn RandomForest/HistGradientBoosting before native runtime/build complexity. Verify Windows wheels, CPU/GPU variants, license and artifact compatibility. One tree library is enough for initial research. |
| Deep NLP | PyTorch + Transformers + DistilBERT optional | High RAM/disk/model-size and cold-start cost; Windows CUDA/PyTorch/driver versions are coupled. Defer until shallow baselines and benchmarks justify it. CPU remains supported. ONNX Runtime is an inference alternative only after conversion fidelity and support are measured. No hosted inference by default. |
| Explainability | Native linear contributions first; SHAP optional | SHAP adds dependency and potentially substantial latency; benchmark model compatibility and explanations before adoption. Keep deterministic findings distinct. |
| Email/HTML | Python `email`; BeautifulSoup optional | Built-in parser is first choice for MIME/header inspection. HTML extraction is separate from safe display; parser is not an HTML sanitizer. |
| DNS/authentication | dnspython; dkimpy optional | DNS is attacker-influenced and lookups can disclose investigation; bound and cache. DKIM validation needs correct raw bytes/key lookup/trust semantics. A DKIM library alone does not implement SPF, DMARC and ARC; use maintained evaluators or explicit scoped rules. |
| Geo/RDAP/TI | GeoLite2, RDAP and optional feeds | GeoLite2 requires account/license and has accuracy/coverage limits. Terms and attribution govern local database update/redistribution. RDAP, CT and TI require caching, timeouts, rate limits and privacy review. Indicator lookups can disclose interest. |
| Attachments | YARA, ClamAV, PyMuPDF, Tesseract, OpenCV | Native binaries, signatures/model files, platform setup and licenses increase complexity. Use constrained workers; none makes attachment execution safe. A focused QR decoder may be lighter than OpenCV. Add each only in its milestone. |
| Similarity | NetworkX, RapidFuzz | NetworkX fits small research graphs, not a scale graph service. Choose one similarity technique (RapidFuzz, MinHash, SimHash) based on evaluation rather than installing all. |
| Operations | Docker Desktop/Compose; pytest, Ruff, mypy | Docker/WSL2 consumes memory; required for the approved Linux worker and local PostgreSQL/Redis. Use mypy as the single type checker. CI is later. |
| Experiment tracking | MLflow only if justified | Adds service/artifact operations. Start with reproducible config and machine-readable result manifests; add MLflow if multi-run/user tracking needs justify it. |

## Phase 01 verified selection

The owner-approved local stack is implemented with Python 3.12.10, FastAPI, SQLAlchemy/Alembic, psycopg, Redis/Celery, React/TypeScript/Vite, Docker Desktop and Compose. The precise installed versions and lockfiles are in `ENVIRONMENT_SETUP.md`, `backend/uv.lock` and `frontend/package-lock.json`. `uv` and npm are the only selected dependency workflows. Compose workers run on Linux containers. The initial database migration is an infrastructure-only baseline.

The Windows project and Docker frontend now run [Node.js 26.15.0 LTS](https://nodejs.org/en/blog/release/v26.15.0/) with npm 11.21.3. This release satisfies the [Vite requirements](https://vite.dev/guide/) and every declared Node engine range in the 186 dependency records. Strict clean installs passed on both platforms. The Windows project runtime is isolated from the system default of Node 25.9.0.

The 2026-12-16 review found npm registry URLs, integrity values and license metadata for all 186 dependency records. Their declared licenses were MIT (139), Apache-2.0 (15), MPL-2.0 (12), ISC (10), BSD-2-Clause (5), BlueOak-1.0.0 (2), BSD-3-Clause (2) and CC-BY-4.0 (1). Both npm install audits reported zero findings.

All 51 external Python packages in `uv.lock` came from PyPI. All 201 recorded artifacts had SHA-256 hashes. The installed metadata review included LGPL-3.0-only for psycopg and psycopg-binary and MPL-2.0 for certifi and pathspec. Before redistribution, review notices, attribution and applicable source obligations, including bundled binaries. A separate Python vulnerability scan remains open.

## MVP deferrals

Do not install PyTorch/Transformers, SHAP, OpenCV, OCR/PDF stacks, ClamAV, YARA, MLflow, Leaflet, Cytoscape or every TI SDK in Phase 01. These belong to later milestones. Celery and Redis were installed in Phase 01 as explicitly approved infrastructure; their diagnostic task is not production event durability. A focused EML/content baseline may need only the API/data foundation and scikit-learn. Avoid XGBoost if a scikit-learn baseline answers the research question.

## Licensing and provenance gate

Before adding a package, record SPDX/license, version, source, transitive license scan, notice/attribution obligations, commercial/redistribution implications, maintenance/security status and platform install method. Phase 01 recorded exact versions and lockfile provenance but did not perform a complete legal/license or Python vulnerability audit. Check model and tokenizer licenses separately from Python code. Check YARA rules, AV signature distribution, GeoLite2 and threat feed terms separately from scanner package licenses. Dataset rights are separate from preprocessing code. A research/non-commercial restriction may conflict with product goals; do not redistribute restricted corpora or derived artifacts without review.

## Windows and hardware gate

Prove a clean Windows 11 setup without CUDA first. Match CUDA toolkit, PyTorch build, NVIDIA driver and GPU memory if GPU is used. Avoid concurrent transformer training, Docker services and OCR on 24 GB RAM; use bounded workers, lazy model loading, message-size caps and measured memory ceilings. Use WSL2/Docker for components with material Linux constraints, not as an unexamined dependency for the whole product.
