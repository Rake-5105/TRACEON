# Local infrastructure

`compose.yaml` defines the local PostgreSQL, Redis, API, Linux Celery worker and Vite frontend services. PostgreSQL 18 uses the image's `/var/lib/postgresql` volume root. Local service ports bind to loopback; see `docs/ENVIRONMENT_SETUP.md`.
