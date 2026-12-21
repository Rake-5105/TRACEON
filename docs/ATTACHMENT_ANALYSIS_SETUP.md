# TRACEON Phase 11 local setup

Use PowerShell 7 from the project root. Start only the isolated scanner for local EML checks.

```powershell
.\scripts\phase06.ps1 -Action install
docker compose -f compose.yaml -f compose.phase07.yaml -f compose.phase11.yaml up -d --build --no-deps attachment-scanner
```

## Reproduce the harmless EML demo

Generate a synthetic EML using the test-only generator inside the same Linux image. The fixture contains reserved example URLs, an inline image with two QR codes, a text PDF, an encrypted PDF, an OOXML file with an inert marker, a bounded nested ZIP, and plain text.

```powershell
New-Item -ItemType Directory -Force -Path .cache | Out-Null
$env:PHASE11_TEST_CONTAINER = docker compose -f compose.yaml -f compose.phase07.yaml -f compose.phase11.yaml ps -q attachment-scanner
$generator = @"
import os, subprocess
from pathlib import Path
source = Path("backend/tests/phase11_fixture.py").read_bytes()
child = subprocess.run(["docker", "exec", "-i", os.environ["PHASE11_TEST_CONTAINER"],
                       "python", "-B", "-", "full"], input=source, stdout=subprocess.PIPE, check=True)
Path(".cache/phase11-full.eml").write_bytes(child.stdout)
"@
& .\backend\phase06\.venv\Scripts\python.exe -B -c $generator
.\scripts\phase11.ps1 -Eml .cache\phase11-full.eml -Consent -Ocr
```

Inspect the derived hashes, document observations, QR classifications and normalized hosts. The fixture's Wi-Fi marker is deliberately inert. Do not use a real payment or account QR payload. Keep results from private EMLs local. The script checks a regular local file and uses binary stdin through the network-denied helper.

## Monitor an explicitly authorized test mailbox

Run `.\scripts\phase07.ps1 -Action prepare` to migrate. Start the API, frontend and monitor in separate consoles using their usual `.\scripts\phase07.ps1 -Action ...` commands. When ready to switch the monitoring worker to the Phase 11 configuration, run:

```powershell
.\scripts\phase07.ps1 -Action worker -StaticAttachments
```

Add `-Research` or `-Geo` only if you already use those independent worker profiles. Under **Monitoring controls** for the dedicated test mailbox, enable **Static attachment scan for future test mail**. Choose **OCR for raster images** only when needed. Open **Attachment & QR Analysis** from committed activity. The Windows host API has no direct connection to the Linux Unix socket, so its manual mailbox scan returns unavailable by default. Use the local EML command, or the configured Linux worker for actual analysis. The API can still read authorized worker findings from the database.

## Validate or stop

```powershell
$env:PHASE11_TEST_CONTAINER = docker compose -f compose.yaml -f compose.phase07.yaml -f compose.phase11.yaml ps -q attachment-scanner
$env:PHASE11_TEST_CHANNEL = docker inspect --format '{{range .Mounts}}{{if eq .Destination "/run/traceon-static"}}{{.Name}}{{end}}{{end}}' $env:PHASE11_TEST_CONTAINER
.\scripts\phase07.ps1 -Action tests
.\scripts\phase07.ps1 -Action integration -Research
.\scripts\phase07.ps1 -Action stop-worker -StaticAttachments
docker compose -f compose.yaml -f compose.phase07.yaml -f compose.phase11.yaml stop attachment-scanner
```

The OCR profile uses the Debian-packaged English LSTM asset. Optional extra languages and antivirus require a separate source and resource review. No language or antivirus download is performed during inspection.
