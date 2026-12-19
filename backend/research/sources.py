"""The only network boundary for the research pipeline."""

import hashlib
import os
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "datasets"
RAW = ROOT / "raw"
SOURCES = {
    "meajor.csv": (
        "https://zenodo.org/records/18471483/files/meajor_cleaned_preprocessed.csv?download=1",
        191121228,
        "5bf5371897ab4e4aa7ac6d8f499869e6c32e4456ed09636731e4069947b69f4f",
    ),
    "phiusiil.csv": (
        "https://archive.ics.uci.edu/static/public/967/data.csv",
        56854345,
        "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6",
    ),
    "suffixes.dat": (
        "https://raw.githubusercontent.com/publicsuffix/list/"
        "52389f110536e0a394bb64e93ed532183506f2da/public_suffix_list.dat",
        352461,
        "29b7fe2c9816743363a3661a60cac7a656cb545b5a658d95075738e5f69eb45b",
    ),
}
# The publicsuffix.org copy has two extra version comments. Same rules, same revision.
PSL_RELEASE = "be3c5efd9195a1085de3e1520363d0bce8908752a69790d561fd90a7833f78c6"


def digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(name: str, path: Path) -> str:
    _, size, expected = SOURCES[name]
    if name == "suffixes.dat" and path.stat().st_size == 352550 and digest(path) == PSL_RELEASE:
        return PSL_RELEASE
    if path.stat().st_size != size or digest(path) != expected:
        raise ValueError(f"Unexpected snapshot for {name}. Review source and hash before use.")
    return expected


def fetch() -> None:
    RAW.mkdir(exist_ok=True, parents=True)
    for name, (url, size, _) in SOURCES.items():
        path = RAW / name
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=RAW, delete=False) as tmp:
                partial = Path(tmp.name)
            try:
                with urllib.request.urlopen(url, timeout=90) as stream, partial.open("wb") as dest:
                    while chunk := stream.read(262144):
                        if dest.tell() + len(chunk) > size:
                            raise ValueError("Unexpected download size")
                        dest.write(chunk)
                verify(name, partial)
                if path.exists():
                    raise FileExistsError(name)
                os.rename(partial, path)
            finally:
                partial.unlink(missing_ok=True)
        print(name, verify(name, path))


if __name__ == "__main__":
    fetch()
