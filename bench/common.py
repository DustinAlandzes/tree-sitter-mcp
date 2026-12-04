from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
RESULTS = ROOT / "results"


def load_cves():
    return yaml.safe_load((ROOT / "bench" / "cves.yaml").read_text())
