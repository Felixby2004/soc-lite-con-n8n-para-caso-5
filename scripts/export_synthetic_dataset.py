from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "streamlit_engine"))

from experiment import dataset_csv  # noqa: E402

if __name__ == "__main__":
    (root / "data" / "synthetic-auth-v2.csv").write_bytes(dataset_csv().encode("utf-8"))
