"""Demo klasörleri üretir / builds demo folders.

Kullanım / usage:
    python3 examples/make_demo.py /tmp/ak-demo
    ajan-kalkani /tmp/ak-demo/kotu-proje --home /tmp/ak-demo/kotu-home
    ajan-kalkani /tmp/ak-demo/iyi-proje  --home /tmp/ak-demo/iyi-home

İçerideki anahtarlar sahtedir. The keys inside are fake.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import fixtures  # noqa: E402

out = Path(sys.argv[1] if len(sys.argv) > 1 else "ak-demo").resolve()
fixtures.build_bad_project(out / "kotu-proje")
fixtures.build_bad_home(out / "kotu-home")
fixtures.build_good_project(out / "iyi-proje")
fixtures.build_good_home(out / "iyi-home")
print(f"Demo hazır / demo ready: {out}")
