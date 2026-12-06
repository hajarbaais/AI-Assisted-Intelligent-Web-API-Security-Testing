import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="warden-test-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_tmp / 'test.db').as_posix()}"
os.environ["WARDEN_DATA_DIR"] = str(_tmp / "data")
os.environ["WARDEN_EAGER"] = "1"
os.environ.pop("WARDEN_PROXY_URL", None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402


def now():
    return datetime.now(timezone.utc)


def lab_scope(**over) -> dict:
    s = {
        "engagement": "ShopAI-test",
        "valid_from": (now() - timedelta(days=1)).isoformat(),
        "valid_until": (now() + timedelta(days=1)).isoformat(),
        "time_windows": [],
        "in_scope": {"domains": ["shopai.lab", "*.api.shopai.lab", "localhost:3000"],
                     "ips": ["192.168.56.0/24"], "paths_excluded": ["/admin/backup", "/payment/live"]},
        "out_of_scope": ["mail.shopai.lab", "192.168.56.1"],
        "allowed_tests": ["recon", "web_vulns"], "forbidden_tests": ["dos"],
        "intensity": "intrusive", "rate_limit_rps": 1000, "accounts": [],
        "contacts": {"emergency": "Lab owner, +212 600 000 000"}, "data_retention_days": 30,
    }
    s.update(over)
    return s


@pytest.fixture
def scope():
    return lab_scope()
