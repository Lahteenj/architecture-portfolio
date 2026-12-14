import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def inv(tmp_path, monkeypatch):
    monkeypatch.setattr("tessera.inventory.CACHE_FILE", tmp_path / "ip.json")
    from tessera.inventory import Inventory
    i = Inventory()
    i.apply(json.loads((FIX / "containers.json").read_text()), json.loads((FIX / "networks.json").read_text()))
    return i


@pytest.fixture
def rules():
    from tessera import model
    return model.load_rules((Path(__file__).parent.parent / "src/tessera/defaults/tags.yaml").read_text())


@pytest.fixture
def policy():
    from tessera import model
    return model.load_policy((Path(__file__).parent.parent / "src/tessera/defaults/policy.yaml").read_text())
