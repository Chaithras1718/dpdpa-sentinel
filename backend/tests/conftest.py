import pytest
from fastapi.testclient import TestClient

from sentinel.app import create_app
from sentinel.config import Settings, load_config
from sentinel.engine import EVALUATORS, Engine
from sentinel.pipeline import Pipeline
from sentinel.store import Store


@pytest.fixture()
def cfg():
    return load_config(known_kinds=set(EVALUATORS))


@pytest.fixture()
def pipeline(cfg):
    store = Store(":memory:")
    yield Pipeline(cfg, store, "test-key")
    store.close()


@pytest.fixture()
def client(tmp_path):
    settings = Settings(db_path=str(tmp_path / "t.db"), api_keys=("secret",), demo=True, pseudonym_key="k",
                        model_path=str(tmp_path / "m.json"))
    with TestClient(create_app(settings), headers={"X-API-Key": "secret"}) as c:
        yield c
