from __future__ import annotations

from dataclasses import replace

import pytest

from beeflag.config import load_settings
from beeflag.store import Store


@pytest.fixture
def settings(tmp_path):
    return replace(load_settings(), data_dir=tmp_path, ssh_host="127.0.0.1",
                   http_host="127.0.0.1", sensor_name="test-sensor",
                   troll=False, tarpit_port=0)


@pytest.fixture
def store(settings):
    s = Store(settings.db_path)
    yield s
    s.close()
