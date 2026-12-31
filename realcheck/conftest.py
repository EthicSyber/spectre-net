import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent / "src")]


def pytest_configure(config):
    config.addinivalue_line("markers", "needs(*programs): real programs this check compares with")


def pytest_runtest_setup(item):
    for mark in item.iter_markers("needs"):
        for program in mark.args:
            if not shutil.which(program) and not os.path.exists(program):
                pytest.skip(f"{program} is not installed")


@pytest.fixture
def live():
    if sys.platform != "linux" or os.geteuid():
        pytest.skip("needs Linux and root, for network namespaces")
    from live import Live
    net = Live()
    yield net
    net.close()


@pytest.fixture
def frr(live):
    from live import Frr
    started = []

    def start(host, daemons, config):
        started.append(Frr(host, daemons, config))
        return started[-1]
    yield start
    for one in started:
        one.close()
