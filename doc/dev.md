
## Install dev dependencies

    pip install -e .[dev]


## Update requirements.txt and requirements-build.txt

    uv pip compile --universal --python-version 3.11 --generate-hashes --output-file requirements.txt requirements.in
    uv pip compile --universal --python-version 3.11 --generate-hashes --output-file requirements-build.txt requirements-build.in


## Run One Test

    pytest -v -s tests/basicswap/test_xmr.py::Test::test_02_leader_recover_a_lock_tx
