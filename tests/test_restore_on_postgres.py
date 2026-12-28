"""After a real restore on PostgreSQL, the service must be able to carry on.

Runs in its own process, because storage connects when it is imported. Needs a
database that may be wiped, with "test" in its name, in TEST_POSTGRES_URL.
"""
import os
import subprocess
import sys

import pytest

URL = os.environ.get("TEST_POSTGRES_URL", "")

SCRIPT = """
from cryptography.fernet import Fernet
import backup_postgres as bp
from app import storage
storage.metadata.drop_all(storage._engine)
storage.init_db()
for n in range(3):
    storage.append_audit("before", {"n": n})
key = Fernet.generate_key().decode()
saved = bp.encrypt_dump(bp.dump_all_tables(), key)
storage.metadata.drop_all(storage._engine)
storage.init_db()
bp.restore_from_dump(bp.decrypt_dump(saved, key), confirm=True)
storage.append_audit("after", {"n": 3})
log = storage.get_audit_log()
assert [e["seq"] for e in log] == [1, 2, 3, 4], log
assert storage.verify_audit_chain()
"""


def test_audit_log_continues_after_a_restore():
    if not URL:
        if os.environ.get("CI"):
            pytest.fail("Set TEST_POSTGRES_URL, so that the restore test is not skipped.")
        pytest.skip("TEST_POSTGRES_URL is not set")
    assert "test" in URL.rsplit("/", 1)[-1], "This database is wiped, so its name must contain 'test'."
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT], capture_output=True, text=True,
        env={**os.environ, "CYRADUCT_DATABASE_URL": URL, "PYTHONPATH": "."},
    )
    assert result.returncode == 0, result.stderr
