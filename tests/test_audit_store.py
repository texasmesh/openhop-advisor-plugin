"""Audit additions (1.0.0 readiness): storage failures (A14). A history database that cannot
be used must never stop a review, leak a path, or be followed through a symlink."""

import os
import stat


from advisor import constants as C
from advisor.store import Store

from test_service import T, cmd, fast, ok, review, runtime, wait_review, with_fake  # noqa: F401


def _problems(openhop):
    return runtime(openhop)["problems"]


def test_a_corrupt_database_disables_history_but_not_the_review(openhop):
    junk = b"this is not a sqlite database" * 50
    (openhop.data / C.DB_FILE).write_bytes(junk)

    async def t(service, fake, rep):
        assert service.store is None
        assert any("advisor.db" in p for p in _problems(openhop))
        assert all("/" not in p for p in _problems(openhop))
        result = await cmd(service, "history", {"pubkey": T})
        assert result["ok"] is False and "unavailable" in result["error"]
        for action, args in (("report", {"review_id": "r-1797030900000-abc123"}),
                             ("forget", {"pubkey": T}), ("forget_all", {})):
            assert (await cmd(service, action, args))["ok"] is False
        await review(service)
        r = await wait_review(service)
        assert r["state"] == "done" and r["report"]                 # the page still gets its answer
        assert (openhop.data / C.DB_FILE).read_bytes() == junk       # never "repaired" or wiped
    with_fake(t, openhop)


def test_a_symlinked_database_is_not_followed(openhop, tmp_path):
    target = tmp_path / "elsewhere.db"
    target.write_bytes(b"")
    os.symlink(target, openhop.data / C.DB_FILE)

    async def t(service, fake, rep):
        assert service.store is None
        assert target.read_bytes() == b""                           # nothing was written through it
        assert any("advisor.db" in p for p in _problems(openhop))
    with_fake(t, openhop)


def test_store_creates_private_files_even_with_a_loose_umask(tmp_path):
    old = os.umask(0)
    try:
        d = tmp_path / "data"
        store = Store(str(d / "a.db"))
        store.history("ab" * 32)                                     # forces the WAL files to exist
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(d / "a.db").st_mode) == 0o600
    for suffix in ("-wal", "-shm"):
        p = str(d / "a.db") + suffix
        if os.path.exists(p):
            assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_a_wider_existing_directory_and_file_are_tightened(tmp_path):
    d = tmp_path / "data"
    d.mkdir(mode=0o755)
    (d / "a.db").write_bytes(b"")
    os.chmod(d / "a.db", 0o644)
    Store(str(d / "a.db"))
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(d / "a.db").st_mode) == 0o600
