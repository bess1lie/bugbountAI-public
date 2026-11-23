from __future__ import annotations


from framework.core.db import Database


def test_db_init(tmp_path):
    db = Database(tmp_path / "test.db")
    assert db.path.exists()


def test_save_scan_run(tmp_path):
    db = Database(tmp_path / "test.db")
    run_id = db.save_scan_run("recon", "example.com")
    assert run_id is not None
    runs = db.get_scan_runs()
    assert len(runs) == 1
    assert runs[0]["module"] == "recon"
    assert runs[0]["target"] == "example.com"


def test_upsert_host(tmp_path):
    db = Database(tmp_path / "test.db")
    run_id = db.save_scan_run("recon", "example.com")
    db.upsert_host("sub.example.com", ip="1.2.3.4", status_code=200, scan_run_id=run_id)
    hosts = db.get_hosts()
    assert len(hosts) == 1
    assert hosts[0]["domain"] == "sub.example.com"
    assert hosts[0]["ip"] == "1.2.3.4"

    db.upsert_host("sub.example.com", ip="1.2.3.4", status_code=301, scan_run_id=run_id)
    hosts = db.get_hosts()
    assert len(hosts) == 1
    assert hosts[0]["status_code"] == 301


def test_last_scan_for_target(tmp_path):
    db = Database(tmp_path / "test.db")
    assert db.get_last_scan_for_target("example.com") is None
    db.save_scan_run("recon", "example.com")
    assert db.get_last_scan_for_target("example.com") is not None
