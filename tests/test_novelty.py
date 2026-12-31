"""Run isolation, anomaly ranking, bounded ingestion and transactional behavior."""
from io import BytesIO

import pytest

import dashboard.app as dashboard
from db import DatabaseManager
from novelty import demo_reference, score


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(dashboard, "db", DatabaseManager(tmp_path / "test.db"))
    with dashboard.app.test_client() as client:
        yield client


def sample(client, key):
    response = client.post("/api/scan", json={"sample": key})
    assert response.status_code == 200
    return response.json["metrics"]["run_id"]


def test_reference_and_empty_states():
    reference = demo_reference()
    assert score(reference, reference, "demo")["unusual"] == 0
    assert score([], reference, "demo")["state"] == "no_events"
    assert score(reference, [], "empty")["state"] == "invalid_baseline"


def test_custom_baseline_and_run_isolation(client):
    review = sample(client, "mixed")
    normal = sample(client, "normal")
    assert client.get("/api/stats").json["data"]["active_run_id"] == normal
    assert client.get("/api/alerts").json["count"] == 0
    assert {e["run_id"] for e in client.get("/api/events").json["events"]} == {normal}
    assert [r["run_id"] for r in client.get("/api/runs").json["runs"]] == [normal, review]
    url = "/api/stats?run_id=" + review + "&baseline_run_id="
    model = client.get(url + normal).json["data"]["ml"]
    assert model["baseline_name"] == "auth_normal.log"
    assert model["baseline_windows"] == 3
    assert model["unusual"] > 0
    assert model["top"][0]["distance"] >= model["threshold"]
    assert "raw_line" not in str(model)
    for bad in (review, "missing"):
        assert client.get(url + bad).json["data"]["ml"]["state"] == "invalid_baseline"


@pytest.mark.parametrize("name", ["mixed", "bruteforce", "spray", "sudo", "normal"])
def test_drill_down_matches_every_ranked_window(client, name):
    run = sample(client, name)
    model = client.get("/api/stats").json["data"]["ml"]
    assert model["top"]
    for row in model["top"]:
        params = {"run_id": run, "window_start": row["start"],
                  "window_host": row["host"], "window_source": row["source"]}
        assert client.get("/api/events", query_string=params).json["count"] == row["events"]


def test_window_validation_and_pagination(client):
    sample(client, "mixed")
    assert client.get("/api/events?window_host=x").status_code == 400
    events = client.get("/api/events?limit=2").json["events"]
    assert client.get("/api/events?offset=1&limit=1").json["events"] == events[1:]


def test_error_rolls_back_events_and_alerts(client, monkeypatch):
    def reject(*args, **kwargs):
        raise RuntimeError("sensitive details")

    monkeypatch.setattr(DatabaseManager, "record_metrics", reject)
    response = client.post("/api/scan", json={"sample": "mixed"})
    assert response.status_code == 500
    assert b"sensitive details" not in response.data
    assert client.get("/api/events").json["count"] == 0
    assert client.get("/api/alerts").json["count"] == 0


def test_reject_unregistered_files_and_invalid_requests(client):
    for payload in [{"log_file": "README.md"}, {"sample": "missing"},
                    {"public_dataset": "unknown.log"}, {"sample": []}, []]:
        assert client.post("/api/scan", json=payload).status_code == 400
    assert client.post("/api/reset", headers={"Origin": "https://other.example"}).status_code == 403
    assert client.get("/api/stats").headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("content,code", [(b"x" * 8193, 413), (b"\n" * 50001 + b"x", 413),
                                          (b"x\0x", 400), (b"\xff", 400)])
def test_reject_malformed_uploads(client, content, code):
    assert client.post("/api/analyze-upload", data={"file": (BytesIO(content), "x.log")}).status_code == code


def test_mixed_timestamps_normalize_to_one_window(client):
    content = (
        b"2026-05-10T11:01:01+01:00 host sshd[1]: Accepted password for a from 192.0.2.1 port 22 ssh2\n"
        b"2026-05-10T10:01:02 host sshd[2]: Accepted password for a from 192.0.2.1 port 22 ssh2\n"
    )
    response = client.post("/api/analyze-upload", data={"file": (BytesIO(content), "x.log")})
    assert response.json["metrics"]["events"] == 2
    assert client.get("/api/stats").json["data"]["ml"]["windows"] == 1
