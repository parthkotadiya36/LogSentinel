"""
Tests for file upload security in LogSentinel.
Validates file extension filtering, size limit enforcement, path traversal protection,
and secure storage of user-provided log files.
"""

import io
import pytest
import dashboard.app as dashboard
from db import DatabaseManager
from dashboard.app import app
from config import UPLOAD_DIR, MAX_UPLOAD_SIZE_BYTES, ALLOWED_UPLOAD_EXTENSIONS


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(dashboard, "db", DatabaseManager(tmp_path / "test.db"))
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_allowed_extensions_config():
    assert ".log" in ALLOWED_UPLOAD_EXTENSIONS
    assert ".txt" in ALLOWED_UPLOAD_EXTENSIONS
    assert ".csv" in ALLOWED_UPLOAD_EXTENSIONS
    assert ".json" in ALLOWED_UPLOAD_EXTENSIONS
    assert ".py" not in ALLOWED_UPLOAD_EXTENSIONS
    assert ".exe" not in ALLOWED_UPLOAD_EXTENSIONS
    assert ".sh" not in ALLOWED_UPLOAD_EXTENSIONS



def test_upload_invalid_extension(client):
    data = {"file": (io.BytesIO(b"echo 'malicious script'"), "attack.sh")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    json_data = response.get_json()
    assert json_data["status"] == "error"
    assert "Unsupported file extension" in json_data["message"]


def test_upload_executable_file_extension(client):
    data = {"file": (io.BytesIO(b"import os; os.system('ls')"), "payload.py")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    json_data = response.get_json()
    assert json_data["status"] == "error"


def test_upload_empty_file(client):
    data = {"file": (io.BytesIO(b""), "empty.log")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    json_data = response.get_json()
    assert json_data["status"] == "error"
    assert "empty" in json_data["message"].lower()


def test_upload_oversized_file(client):
    # Exceed 5MB limit
    oversized_data = b"A" * (MAX_UPLOAD_SIZE_BYTES + 1024)
    data = {"file": (io.BytesIO(oversized_data), "huge_log.log")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code in (400, 413)


def test_upload_path_traversal_sanitization(client):
    before = set(UPLOAD_DIR.glob("*_traversal.log"))
    data = {"file": (io.BytesIO(b"May 12 10:00:00 server sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"), "../../traversal.log")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["status"] == "success"

    # The sanitized label is metadata only. No upload file should survive.
    assert json_data["metrics"]["log_source"] == "traversal.log"
    assert set(UPLOAD_DIR.glob("*_traversal.log")) == before


def test_upload_valid_log_analysis(client):
    log_content = (
        "May 12 10:00:00 server sshd[100]: Failed password for invalid user admin from 192.168.1.100 port 4000 ssh2\n"
        "May 12 10:01:00 server sshd[101]: Failed password for invalid user admin from 192.168.1.100 port 4001 ssh2\n"
        "May 12 10:02:00 server sshd[102]: Accepted password for admin from 192.168.1.100 port 4002 ssh2\n"
    )
    data = {"file": (io.BytesIO(log_content.encode("utf-8")), "custom_audit.log")}
    response = client.post("/api/analyze-upload", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["status"] == "success"
    assert json_data["metrics"]["lines"] == 3
    assert json_data["metrics"]["events"] == 3
    assert json_data["metrics"]["source_type"] == "CUSTOM_FILE"
