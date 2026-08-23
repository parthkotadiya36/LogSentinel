"""
Unit tests for LogSentinel Collector module.
Verifies fallback priority, path sanitization, source_type metadata,
and line reading/streaming functionality.
"""

import pytest
from pathlib import Path
from collector import LogCollector, SOURCE_TYPE_SAMPLE, SOURCE_TYPE_CUSTOM, SOURCE_TYPE_SYSTEM
from config import DEFAULT_SAMPLE_LOG, SAMPLE_LOG_DIR


def test_collector_sample_fallback(tmp_path):
    """Test that collector falls back gracefully when given a non-existent path."""
    collector = LogCollector(target_path=str(tmp_path / "non_existent.log"))
    source_info = collector.get_source_info()

    assert source_info["exists"] is True
    assert source_info["is_fallback"] is True
    assert source_info["source_type"] == SOURCE_TYPE_SAMPLE
    assert Path(source_info["path"]) == DEFAULT_SAMPLE_LOG


def test_collector_explicit_sample_file():
    """Test reading an explicit sample file from SAMPLE_LOG_DIR."""
    sample_file = SAMPLE_LOG_DIR / "auth_bruteforce.log"
    collector = LogCollector(target_path=str(sample_file))
    lines = collector.read_lines()

    assert len(lines) > 0
    assert "Failed password for root" in lines[0]
    assert collector.is_fallback is False
    assert collector.source_type == SOURCE_TYPE_SAMPLE


def test_collector_custom_file(tmp_path):
    """Test reading a custom user log file outside SAMPLE_LOG_DIR."""
    custom_log = tmp_path / "custom_auth.log"
    custom_log.write_text("Aug 23 10:00:00 server sshd[100]: Accepted password for test from 10.0.0.1 port 22\n")

    collector = LogCollector(target_path=str(custom_log))
    source_info = collector.get_source_info()

    assert source_info["exists"] is True
    assert source_info["is_fallback"] is False
    assert source_info["source_type"] == SOURCE_TYPE_CUSTOM
    lines = collector.read_lines()
    assert len(lines) == 1
    assert "Accepted password for test" in lines[0]


def test_collector_stream_lines(tmp_path):
    """Test streaming lines generator functionality."""
    log_file = tmp_path / "stream_test.log"
    log_file.write_text("Line 1\n# Comment line\n\nLine 2\n")

    collector = LogCollector(target_path=str(log_file))
    streamed = list(collector.stream_lines())

    assert len(streamed) == 2
    assert streamed[0] == "Line 1"
    assert streamed[1] == "Line 2"


def test_collector_null_byte_sanitization(tmp_path):
    """Test that null-byte injected path strings fall back gracefully."""
    bad_path = str(tmp_path / "invalid\x00path.log")
    collector = LogCollector(target_path=bad_path)

    assert collector.is_fallback is True
    assert collector.source_type == SOURCE_TYPE_SAMPLE
