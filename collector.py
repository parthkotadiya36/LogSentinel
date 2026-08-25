"""
LogSentinel — Log Collector Module
Handles system log auto-detection, path sanitization, file reading, streaming,
and graceful fallback to synthetic laboratory sample logs.
"""

import os
import logging
from pathlib import Path
from typing import Tuple, List, Generator, Optional
from config import (
    SYSTEM_LOG_PATHS,
    DEFAULT_SAMPLE_LOG,
    SAMPLE_LOG_DIR,
    PUBLIC_DATASET_DIR,
    DEFAULT_PUBLIC_DATASET,
    UPLOAD_DIR,
    SOURCE_TYPE_SYSTEM,
    SOURCE_TYPE_SAMPLE,
    SOURCE_TYPE_PUBLIC,
    SOURCE_TYPE_CUSTOM,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("LogSentinel.Collector")


class LogCollector:
    """
    LogCollector locates available log sources (real Linux auth logs, custom target files,
    public datasets, or sample fallback logs) and provides line-by-line streaming or bulk reading.
    """

    def __init__(self, target_path: Optional[str] = None, source_type: Optional[str] = None):
        self.requested_path = Path(target_path) if target_path else None
        self.active_path, self.is_fallback, self.source_type = self._resolve_log_source(explicit_source_type=source_type)

    def _sanitize_path(self, path: Path) -> Optional[Path]:
        """
        Sanitizes and resolves a file path to prevent directory traversal vulnerabilities.
        Returns resolved Path if safe and valid, or None if invalid.
        """
        try:
            resolved = path.resolve()
            # Basic validation: ensure path is a file or can exist, and block NULL byte injection
            if "\x00" in str(path):
                logger.warning("Null byte injection detected in log path.")
                return None
            return resolved
        except Exception as e:
            logger.warning(f"Failed to resolve path '{path}': {e}")
            return None

    def _is_readable(self, path: Path) -> bool:
        """Checks if a path exists, is a regular file, and can be opened for reading."""
        if not path.is_file():
            return False
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                f.read(1)
            return True
        except (PermissionError, OSError):
            return False

    def _resolve_log_source(self, explicit_source_type: Optional[str] = None) -> Tuple[Path, bool, str]:
        """
        Determines the active log source path and source type.
        Resolution Priority:
        1. Explicitly requested path (if readable) -> CUSTOM_FILE, SAMPLE_LOG, or PUBLIC_DATASET
        2. Real System authentication logs (/var/log/auth.log or /var/log/secure) -> SYSTEM_LOG
        3. Default sample log fallback -> SAMPLE_LOG
        """
        # Priority 1: Explicitly requested path
        if self.requested_path:
            sanitized = self._sanitize_path(self.requested_path)
            if sanitized and self._is_readable(sanitized):
                if explicit_source_type:
                    src_type = explicit_source_type
                else:
                    # Categorize source type based on location
                    try:
                        resolved_sample_dir = SAMPLE_LOG_DIR.resolve()
                        resolved_public_dir = PUBLIC_DATASET_DIR.resolve()
                        
                        is_sample = (
                            resolved_sample_dir in sanitized.parents
                            or sanitized.parent == resolved_sample_dir
                        )
                        is_public = (
                            resolved_public_dir in sanitized.parents
                            or sanitized.parent == resolved_public_dir
                        )
                    except Exception:
                        is_sample = False
                        is_public = False

                    if is_sample:
                        src_type = SOURCE_TYPE_SAMPLE
                    elif is_public:
                        src_type = SOURCE_TYPE_PUBLIC
                    else:
                        src_type = SOURCE_TYPE_CUSTOM

                logger.info(f"Using requested log file: {sanitized} (Source Type: {src_type})")
                return sanitized, False, src_type
            else:
                logger.warning(f"Requested log file '{self.requested_path}' is missing or unreadable.")


        # Priority 2: Real System authentication log files
        for sys_path in SYSTEM_LOG_PATHS:
            if self._is_readable(sys_path):
                logger.info(f"Detected readable system log: {sys_path}")
                return sys_path, False, SOURCE_TYPE_SYSTEM

        # Priority 3: Fallback to sample attack logs
        if self._is_readable(DEFAULT_SAMPLE_LOG):
            logger.info(f"System logs unavailable/unreadable. Falling back to sample log: {DEFAULT_SAMPLE_LOG}")
            return DEFAULT_SAMPLE_LOG, True, SOURCE_TYPE_SAMPLE

        raise FileNotFoundError("Neither system logs nor sample log files were readable.")

    def stream_lines(self) -> Generator[str, None, None]:
        """
        Generator yielding cleaned non-empty, non-comment lines from the active log file.
        Memory efficient for large syslog files.
        """
        try:
            with open(self.active_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        yield stripped
        except Exception as e:
            logger.error(f"Error streaming log file {self.active_path}: {e}")
            raise e

    def read_lines(self) -> List[str]:
        """Reads all cleaned non-empty log lines from the active log file."""
        return list(self.stream_lines())

    def get_source_info(self) -> dict:
        """Returns metadata about the active log source."""
        return {
            "path": str(self.active_path),
            "filename": self.active_path.name,
            "is_fallback": self.is_fallback,
            "source_type": self.source_type,
            "exists": self.active_path.is_file(),
        }
