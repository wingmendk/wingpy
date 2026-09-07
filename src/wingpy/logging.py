# SPDX-License-Identifier: GPL-3.0-or-later
#
# Copyright (C) 2025 Wingmen Solutions ApS
# This file is part of wingpy, distributed under the terms of the GNU GPLv3.
# See the LICENSE, NOTICE, and AUTHORS files for more information.

import json
import sys as _sys
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, TextIO

from loguru._logger import Core as _Core
from loguru._logger import Logger as _Logger

logger = _Logger(
    core=_Core(),
    exception=None,
    depth=0,
    record=False,
    lazy=False,
    colors=False,
    raw=False,
    capture=True,
    patchers=[],
    extra={},
)
logger.add(_sys.stderr, level="WARNING")


def _serialize_splunk_record(record: dict[str, Any]) -> str:
    """
    Serialize a loguru record as Splunk-friendly NDJSON.

    Parameters
    ----------
    record
        Loguru record data for a single log event.

    Returns
    -------
    str
        The serialized JSON object without a trailing newline.

    Raises
    ------
    TypeError
        If the record contains data which cannot be JSON encoded.
    """
    payload: dict[str, Any] = {
        "timestamp": _format_splunk_timestamp(record["time"]),
        "level": record["level"].name,
        "message": record["message"],
    }

    payload.update(record["extra"])

    if record["exception"] is not None:
        payload["exception"] = str(record["exception"])

    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _format_splunk_timestamp(timestamp: datetime) -> str:
    """
    Format timestamps using ISO 8601 with millisecond precision.

    Parameters
    ----------
    timestamp
        The timestamp from the loguru record.

    Returns
    -------
    str
        An ISO 8601 timestamp including timezone offset.

    Raises
    ------
    ValueError
        If the timestamp does not include timezone information.
    """
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Splunk logging requires timezone-aware timestamps.")

    return timestamp.isoformat(timespec="milliseconds")


class SplunkNdjsonSink:
    """
    Write loguru messages as line-delimited JSON for Splunk ingestion.

    Parameters
    ----------
    filename
        The file that receives NDJSON log lines.
    """

    def __init__(self, filename: str) -> None:
        self.filename: str = filename
        """Destination file path for the log sink."""

        self.file: TextIO = Path(filename).open(mode="a", encoding="utf-8")
        """Open file handle used for appending NDJSON events."""

    def __call__(self, message: Any) -> None:
        """
        Write a single message to the NDJSON file sink.

        Parameters
        ----------
        message
            The loguru message wrapper containing the record payload.

        Raises
        ------
        OSError
            If the log line cannot be written to disk.
        """
        self.file.write(_serialize_splunk_record(message.record))
        self.file.write("\n")
        self.file.flush()

    def stop(self) -> None:
        """
        Close the underlying file handle.

        Raises
        ------
        OSError
            If the file cannot be closed cleanly.
        """
        self.file.close()


def set_logging_level(
    level: str, sink: Any = _sys.stderr, *, replace: bool = True
) -> int:
    """
    Configure a sink at the requested level.

    Parameters
    ----------
    level
        The log level to enable for the configured sink.
    sink
        The loguru sink to attach.
    replace
        Remove existing sinks before attaching the new sink.

    Returns
    -------
    int
        The loguru sink id for the configured sink.

    Raises
    ------
    ValueError
        If loguru rejects the provided sink or level.
    """
    if replace:
        logger.remove()

    return logger.add(sink, level=level)


def log_to_file(level: str, filename: str, *, replace: bool = True) -> int:
    """
    Log plain-text events to a file.

    Parameters
    ----------
    level
        The log level to enable for the configured file sink.
    filename
        The destination log file.
    replace
        Remove existing sinks before attaching the file sink.

    Returns
    -------
    int
        The loguru sink id for the configured file sink.

    Raises
    ------
    OSError
        If the file cannot be opened for appending.
    ValueError
        If loguru rejects the provided sink or level.
    """
    sink = Path(filename).open(mode="a", encoding="utf-8")
    return set_logging_level(level, sink=sink, replace=replace)


def log_to_splunk_file(level: str, filename: str, *, replace: bool = True) -> int:
    """
    Log events as Splunk-compatible NDJSON.

    The emitted JSON places the timestamp field first so Splunk can extract
    it predictably using a small lookahead window.

    Parameters
    ----------
    level
        The log level to enable for the configured file sink.
    filename
        The destination NDJSON log file.
    replace
        Remove existing sinks before attaching the NDJSON sink.

    Returns
    -------
    int
        The loguru sink id for the configured NDJSON sink.

    Raises
    ------
    OSError
        If the file cannot be opened for appending.
    ValueError
        If loguru rejects the provided sink or level.
    """
    return set_logging_level(level, sink=SplunkNdjsonSink(filename), replace=replace)


def log_exception(
    exception: Exception,
    severity: Literal[
        "TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"
    ] = "ERROR",
) -> None:
    """
    Log the exception message using the wingpy logger.

    Parameters
    ----------
    severity : str, optional
        The severity level to log the message at. Default is 'ERROR'.
    """
    if severity.upper() not in (
        "TRACE",
        "DEBUG",
        "INFO",
        "SUCCESS",
        "WARNING",
        "ERROR",
        "CRITICAL",
    ):
        logger.error(
            f"Invalid severity level '{severity}' provided. Defaulting to 'ERROR'"
        )
        severity = "ERROR"

    logger.log(
        severity.upper(), exception.__class__.__name__ + ": " + exception.__str__()
    )
