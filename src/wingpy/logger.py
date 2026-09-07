"""
Backward compatibility shim for `wingpy.logging`.

Deprecated: use `wingpy.logging` instead.
It will be removed in release 1.9.0.
"""

from wingpy.logging import (  # noqa: F401
    log_exception,
    log_to_file,
    log_to_splunk_file,
    logger,
)

logger.warning(
    "This module is deprecated. Use `wingpy.logging` instead. It will be removed in release 1.9.0."
)
