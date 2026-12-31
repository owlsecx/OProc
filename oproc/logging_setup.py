from __future__ import annotations

import logging
from pathlib import Path

LOG_NAME = "oproc_forensic.log"
logger = logging.getLogger("OProc")
logger.setLevel(logging.INFO)
logger.propagate = False
logger.addHandler(logging.NullHandler())


def open_log(folder) -> str:
    """Write the action log into the output directory; returns the reason if not."""
    try:
        handler = logging.FileHandler(str(Path(folder) / LOG_NAME), encoding="utf-8", errors="backslashreplace")
    except OSError as e:
        return e.strerror or str(e)
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s", "%Y-%m-%d %H:%M:%S"))
    logger.addHandler(handler)
    return ""

def log(msg, level="info"):
    getattr(logger, level)(msg)
