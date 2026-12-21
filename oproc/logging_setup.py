from __future__ import annotations

import logging
from pathlib import Path

LOG_FILE = Path("oproc_forensic.log")

logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("OProc")

def log(msg, level="info"):
    getattr(logger, level)(msg)
