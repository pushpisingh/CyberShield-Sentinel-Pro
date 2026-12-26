"""Rotating local logging configuration (zero external shipping)."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

from cybershield.core.config import AppConfig


def setup_logging(cfg: Optional[AppConfig] = None, name: str = "cybershield", log_file: Optional[Path] = None) -> logging.Logger:
    """Configure rotating file + stderr logging for CyberShield Sentinel Pro."""
    logger = logging.getLogger(name)
    level_name = (cfg.log_level if cfg else "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logger.setLevel(level)

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        fmt="%(asctime)sZ | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    if cfg is not None or log_file is not None:
        target = log_file or (cfg.logs_path / f"{name}.log")  # type: ignore[union-attr]
        target.parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            str(target),
            maxBytes=cfg.log_max_bytes if cfg else 5 * 1024 * 1024,
            backupCount=cfg.log_backup_count if cfg else 5,
            encoding="utf-8",
        )
        fh.setFormatter(formatter)
        fh.setLevel(level)
        logger.addHandler(fh)

    sh = logging.StreamHandler()
    sh.setFormatter(formatter)
    sh.setLevel(logging.WARNING)
    logger.addHandler(sh)
    logger.propagate = False
    return logger
