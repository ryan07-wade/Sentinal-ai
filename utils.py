"""
utils.py - Shared helpers for SENTINEL AI.

Provides logging, safe CSV loading, and joblib wrappers so the rest of the
project does not repeat error-handling logic.
"""

import logging
import sys
from pathlib import Path

import joblib
import pandas as pd


def setup_logging(level=logging.INFO):
    """
    Configure a simple logger.
    Beginner: Think of this as a diary that records what the program is doing.
    """
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    return logging.getLogger("sentinel")


def safe_read_csv(path, **kwargs):
    """
    Read a CSV file with friendly error messages.
    Beginner: We wrap pandas read_csv so the app doesn't crash with a scary
    traceback if the file is missing or empty.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found at: {path.resolve()}")
    try:
        df = pd.read_csv(path, **kwargs)
    except pd.errors.EmptyDataError:
        raise ValueError(f"The file at {path} is empty.")
    except Exception as exc:
        raise RuntimeError(f"Failed to read CSV at {path}: {exc}")
    return df


def save_artifact(obj, path):
    """
    Save any Python object (model, encoder, list) to disk using joblib.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(obj, path)


def load_artifact(path):
    """
    Load a previously saved artifact.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Artifact not found: {path.resolve()}")
    return joblib.load(path)