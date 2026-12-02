"""
data_engineering.py - Load and prepare network traffic data.

Steps:
1. Load raw CSV
2. Clean missing/invalid values
3. Remove identifier & leakage columns
4. Encode text labels to numbers
5. Split into training and testing sets
"""

import logging
from typing import Tuple, List

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from .utils import safe_read_csv, save_artifact, load_artifact, setup_logging

logger = setup_logging()

# Columns that identify a flow or leak future information.
# Never use these as features; they teach the model to memorize IPs, not attacks.
LEAKAGE_COLUMNS = [
    "Flow ID", "Source IP", "Source Port", "Destination IP",
    "Destination Port", "Timestamp", "SimillarHTTP"
]


def load_raw_data(path: str) -> pd.DataFrame:
    """Load a raw network traffic CSV."""
    df = safe_read_csv(path)
    logger.info(f"Loaded raw data with shape {df.shape}")
    return df


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """
    Remove missing and invalid values, then drop leakage columns.
    """
    df = df.copy()

    # Replace infinite values with NaN so dropna can catch them
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    before = len(df)
    df.dropna(inplace=True)
    after = len(df)
    logger.info(f"Dropped {before - after} rows containing missing/infinite values.")

    # Drop identifier / leakage columns if they exist in this dataset
    cols_to_drop = [c for c in LEAKAGE_COLUMNS if c in df.columns]
    if cols_to_drop:
        df.drop(columns=cols_to_drop, inplace=True)
        logger.info(f"Dropped leakage columns: {cols_to_drop}")

    return df


def encode_target(df: pd.DataFrame, target_col: str = "Label") -> Tuple[pd.DataFrame, LabelEncoder, dict]:
    """
    Convert text labels (BENIGN, DoS Hulk, ...) into integers.
    Returns the dataframe, the fitted encoder, and a human-readable mapping.
    """
    df = df.copy()
    le = LabelEncoder()
    df["target_encoded"] = le.fit_transform(df[target_col])

    mapping = dict(zip(le.classes_, le.transform(le.classes_)))
    logger.info(f"Target encoding mapping: {mapping}")
    return df, le, mapping


def split_features_target(df: pd.DataFrame, encoded_target_col: str = "target_encoded"):
    """
    Separate the input features (X) from the target label (y).
    """
    drop_cols = [encoded_target_col]
    if "Label" in df.columns:
        drop_cols.append("Label")

    X = df.drop(columns=drop_cols)
    y = df[encoded_target_col]
    return X, y


def train_test_split_data(
    X: pd.DataFrame,
    y: pd.Series,
    test_size: float = 0.2,
    random_state: int = 42,
):
    """
    Split into train/test. We try stratified sampling so attack/benign
    proportions stay similar in both sets. If a class is too small,
    we fall back to a random split.
    """
    try:
        return train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
    except ValueError as exc:
        logger.warning(f"Stratified split failed ({exc}); using random split.")
        return train_test_split(
            X, y, test_size=test_size, random_state=random_state
        )


def prepare_dataset(
    raw_path: str,
    target_col: str = "Label",
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, LabelEncoder, dict, List[str]]:
    """
    Full pipeline: load -> clean -> encode -> split.
    Returns X_train, X_test, y_train, y_test, encoder, mapping, feature_names.
    """
    df = load_raw_data(raw_path)
    df = clean_data(df)
    df, le, mapping = encode_target(df, target_col)
    X, y = split_features_target(df)
    X_train, X_test, y_train, y_test = train_test_split_data(X, y)

    feature_names = X.columns.tolist()
    logger.info(f"Prepared dataset. Features: {len(feature_names)}, Train: {len(X_train)}, Test: {len(X_test)}")

    return X_train, X_test, y_train, y_test, le, mapping, feature_names