import os
import sqlite3
from datetime import datetime
from typing import Optional
import pandas as pd

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "database", "investigations.db")


def get_connection() -> sqlite3.Connection:
    """Opens a connection to the SQLite database."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    return sqlite3.connect(DB_PATH)


def init_db() -> None:
    """Creates the investigations table if it does not already exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                investigation_date TEXT NOT NULL,
                abuse_confidence_score INTEGER,
                vt_malicious INTEGER,
                vt_suspicious INTEGER,
                vt_harmless INTEGER,
                risk_score INTEGER,
                risk_classification TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_investigation(
    ip_address: str,
    abuse_score: Optional[int],
    vt_malicious: Optional[int],
    vt_suspicious: Optional[int],
    vt_harmless: Optional[int],
    risk_score: Optional[int],
    risk_classification: str,
) -> None:
    """Inserts a completed IP investigation record into SQLite."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO investigations (
                ip_address,
                investigation_date,
                abuse_confidence_score,
                vt_malicious,
                vt_suspicious,
                vt_harmless,
                risk_score,
                risk_classification
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip_address,
                timestamp,
                abuse_score,
                vt_malicious,
                vt_suspicious,
                vt_harmless,
                risk_score,
                risk_classification,
            ),
        )
        conn.commit()


def fetch_history() -> pd.DataFrame:
    """Returns all saved investigations as a Pandas DataFrame (newest first)."""
    with get_connection() as conn:
        query = """
            SELECT
                id,
                ip_address,
                investigation_date,
                abuse_confidence_score,
                vt_malicious,
                vt_suspicious,
                vt_harmless,
                risk_score,
                risk_classification
            FROM investigations
            ORDER BY id DESC
        """
        return pd.read_sql_query(query, conn)


def clear_history() -> None:
    """Deletes all records from the investigations table."""
    with get_connection() as conn:
        conn.execute("DELETE FROM investigations")
        conn.commit()
