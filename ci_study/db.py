"""Esquema DuckDB. Cada etapa escribe su tabla y es idempotente por sha256."""
from __future__ import annotations

import duckdb

from .config import DATA, DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS strata (
    study TEXT, stratum TEXT, query TEXT, n_est BIGINT, n_target INTEGER,
    PRIMARY KEY (study, stratum)
);
CREATE TABLE IF NOT EXISTS week_counts (
    study TEXT, stratum TEXT, week_start DATE, n_est BIGINT,
    PRIMARY KEY (study, stratum, week_start)
);
CREATE TABLE IF NOT EXISTS candidates (
    study TEXT, sha256 TEXT, stratum TEXT, day DATE, search_order TEXT,
    picked_at TIMESTAMP DEFAULT current_timestamp,
    PRIMARY KEY (study, sha256)
);
CREATE TABLE IF NOT EXISTS files (
    sha256 TEXT PRIMARY KEY,
    type_tag TEXT, type_description TEXT, magic TEXT, size BIGINT,
    first_submission_date TIMESTAMP, last_analysis_date TIMESTAMP,
    av_malicious INTEGER, av_suspicious INTEGER, av_undetected INTEGER,
    av_harmless INTEGER, engines_analyzed INTEGER,
    ci_verdict TEXT, ci_analysis TEXT,
    times_submitted INTEGER, unique_sources INTEGER,
    signed BOOLEAN, signer TEXT, trusted_verdict TEXT,
    gti_verdict TEXT, gti_score INTEGER,
    names JSON, tags JSON, sandbox_verdicts JSON, yara JSON, sigma JSON, ids JSON,
    attrs JSON,
    collected_at TIMESTAMP DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS eligibility (
    study TEXT, sha256 TEXT, eligible BOOLEAN, reason TEXT,
    PRIMARY KEY (study, sha256)
);
CREATE TABLE IF NOT EXISTS downloads (
    sha256 TEXT PRIMARY KEY, path TEXT, size BIGINT, ok BOOLEAN, error TEXT,
    done_at TIMESTAMP DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS behaviour (
    sha256 TEXT PRIMARY KEY, summary JSON, done_at TIMESTAMP DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS extracts (
    sha256 TEXT PRIMARY KEY, path TEXT, kind TEXT, truncated BOOLEAN,
    chars INTEGER, features JSON, error TEXT,
    done_at TIMESTAMP DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS judgments (
    study TEXT, sha256 TEXT, pass INTEGER, judge TEXT,
    label TEXT, confidence DOUBLE, category TEXT, secondary TEXT,
    summary TEXT, evidence JSON, raw JSON,
    done_at TIMESTAMP DEFAULT current_timestamp,
    PRIMARY KEY (study, sha256, pass, judge)
);
"""


def connect() -> duckdb.DuckDBPyConnection:
    DATA.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(DB_PATH))
    con.execute(SCHEMA)
    return con
