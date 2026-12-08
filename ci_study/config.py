"""Configuracion: claves, rutas y parametros del estudio."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

DATA = ROOT / "data"
SAMPLES = DATA / "samples"
DB_PATH = DATA / "study.duckdb"
REPORTS = ROOT / "reports"

SEED = 20261207


def vt_key() -> str:
    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        raise SystemExit("Falta VT_API_KEY en .env (ver .env.example).")
    return key


def anthropic_key() -> str:
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not key:
        raise SystemExit("Falta ANTHROPIC_API_KEY en .env (ver .env.example).")
    return key
