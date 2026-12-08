"""Estado del estudio por etapa y estrato."""
from __future__ import annotations

from .db import connect


def run(study: str) -> None:
    con = connect()
    print(con.execute("""
        SELECT c.stratum, s.n_est, s.n_target,
               count(*) AS drawn,
               count(*) FILTER (WHERE e.eligible) AS eligible,
               count(d.sha256) FILTER (WHERE d.ok) AS downloaded,
               count(x.sha256) FILTER (WHERE x.error IS NULL) AS extracted,
               count(j.sha256) AS judged_p1
        FROM candidates c
        JOIN strata s USING (study, stratum)
        LEFT JOIN eligibility e USING (study, sha256)
        LEFT JOIN downloads d ON d.sha256 = c.sha256
        LEFT JOIN extracts x ON x.sha256 = c.sha256
        LEFT JOIN judgments j ON j.study = c.study AND j.sha256 = c.sha256 AND j.pass = 1 AND j.judge = 'opus'
        WHERE c.study = ?
        GROUP BY ALL ORDER BY s.n_est DESC""", [study]).fetchdf().to_string(index=False))
    con.close()
