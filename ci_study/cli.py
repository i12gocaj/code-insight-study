"""CLI: uv run python -m ci_study.cli <etapa> [opciones]."""
from __future__ import annotations

import argparse

from .studies import STRATA, STUDIES


def main() -> None:
    p = argparse.ArgumentParser(prog="ci_study")
    p.add_argument("--study", default="fp", choices=sorted(STUDIES) + ["gold", "val"])
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("fase0")

    s = sub.add_parser("sample", help="muestreo estratificado + recogida de metadatos")
    s.add_argument("--per-stratum", type=int, default=100)
    s.add_argument("--strata", nargs="*", default=list(STRATA))

    d = sub.add_parser("download")
    d.add_argument("--limit", type=int)

    e = sub.add_parser("extract")
    e.add_argument("--limit", type=int)
    e.add_argument("--force", action="store_true")

    j = sub.add_parser("judge-prepare")
    j.add_argument("--pass", dest="pass_", type=int, choices=[1, 2, 3, 4], required=True)
    j.add_argument("--judge", default="opus")
    j.add_argument("--batch-size", type=int, default=10)
    j.add_argument("--subset", type=float, default=1.0,
                   help="fraccion de muestras (para el segundo juez)")

    m = sub.add_parser("judge-merge")
    m.add_argument("--pass", dest="pass_", type=int, choices=[1, 2, 3, 4], required=True)
    m.add_argument("--judge", default="opus")

    g = sub.add_parser("gold-sample")
    g.add_argument("--per-arm", type=int, default=30)
    g.add_argument("--strata", nargs="*")
    sub.add_parser("gold-combine")
    sub.add_parser("rescan-request")
    sub.add_parser("rescan-collect")
    sub.add_parser("status")
    sub.add_parser("analyze")
    sub.add_parser("report")
    sub.add_parser("gold-metrics")
    sub.add_parser("synthesis", help="simulacion de correcciones y titular unificado")
    v = sub.add_parser("validate", help="validacion de las reglas con muestras nuevas")
    v.add_argument("step", choices=["readings", "rules", "report"])

    a = p.parse_args()
    if a.cmd == "fase0":
        from .phase0 import run
        run()
    elif a.cmd == "sample":
        from .sample import draw
        for st in a.strata:
            draw(a.study, st, a.per_stratum)
    elif a.cmd == "download":
        from .download import run
        run(a.study, a.limit)
    elif a.cmd == "extract":
        from .extract import run
        run(a.study, a.limit, a.force)
    elif a.cmd == "judge-prepare":
        from .judge import prepare
        prepare(a.study, a.pass_, a.judge, a.batch_size, a.subset)
    elif a.cmd == "judge-merge":
        from .judge import merge
        merge(a.study, a.pass_, a.judge)
    elif a.cmd == "gold-sample":
        from .gold import sample_all
        sample_all(a.per_arm, a.strata)
    elif a.cmd == "gold-combine":
        from .gold import combine
        combine()
    elif a.cmd == "rescan-request":
        from .rescan import request
        request(a.study)
    elif a.cmd == "rescan-collect":
        from .rescan import collect
        collect(a.study)
    elif a.cmd == "status":
        from .status import run
        run(a.study)
    elif a.cmd == "analyze":
        from .analyze import run
        run(a.study)
    elif a.cmd == "report":
        if a.study == "inverse":
            import json
            from .config import REPORTS
            from .inverse import report
            gp = REPORTS / "gold_metrics.json"
            report(json.loads(gp.read_text()) if gp.exists() else None)
        else:
            from .report import run
            run(a.study)
    elif a.cmd == "gold-metrics":
        import json
        from .config import REPORTS
        from .gold import metrics
        m = metrics()
        (REPORTS / "gold_metrics.json").write_text(json.dumps(m, indent=1, default=str))
        print(json.dumps({k: m[k] for k in ("overall", "overall_p1", "hard_neg", "easy_neg")},
                         indent=1, default=str))
        print(json.dumps(m["correction"], indent=1, default=str))
    elif a.cmd == "validate":
        from . import validate
        {"readings": validate.prepare_readings, "rules": validate.apply_rules,
         "report": validate.report}[a.step]()
    elif a.cmd == "synthesis":
        from .synthesis import report
        report()


if __name__ == "__main__":
    main()
