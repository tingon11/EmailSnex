# EmailSnex — riga di comando.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Analisi da terminale, senza interfaccia grafica.

    python run.py email.eml                      # riepilogo nel terminale
    python run.py email.eml --html --json        # anche report HTML e JSON in captures/
    python run.py archivio.mbox --index 3        # il 4° messaggio di un mbox
    python run.py email.msg --offline            # niente DNS (solo quello che c'è nel file)
    python run.py email.eml --intel              # interroga anche i servizi esterni (chiavi in config.json)
    python run.py --headers header.txt           # header copiati da Gmail/Outlook
    python run.py email.eml --stix --misp        # indicatori (IOC) in STIX 2.1 e MISP
    python run.py a.eml b.eml c.eml --compare    # confronto: campagne e infrastrutture comuni (+ report HTML)
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, intel, risk
from .analyzer import build_analyzer
from .context import Context
from .loader import LoadError, from_text, load, mbox_entries
from .paths import CAPTURES_DIR, CONFIG_FILE
from .received import fmt_delay
from .settings import Settings


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):    # console Windows (cp1252) o output rediretto: niente UnicodeEncodeError
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="mailsnex", description=f"EmailSnex {__version__} - analisi forense di un'email")
    ap.add_argument("file", nargs="?", help=".eml, .msg, .emlx, .mbox, .zip o .txt")
    ap.add_argument("more", nargs="*", help="altre email (con --compare)")
    ap.add_argument("--headers", metavar="TXT", help="file di testo con gli header copiati")
    ap.add_argument("--index", type=int, default=0, help="per gli mbox: quale messaggio (da 0)")
    ap.add_argument("--list", action="store_true", help="per gli mbox: elenca i messaggi ed esce")
    ap.add_argument("--offline", action="store_true", help="nessuna query DNS")
    ap.add_argument("--intel", action="store_true", help="interroga i servizi esterni")
    ap.add_argument("--html", action="store_true", help="scrive il report HTML")
    ap.add_argument("--pdf", action="store_true", help="scrive il report PDF (serve Edge o Chrome)")
    ap.add_argument("--json", action="store_true", help="scrive l'export JSON")
    ap.add_argument("--stix", action="store_true", help="esporta gli indicatori (IOC) in STIX 2.1")
    ap.add_argument("--misp", action="store_true", help="esporta gli indicatori (IOC) come evento MISP")
    ap.add_argument("--compare", action="store_true", help="confronta più email (campagne, infrastrutture comuni)")
    ap.add_argument("--out", default=CAPTURES_DIR, help="cartella dei report (predefinita: captures/)")
    a = ap.parse_args(argv)
    if not a.file and not a.headers:
        ap.print_help()
        return 2
    st = Settings.load(CONFIG_FILE)
    from .i18n import set_language
    set_language(st.language or "it")          # report nella lingua scelta nella GUI
    if a.offline:
        st.online = False
    if a.compare or a.more:
        return _compare(a, st)
    try:
        if a.headers:
            with open(a.headers, encoding="utf-8", errors="replace") as f:
                src = from_text(f.read())
        else:
            if a.list:
                for e in mbox_entries(a.file):
                    print(f"{e.index:4}  {e.date[:31]:31}  {e.sender[:40]:40}  {e.subject[:60]}")
                return 0
            src = load(a.file, a.index)
    except (LoadError, OSError) as e:
        print(f"errore: {e}", file=sys.stderr)
        return 1
    ctx = Context(st)
    an = build_analyzer(st, "", ctx.geo, ctx.asn, ctx.rep, ctx.cloud)
    rep = an.analyze(src, progress=lambda m: print(f"  · {m}", file=sys.stderr))
    if a.intel:
        keys = {k: getattr(st, k, "") for k, *_r in intel.API_SERVICES}
        print("  · servizi esterni…", file=sys.stderr)
        rep.intel = intel.run(rep.iocs(), keys, an.resolver, lambda *x: None, free=st.intel_free)
        from .indicators import evaluate
        evaluate(rep)
    _print(rep)
    html_path = None
    if a.html:
        from .report import write
        html_path = write(rep, a.out)
        print("report HTML:", html_path)
    if a.pdf:
        from .report import PdfError, write_pdf
        try:
            print("report PDF:", write_pdf(rep, a.out, html_path=html_path, keep_html=bool(a.html)))
        except PdfError as e:
            print("report PDF non creato:", e, file=sys.stderr)
    if a.json:
        from .report import write_json
        print("export JSON:", write_json(rep, a.out))
    if a.stix or a.misp:
        from . import iocexport
        for kind in ("stix", "misp"):
            if getattr(a, kind):
                print(f"IOC {kind.upper()}:", iocexport.write([rep], a.out, kind))
    return 0


def _compare(a, st) -> int:
    """Più email: analisi di ognuna, poi gli elementi in comune (report HTML) ed eventuale export IOC."""
    from . import campaign, iocexport
    files = [f for f in [a.file] + list(a.more) if f]
    if len(files) < 2:
        print("errore: per il confronto servono almeno due email", file=sys.stderr)
        return 2
    ctx = Context(st)
    an = build_analyzer(st, "", ctx.geo, ctx.asn, ctx.rep, ctx.cloud)
    reps = []
    for f in files:
        try:
            reps.append(an.analyze(load(f)))
            print(f"  · {f}: {reps[-1].level}/5 ({reps[-1].score})", file=sys.stderr)
        except (LoadError, OSError) as e:
            print(f"  · {f}: errore {e}", file=sys.stderr)
    if len(reps) < 2:
        return 1
    res = campaign.compare(reps)
    print()
    for m in res["emails"]:
        print(f"  #{m['n']:<3} {m['level']}/5  {(m['subject'] or '')[:60]:60}  {m['from'] or ''}")
    print("Gruppi     " + ("  ".join("[" + ", ".join(f"#{i}" for i in g) + "]" for g in res["clusters"]) or "nessuno"))
    for r in res["shared"][:30]:
        print(f"  {r['label'][:28]:28} {str(r['value'])[:70]:70} " + ", ".join(f"#{i + 1}" for i in r["emails"]))
    print("report HTML:", campaign.write_html(res, a.out))
    for kind in ("stix", "misp"):
        if getattr(a, kind):
            print(f"IOC {kind.upper()}:", iocexport.write(reps, a.out, kind))
    return 0


def _print(rep) -> None:
    au = rep.auth_summary()
    print()
    print(f"Oggetto     {rep.subject}")
    print(f"Da          {rep.from_name} <{rep.from_addr}>" if rep.from_name else f"Da          {rep.from_addr}")
    print(f"A           {rep.to}")
    print(f"Data        {rep.date}")
    if rep.source.sha256:
        print(f"SHA-256     {rep.source.sha256}  (file)")
    print(f"Pericolo    {rep.level}/5 {risk.VERDICTS[rep.level]} ({rep.score} punti)")
    print(f"Auth        SPF {au['SPF']} · DKIM {au['DKIM']} · DMARC {au['DMARC']} · ARC {au['ARC']}")
    print(f"Percorso    {len(rep.hops)} passaggi in {fmt_delay(rep.total_delay)}")
    for i, n in enumerate(rep.nodes, 1):
        print(f"  {i:2}. {n.name[:48]:48} {n.ip:39} {n.place[:30]:30} {n.org[:30]}")
    if rep.extra_nodes:
        print(f"Altri IP    {len(rep.extra_nodes)} (link del corpo e altri header)")
        for n in rep.extra_nodes:
            kind = "link" if n.role == "link" else "hdr"
            print(f"  {kind:>4} {n.name[:46]:46} {n.ip:39} {(n.place or '—')[:30]:30} {n.org[:30]}")
    if rep.indicators:
        print("Indicatori")
        for i in rep.indicators:
            print(f"  [{i.points}] {i.category}: {i.title}" + (f" — {i.detail}" if i.detail else ""))
    for d in rep.notes + rep.source.notes:
        print(f"nota: {d}")


if __name__ == "__main__":
    raise SystemExit(main())
