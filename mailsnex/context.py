# EmailSnex — database locali condivisi da GUI e riga di comando.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Apre i database locali (città e ASN di DB-IP, liste di reputazione, range cloud, Public Suffix List).

Tutto sta nella cartella data/ di EmailSnex e si scarica dal tab Config: EmailSnex non legge dati,
database, configurazioni o chiavi di altri programmi.
"""
from __future__ import annotations

import os

from . import domains, ipinfo
from .geo import DBIP_ASN_FILE, DBIP_FILE, GeoDb
from .paths import DATA_DIR, find_data, find_data_dir
from .reputation import Reputation
from .resolve import AsnDb


class Context:
    def __init__(self, settings=None) -> None:
        self.settings = settings
        self.geo = GeoDb()
        self.asn = AsnDb(None)
        self.rep = Reputation()
        self.cloud = ipinfo.CloudRanges()
        self.reload()

    def reload(self) -> None:
        os.makedirs(DATA_DIR, exist_ok=True)
        own = self.settings.resolve("geo_db") if self.settings is not None else ""
        city = own if own and os.path.isfile(own) else find_data(DBIP_FILE, "GeoLite2-City.mmdb")
        self.geo.close()
        if city:
            self.geo.open(city)
        asn = find_data(DBIP_ASN_FILE, "GeoLite2-ASN.mmdb", "ip2asn-combined.tsv.gz", "ip2asn-v4.tsv.gz")
        self.asn.close()
        self.asn = AsnDb(asn)
        self.rep.load(find_data_dir("reputation"))
        self.cloud.load(find_data_dir("cloud"))
        psl = find_data(domains.PSL_FILE)
        if psl:
            domains.load_psl(os.path.dirname(psl))

    def describe(self) -> dict[str, str]:
        return {
            "geo": (f"{self.geo.path}  ·  {self.geo.description()}" if self.geo.available else "non presente"),
            "asn": (self.asn.path or "") if self.asn.available else "non presente",
            "reputation": self.rep.describe() or "non scaricate",
            "cloud": self.cloud.describe() if self.cloud.available else "non scaricate",
            "psl": "Public Suffix List caricata" if domains.psl_loaded() else "lista ridotta interna",
        }
