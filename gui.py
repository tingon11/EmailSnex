#!/usr/bin/env python3
# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Avvio dell'interfaccia grafica:  python gui.py   (oppure: python gui.py email.eml)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from mailsnex.gui import main  # noqa: E402
except ImportError as e:
    sys.exit(f"Manca una dipendenza della GUI ({e.name}). Installa con:  pip install -r requirements.txt")

raise SystemExit(main())
