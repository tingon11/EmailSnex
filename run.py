#!/usr/bin/env python3
# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Analisi da riga di comando senza installazione: python run.py email.eml [opzioni]"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mailsnex.cli import main  # noqa: E402

raise SystemExit(main())
