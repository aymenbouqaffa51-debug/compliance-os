#!/usr/bin/env python3
"""Fail the frontend release if CSS reintroduces physical left/right layout rules.

Text direction, writing-mode and intentionally directional gradients are not layout
positioning and are not flagged. Use inline-start/inline-end, margin-inline or
padding-inline instead of physical edges.
"""
from __future__ import annotations
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend"
CSS_FILES = sorted(p for p in ROOT.rglob("*.css") if "node_modules" not in p.parts and ".next" not in p.parts)
DECL = re.compile(r"(?<![\w-])(?:left|right|margin-left|margin-right|padding-left|padding-right|inset-left|inset-right|border-left(?:-width|-style|-color)?|border-right(?:-width|-style|-color)?|text-align|float|clear|transform-origin)\s*:\s*([^;{}]+)", re.I)
ALLOWED_TEXT_ALIGN = {"start", "end", "center", "justify"}
failures=[]
for path in CSS_FILES:
    text=path.read_text(encoding="utf-8")
    text=re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    for m in DECL.finditer(text):
        prop=m.group(0).split(":",1)[0].strip().lower()
        value=m.group(1).strip().lower()
        if prop == "text-align" and value in ALLOWED_TEXT_ALIGN:
            continue
        if prop == "transform-origin" and value not in {"left", "right"}:
            continue
        line=text.count("\n",0,m.start())+1
        failures.append(f"{path.relative_to(ROOT)}:{line}: replace physical {prop} with a logical property")
if failures:
    print("BIDI CHECK: FAIL")
    print("\n".join(f" - {x}" for x in failures))
    raise SystemExit(1)
print(f"BIDI CHECK: PASS ({len(CSS_FILES)} CSS files; no physical left/right layout declarations)")
