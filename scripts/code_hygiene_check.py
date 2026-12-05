#!/usr/bin/env python3
"""
TIRtcp AST Code Hygiene & Blind-Except Checker (scripts/code_hygiene_check.py)
Scans Python modules for blind 'except Exception: pass' blocks and syntax errors.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path


def check_tree(root: Path) -> int:
    blind_handlers = []
    syntax_errors = []

    for pyf in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
        except SyntaxError as exc:
            syntax_errors.append(f"{pyf}:{exc.lineno}: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                is_broad = (
                    node.type is None
                    or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
                )
                is_pass_only = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
                if is_broad and is_pass_only:
                    blind_handlers.append(f"{pyf}:{node.lineno}: blind except-pass")

    if syntax_errors:
        print("[FAIL] Syntax errors detected:")
        for s in syntax_errors:
            print("  -", s)
        return 1

    if blind_handlers:
        print(f"[FAIL] Blind except-pass blocks detected ({len(blind_handlers)}):")
        for b in blind_handlers:
            print("  -", b)
        return 1

    print(f"[PASS] AST syntax clean across {root} (blind except-pass count: 0).")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("analyzer")
    sys.exit(check_tree(target))
