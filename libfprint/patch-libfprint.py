#!/usr/bin/env python3
"""Register goodix533c driver in an upstream libfprint checkout."""

import shutil
import sys
from pathlib import Path


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <driver-c-file> <libfprint-src-dir>")

    driver_src = Path(sys.argv[1])
    fp_root = Path(sys.argv[2])

    shutil.copy2(driver_src, fp_root / "libfprint" / "drivers" / "goodix533c.c")

    # 1. Verify expected libfprint version and register driver name in top-level meson.build
    mb = fp_root / "meson.build"
    txt = mb.read_text(encoding="utf-8")
    if "version: '1.94." not in txt:
        raise SystemExit("Unexpected libfprint version in meson.build (expected 1.94.x)")
    if "'goodix533c'" not in txt:
        if "'goodixmoc': {}," not in txt:
            raise SystemExit("Expected \"'goodixmoc': {},\" in meson.build")
        txt = txt.replace("'goodixmoc': {},", "'goodixmoc': {},\n    'goodix533c': {},", 1)
        mb.write_text(txt, encoding="utf-8")

    # 2. Register source file and -lgoodix_533c dependency in libfprint/meson.build
    lmb = fp_root / "libfprint" / "meson.build"
    ltxt = lmb.read_text(encoding="utf-8")
    if "'goodix533c'" not in ltxt:
        if "'goodixmoc' : files(" not in ltxt or ltxt.count("deps = [") != 1:
            raise SystemExit(
                "Unsupported libfprint/meson.build layout: expected \"'goodixmoc' : files(\" and a single \"deps = [\"."
            )
        ltxt = ltxt.replace(
            "'goodixmoc' : files(",
            "'goodix533c' : files('drivers/goodix533c.c'),\n    'goodixmoc' : files(",
            1,
        )
        ltxt = ltxt.replace(
            "deps = [",
            "goodix533c_dep = cc.find_library('goodix_533c', required: true)\ndeps = [\n    goodix533c_dep,",
            1,
        )
        lmb.write_text(ltxt, encoding="utf-8")


if __name__ == "__main__":
    main()
