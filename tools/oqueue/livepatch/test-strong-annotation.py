#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Regression: a livepatch can annotate an otherwise unchanged function."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
OBJTOOL = ROOT / "tools/objtool/objtool"


def run(*args):
    result = subprocess.run(args, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"{args}:\n{result.stdout}")
    return result.stdout


def main():
    with tempfile.TemporaryDirectory(prefix="oq-strong-", dir=os.environ["TMPDIR"]) as tmp:
        work = Path(tmp)
        source = ('__attribute__((noinline)) int observed(int x) { return x + 1; }\n'
                  '__attribute__((noinline)) int already_strong(int x) { return x + 2; }\n'
                  'static unsigned long __attribute__((used, section("_oqueue_strong_fns"))) '
                  'old_annotation = (unsigned long)already_strong;\n'
                  'static const char __attribute__((used, section(".modinfo"))) '
                  'modinfo[] = "\\0name=vmlinux";\n')
        for variant in ("orig", "patched"):
            directory = work / variant
            directory.mkdir()
            text = source
            text += f"int changed(int x) {{ return x + {2 if variant == 'patched' else 1}; }}\n"
            if variant == "patched":
                text += ('static unsigned long __attribute__((used, section("_oqueue_strong_fns"))) '
                         'annotation = (unsigned long)observed;\n')
            src = directory / "vmlinux.c"
            obj = directory / "vmlinux.o"
            src.write_text(text)
            run("gcc", "-O2", "-ffunction-sections", "-fdata-sections", "-fno-asynchronous-unwind-tables",
                "-c", str(src), "-o", str(obj))
            run(str(OBJTOOL), "--checksum", str(obj))
        out = work / "diff.o"
        print(run(str(OBJTOOL), "klp", "diff", str(work / "orig/vmlinux.o"),
                  str(work / "patched/vmlinux.o"), str(out)), end="")
        assert out.exists(), "objtool produced no patch object"
        relocs = run("readelf", "-rW", str(out))
        assert "_oqueue_strong_fns" in relocs, "new annotation on unchanged function was discarded"
        assert "observed" in relocs, "annotation lost its original-function target"
        assert "already_strong" not in relocs, "pre-existing annotation was copied unnecessarily"
        print("PASS: new strong annotation retained for unchanged function")


if __name__ == "__main__":
    main()
