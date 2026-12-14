#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Compile/diff real export records; retain new wrappers, not inherited exports."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
OBJTOOL = ROOT / "tools/objtool/objtool"


def run(*args, cwd):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"{args}:\n{result.stdout}")
    return result.stdout


def export(symbol, license="GPL", namespace="", target=None):
    # The variable-sized assembler record from include/linux/export.h (64-bit).
    assembly = (f'.pushsection .export_symbol,"a"\n'
                f'__export_symbol_{symbol}:\n'
                f'.asciz "{license}"\n.asciz "{namespace}"\n'
                f'.balign 8\n.quad {target or symbol}\n.popsection\n')
    return f"asm({json.dumps(assembly)});\n"


def test_data_exports(work):
    """Export labels, not resolved target names, identify variable-size records."""
    base = ('int changed(void) { return VALUE; }\n'
            'static const char __attribute__((used, section(".modinfo"))) '
            'modinfo[] = "\\0name=vmlinux";\n'
            'const unsigned long cpu_bit_bitmap[] = { 1, 2 };\n')
    base += export("cpu_bit_bitmap")
    # This inherited section-symbol relocation cannot resolve to a sized
    # object. Skipping inherited labels must happen before target resolution.
    zero = ('.pushsection .data.zero,"aw"\n.quad 1\n'
            '.globl inherited_zero\ninherited_zero:\n.byte 0\n.popsection\n')
    base += f"asm({json.dumps(zero)});\n"
    base += export("inherited_zero", target=".data.zero + 8")
    added = ('.pushsection .rodata.export_data,"a"\n.quad 0\n'
             '.globl new_data\n.type new_data,@object\n'
             'new_data:\n.quad 123\n.size new_data,8\n.popsection\n')
    new_exports = (export("new_data", namespace="DATA_NAMESPACE_ODD",
                          target=".rodata.export_data + 8") +
                   export("new_data_alias.17", license="", namespace="ALIAS",
                          target=".rodata.export_data + 8"))
    for variant, value in (("orig", 1), ("patched", 2)):
        directory = work / variant
        directory.mkdir()
        src, obj = directory / "vmlinux.c", directory / "vmlinux.o"
        source = base.replace("VALUE", str(value))
        if variant == "patched":
            source += f"asm({json.dumps(added)});\n" + new_exports
        src.write_text(source)
        run("gcc", "-O2", "-ffunction-sections", "-fdata-sections",
            "-fno-asynchronous-unwind-tables", "-c", str(src), "-o", str(obj), cwd=work)
        run(str(OBJTOOL), "--checksum", str(obj), cwd=work)
    patched = work / "patched/vmlinux.o"
    symbols = run("readelf", "-sW", str(patched), cwd=work)
    relocs = run("readelf", "-rW", str(patched), cwd=work)
    assert re.search(r"\b0 NOTYPE\s+GLOBAL\s+DEFAULT\s+\S+\s+inherited_zero$",
                     symbols, re.M), "fixture lacks zero-length data target"
    for name in ("cpu_bit_bitmap", "inherited_zero", "new_data", "new_data_alias.17"):
        assert re.search(rf"\b0 NOTYPE\s+LOCAL\s+DEFAULT\s+\S+\s+__export_symbol_{re.escape(name)}$",
                         symbols, re.M), f"fixture lacks zero-length export label: {name}"
    for target in (".data.zero + 8", ".rodata.export_data + 8"):
        assert target in relocs, f"fixture lacks section-symbol relocation: {target}"
    out = work / "data-diff.o"
    print(run(str(OBJTOOL), "klp", "diff", str(work / "orig/vmlinux.o"),
              str(patched), str(out), cwd=work), end="")
    symbols = run("readelf", "-sW", str(out), cwd=work)
    relocs = run("readelf", "-rW", str(out), cwd=work)
    assert "__export_symbol_cpu_bit_bitmap" not in symbols, "inherited rodata export copied"
    assert "__export_symbol_inherited_zero" not in symbols, "inherited zero-length export copied"
    for name in ("new_data", "new_data_alias.17"):
        assert re.search(rf"\b__export_symbol_{re.escape(name)}$", symbols, re.M), \
            f"exact export label lost: {name}"
    exports = relocs.split("Relocation section '.rela.export_symbol'", 1)[1].split("Relocation section", 1)[0]
    assert exports.count(".rodata.export_data + 8") == 2, exports
    # Compare all record bytes (strings, NULs, alignment, pointer placeholders),
    # including a non-GPL record and an exact label with a numeric suffix.
    run("objcopy", "--dump-section", f".export_symbol={work / 'exports.bin'}",
        str(out), cwd=work)
    expected = bytearray()
    for license, namespace in (("GPL", "DATA_NAMESPACE_ODD"), ("", "ALIAS")):
        expected += license.encode() + b"\0" + namespace.encode() + b"\0"
        expected += b"\0" * (-len(expected) % 8)
        expected += b"\0" * 8
    assert (work / "exports.bin").read_bytes() == expected, "record bytes/alignment changed"
    print("PASS: inherited data/zero-length exports skipped; section-symbol records and exact labels retained")


def main():
    with tempfile.TemporaryDirectory(prefix="oq-exports-", dir=os.environ["TMPDIR"]) as tmp:
        work = Path(tmp)
        data_work = work / "data"
        data_work.mkdir()
        test_data_exports(data_work)
        # klp-build runs diff with the patched tree's Module.symvers: new
        # exports listed there must nevertheless refer to patch-local code.
        (work / "Module.symvers").write_text("".join(
            f"0x00000000\t{name}\tvmlinux\tEXPORT_SYMBOL_GPL\t\n"
            for name in ("inherited", "inherited_changed", "oq_wrapper", "oq_wrapper_ns")))
        base = ('__attribute__((noinline)) int original_helper(int x) { return x + 7; }\n'
                'int inherited(int x) { return x + 1; }\n'
                'static const char __attribute__((used, section(".modinfo"))) '
                'modinfo[] = "\\0name=vmlinux";\n')
        base += export("inherited", namespace="OLD_NAMESPACE")
        base += export("inherited_changed", license="")
        for variant in ("orig", "patched"):
            directory = work / variant
            directory.mkdir()
            source = base + f"int inherited_changed(int x) {{ return x + {2 if variant == 'patched' else 1}; }}\n"
            if variant == "patched":
                source += ('int oq_wrapper(int x) { return original_helper(x); }\n'
                           'int oq_wrapper_ns(int x) { return original_helper(x + 1); }\n')
                source += export("oq_wrapper")
                source += export("oq_wrapper_ns", namespace="OQUEUE_TEST_LONG_NAMESPACE")
            src, obj = directory / "vmlinux.c", directory / "vmlinux.o"
            src.write_text(source)
            run("gcc", "-O2", "-ffunction-sections", "-fdata-sections",
                "-fno-asynchronous-unwind-tables", "-c", str(src), "-o", str(obj), cwd=work)
            run(str(OBJTOOL), "--checksum", str(obj), cwd=work)
        out = work / "diff.o"
        print(run(str(OBJTOOL), "klp", "diff", str(work / "orig/vmlinux.o"),
                  str(work / "patched/vmlinux.o"), str(out), cwd=work), end="")
        symbols = run("readelf", "-sW", str(out), cwd=work)
        relocs = run("readelf", "-rW", str(out), cwd=work)
        assert ".rela.export_symbol" in relocs, "new export metadata was discarded"
        exports = relocs.split("Relocation section '.rela.export_symbol'", 1)[1].split("Relocation section", 1)[0]
        for name in ("oq_wrapper", "oq_wrapper_ns"):
            assert f"__export_symbol_{name}" in symbols, f"export label missing: {name}"
            assert re.search(rf"FUNC\s+GLOBAL\s+DEFAULT\s+(?!UND)\S+\s+{name}$", symbols, re.M), f"wrapper not defined: {name}"
            assert re.search(rf"\b{name}\s+\+ 0", exports), f"export relocation lost: {name}"
        assert "__export_symbol_inherited" not in symbols, "inherited export copied"
        assert "inherited" not in exports, "inherited export relocation copied"
        assert ".klp.sym.vmlinux.original_helper,0" in relocs, "wrapper lost original-helper KLP relocation"
        strings = run("readelf", "-p", ".export_symbol", str(out), cwd=work)
        assert "GPL" in strings and "OQUEUE_TEST_LONG_NAMESPACE" in strings, "export strings lost"
        assert "OLD_NAMESPACE" not in strings, "inherited namespace copied"
        # Exercise modpost itself: its generated symvers must let an ordinary
        # module import the bridge wrappers, rather than vmlinux's fake entries.
        metadata = work / "metadata.c"
        metadata.write_text('const char license[] __attribute__((section(".modinfo"))) = "license=GPL";\n')
        run("gcc", "-c", str(metadata), "-o", str(work / "metadata.o"), cwd=work)
        bridge = work / "bridge.o"
        run("ld", "-r", str(out), str(work / "metadata.o"), "-o", str(bridge), cwd=work)
        baseline = work / "baseline.symvers"
        baseline.write_text("0x00000000\tinherited_changed\tvmlinux\tEXPORT_SYMBOL\t\n")
        bridge_symvers = work / "bridge.symvers"
        modpost = str(ROOT / "scripts/mod/modpost")
        # The patched kernel's symvers still claims these wrappers belong to
        # vmlinux. klp-build must restore/filter that input for bridge modpost.
        duplicate = subprocess.run(
            [modpost, "-M", "-e", "-i", str(work / "Module.symvers"), str(bridge)],
            cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert duplicate.returncode and "'oq_wrapper' exported twice" in duplicate.stdout, duplicate.stdout
        assert "'oq_wrapper_ns' exported twice" in duplicate.stdout, duplicate.stdout
        run(modpost, "-M", "-e", "-i", str(baseline), "-o", str(bridge_symvers),
            str(bridge), cwd=work)
        entries = [line.split("\t") for line in bridge_symvers.read_text().splitlines()]
        assert {entry[1] for entry in entries} == {"oq_wrapper", "oq_wrapper_ns"}, entries
        assert all(entry[2] == str(work / "bridge") and entry[3] == "EXPORT_SYMBOL_GPL"
                   for entry in entries), entries
        assert {entry[1]: entry[4] for entry in entries} == {
            "oq_wrapper": "", "oq_wrapper_ns": "OQUEUE_TEST_LONG_NAMESPACE"}, entries
        replacement_src = work / "replacement.c"
        replacement_src.write_text('extern int oq_wrapper(int);\n'
                                'int consume(int x) { return oq_wrapper(x); }\n'
                                'const char license[] __attribute__((section(".modinfo"))) = "license=GPL";\n')
        replacement = work / "replacement.o"
        run("gcc", "-O2", "-fno-asynchronous-unwind-tables", "-c", str(replacement_src),
            "-o", str(replacement), cwd=work)
        run(modpost, "-M", "-e", "-i", str(bridge_symvers), str(replacement), cwd=work)
        assert '"bridge"' in (work / "replacement.mod.c").read_text(), "replacement lacks bridge dependency"
        print("PASS: new GPL exports retained; inherited exports omitted; helper KLP relocation retained; modpost bridge imports resolved")


if __name__ == "__main__":
    main()
