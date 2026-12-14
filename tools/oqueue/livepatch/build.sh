#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Build livepatch modules from source patches with klp-build, and the kernel
# to load them into.
#
# usage: tools/oqueue/livepatch/build.sh PATCH...
#
# klp-build cleans the tree and builds vmlinux and modules twice, without
# and with the patch, using -ffunction-sections -fdata-sections; this then
# builds the rest of the kernel with the same flags, so the bzImage booted is
# the one the livepatch was diffed against. Each livepatch-<patch>.ko lands
# in the tree's root, where vm-test/run.sh picks it up. Needs
# CONFIG_KLP_BUILD (kernel/configs/oqueue.config) and libxxhash for objtool.
#
# It works in the source tree (klp-build does not take O=). A livepatch
# matches only the kernel built with it, from the same sources, .config and
# compiler: build it in the tree the running kernel was built in, and boot
# the kernel this builds. Give it one patch per run: klp-build's clean of
# the tree for a second patch deletes the first one's module, so only the
# last of several survives (put the changes one livepatch needs in one
# patch). A run takes about 10 to 15 minutes on 16 threads, and the tree
# about 6 GB. Documentation/trace/oqueue.rst, "Livepatch requirements".
#
# Optional check: OQUEUE_CHECK_PATCH=1 first runs check-patch.py on each patch
# and stops if one is not a mechanical signature-to-macro rewrite (or a
# verbatim move) that a reviewer need not read; OQUEUE_CHECK_PATCH=warn only
# prints what needs review. Unset, as by default, no check is made. With
# CONFIG_ZAPOS_REACH, the same setting also vets, after klp-build, the
# replaceables each patch adds by the ZAPOS reachability rule (check-patch.py
# --reach, over the call graph klp-build's patched build leaves): one that
# writes a protected structure, directly or through its callees, could not
# take eBPF replacements.
#
# BTF: klp-build strips the module's BTF, and it would be wrong anyway, as
# objtool's klp diff doesn't carry the copied code's DWARF over intact. So
# that a patch's replaceables get BPF struct_ops types and kfuncs, this
# encodes BTF from the patched build's objects of the .c files the patch
# changes (still in the tree when klp-build returns), split against the
# final vmlinux (the one booted), and puts it in the module. Only types new
# to vmlinux end up in it. (Encoding all of the patched vmlinux.o instead
# duplicates thousands of base types.) Code built into modules gets no BTF.
set -e
[ $# -gt 0 ] || { echo "usage: $0 PATCH..." >&2; exit 1; }
for p in "$@"; do
	P+=("$(readlink -f "$p")")
done
cd "$(dirname "$(readlink -f "$0")")/../../.."
case "${OQUEUE_CHECK_PATCH:-}" in
	"") ;;
	warn) tools/oqueue/livepatch/check-patch.py -q "${P[@]}" || true ;;
	*) tools/oqueue/livepatch/check-patch.py -q "${P[@]}" || {
		echo "OQUEUE_CHECK_PATCH: a patch needs review; set OQUEUE_CHECK_PATCH=warn to build anyway" >&2
		exit 1
	} ;;
esac
BTF_DIR=klp-tmp-btf
rm -rf "$BTF_DIR"
mkdir -p "$BTF_DIR"
for p in "${P[@]}"; do
	./scripts/livepatch/klp-build -j"$(nproc)" "$p"
	n=$(basename "$p"); n=livepatch-${n%.*}
	n=$(echo "$n" | sed 's/[^a-zA-Z0-9_-]/-/g' | cut -c 1-55)
	objs=()
	for c in $(sed -n 's|^+++ b/\(.*\.c\)$|\1|p' "$p"); do
		o=${c%.c}.o
		# Unity builds (kernel/sched/build_policy.c, ...) #include the
		# file: its code is in their object.
		u=$(grep -l "^#include \"$(basename "$c")\"" "$(dirname "$c")"/build_*.c 2>/dev/null | head -1)
		[ -n "$u" ] && o=${u%.c}.o
		if ar t vmlinux.a | grep -qxF "$o"; then
			[[ " ${objs[*]} " == *" $o "* ]] || objs+=("$o")
		else
			echo "$n: $c is not built into vmlinux; no BTF for it" >&2
		fi
	done
	if [ ${#objs[@]} -gt 0 ]; then
		ld -r -o "$BTF_DIR/$n.vmlinux.o" "${objs[@]}"
	fi
	if [ -n "${OQUEUE_CHECK_PATCH:-}" ] &&
	   grep -q '^CONFIG_ZAPOS_REACH=y' .config; then
		tools/oqueue/livepatch/check-patch.py -q --reach-only --reach . "$p" || {
			[ "$OQUEUE_CHECK_PATCH" = warn ] || {
				echo "OQUEUE_CHECK_PATCH: $p adds a replaceable that reaches a protected set; set OQUEUE_CHECK_PATCH=warn to build anyway" >&2
				exit 1
			}
		}
	fi
done
make -s -j"$(nproc)" KCFLAGS="-ffunction-sections -fdata-sections"

# kbuild's own pahole flags, from scripts/Makefile.btf.
PAHOLE_FLAGS=$(printf '%s\n' 'include include/config/auto.conf' \
	'include scripts/Kbuild.include' 'srctree := .' \
	'include scripts/Makefile.btf' 'all:' '	@echo $(PAHOLE_FLAGS)' |
	make -s -f - JOBS="$(nproc)" all)
for o in "$BTF_DIR"/*.vmlinux.o; do
	[ -f "$o" ] || continue
	n=$(basename "$o" .vmlinux.o)
	${PAHOLE:-pahole} -J $PAHOLE_FLAGS --btf_base vmlinux \
		--btf_encode_detached="$BTF_DIR/$n.btf" "$o"
	objcopy --remove-section=.BTF --remove-section=.BTF.base \
		--add-section .BTF="$BTF_DIR/$n.btf" "$n.ko"
	echo "$n.ko: BTF of $(stat -c %s "$BTF_DIR/$n.btf") bytes"
done
rm -rf "$BTF_DIR"
