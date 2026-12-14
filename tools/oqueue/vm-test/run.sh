#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Boot a kernel tree's bzImage in QEMU/KVM with a busybox initramfs and run
# one of the OQueue test scripts in this directory as /init.
#
# usage: run.sh KERNEL_TREE [TEST]
#
# TEST is a script of this directory, basic.sh by default; see
# Documentation/trace/oqueue.rst, "Testing", for the list and what each
# needs.
#
# Needs a static busybox, KVM, and tools/oqueue/oqcat built (make -C
# tools/oqueue). The script powers the VM off when it is done.
set -e
HERE=$(dirname "$(readlink -f "$0")")
K=$(readlink -f "${1:?usage: run.sh KERNEL_TREE [TEST]}")
TEST=${2:-basic.sh}

BUSYBOX=${BUSYBOX:-$(command -v busybox)}
OQCAT=$HERE/../oqcat

make -s -C "$HERE/.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/root/bin" "$W/root/proc" "$W/root/sys" "$W/root/dev" "$W/root/etc" "$W/root/tmp"
cp "$BUSYBOX" "$W/root/bin/busybox"
cp "$OQCAT" "$W/root/bin/oqcat"
if [ "$TEST" = zapos.sh ] || [ "$TEST" = zapos-reset.sh ]; then
	"${CC:-cc}" -static -O2 -Wall -Wextra -Werror \
		-o "$W/root/bin/zapos-slice" "$HERE/zapos-slice.c"
fi
cp "$HERE/pi_contend" "$W/root/bin/pi_contend"
# BPF tools and objects are built against the selected kernel tree.
BPF=$K/tools/oqueue/bpf
if [ -x "$BPF/oqbpf" ]; then
	cp "$BPF/oqbpf" "$W/root/bin/oqbpf"
	cp "$BPF"/*.bpf.o "$W/root/"
fi
# The evolution experiment (tools/oqueue/evolution), built against the
# kernel tree like tools/oqueue/bpf, and its driver, for evolution.sh.
EVO=$K/tools/oqueue/evolution
if [ -x "$EVO/evo_workload" ]; then
	cp "$EVO/evo_workload" "$HERE/../evolution/evolve.sh" "$W/root/bin/"
	cp "$EVO"/*.bpf.o "$W/root/"
fi
cp "$HERE/$TEST" "$W/root/init"
chmod +x "$W/root/init"
echo oqtest > "$W/root/etc/hostname"
# The sample modules, for modules.sh, events.sh, replaceables.sh, guards.sh,
# sched-policy.sh, lru-upgrade.sh and bpf.sh.
for m in "$K"/samples/oqueue/*.ko; do
	[ -f "$m" ] && cp "$m" "$W/root/"
done
# The ZAPOS tag modules, for zapos.sh and zapos-reset.sh.
for m in zapos_test zapos_livepatch; do
	[ -f "$K/samples/zapos/$m.ko" ] && cp "$K/samples/zapos/$m.ko" "$W/root/"
done
# Livepatches, for livepatch.sh: the upstream sample, and any built with
# klp-build in the tree's root.
for m in "$K"/samples/livepatch/livepatch-sample.ko "$K"/livepatch-*.ko; do
	[ -f "$m" ] && cp "$m" "$W/root/"
done
# Static function names that appear more than once, for stress.sh.
awk '$2 ~ /^[tT]$/ {print $3}' "$K/System.map" | sort | uniq -c |
	awk '$1 > 1 && $1 < 6 {print $2}' | grep -v -e '^__' -e '\.' |
	head -400 > "$W/root/dups.txt"
(cd "$W/root" && find . | cpio -o -H newc 2>/dev/null | gzip) > "$W/initramfs.gz"
# A scratch disk, /dev/vda in the guest, so there is block I/O to observe.
# replaceables.sh reads more of it than fits in memory, to force reclaim.
[ "$TEST" = replaceables.sh ] && DISK_MB=${DISK_MB:-1024}
# zapos-reset.sh fills the page cache from it.
[ "$TEST" = zapos-reset.sh ] && DISK_MB=${DISK_MB:-1024}
# evolution.sh's workload reads it cold, over and over, from a device
# whose requests cost time: QEMU throttles it to 4000 requests a second,
# whatever their size, so that the readahead window decides how long a
# read waits. DRIVE_OPTS adds to the -drive options.
[ "$TEST" = evolution.sh ] && DISK_MB=${DISK_MB:-512}
[ "$TEST" = evolution.sh ] && DRIVE_OPTS=${DRIVE_OPTS-,throttling.iops-total=4000}
# lru-upgrade.sh reads a file larger than memory under the new lists.
[ "$TEST" = lru-upgrade.sh ] && DISK_MB=${DISK_MB:-3072}
# fn_guards.sh reads more of it than fits in memory, to force reclaim.
[ "$TEST" = fn_guards.sh ] && DISK_MB=${DISK_MB:-2560}
truncate -s "${DISK_MB:-64}M" "$W/disk.img"

# The interactive shell has no timeout unless TIMEOUT is set; 0 disables it.
# Quit QEMU with Ctrl-A X.
[ "$TEST" = shell.sh ] && TIMEOUT=${TIMEOUT:-0}
# --foreground keeps QEMU in the terminal's foreground process group;
# otherwise it is stopped by SIGTTOU/SIGTTIN as soon as it uses the tty.
# SMP sets the number of CPUs, CPU the QEMU CPU model (e.g.
# host,migratable=no,+invtsc for an invariant TSC) and APPEND adds to the
# kernel command line.
timeout --foreground "${TIMEOUT:-300}" qemu-system-x86_64 -accel kvm -cpu "${CPU:-host}" -smp "${SMP:-4}" -m "${MEMORY:-2G}" \
	-kernel "$K/arch/x86/boot/bzImage" -initrd "$W/initramfs.gz" \
	-drive file="$W/disk.img",if=virtio,format=raw$DRIVE_OPTS \
	-append "console=ttyS0 panic=-1 oops=panic $APPEND" -nographic -no-reboot
