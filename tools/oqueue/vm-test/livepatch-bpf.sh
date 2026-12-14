#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# A BPF replacement of a replaceable that a livepatch adds. livepatch-ra-max.ko
# (tools/oqueue/livepatch/build.sh tools/oqueue/livepatch/ra-max.patch, which
# puts the BTF of the patched code in the module) makes ractl_max_pages
# replaceable, so the replaceable gets a struct_ops type and its default a
# kfunc. ra_max.bpf.o replaces it, calling the default. Run via run.sh after
# make -C tools/oqueue/bpf.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" /tmp/out | tail -1; }
reads() {
	for i in 1 2 3 4 5 6; do
		echo 3 > /proc/sys/vm/drop_caches
		dd if=/dev/vda of=/dev/null bs=4k count=2048 2>/dev/null
		sleep 0.3
	done
}
LP=/sys/kernel/livepatch/livepatch_ra_max
settle() {
	i=0
	while [ "$(cat $LP/transition 2>/dev/null)" = 1 ] && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i + 1))
	done
}

step "before the livepatch"
check "! grep -q '^ractl_max_pages ' $OQ/replaceables" "ractl_max_pages not replaceable"

step "insmod livepatch-ra-max"
insmod /livepatch-ra-max.ko; echo "insmod: $?"; settle
echo "enabled=$(cat $LP/enabled) transition=$(cat $LP/transition)"
check "[ -f /sys/kernel/btf/livepatch_ra_max ]" "the livepatch's BTF was accepted"
ls -la /sys/kernel/btf/livepatch_ra_max 2>&1
grep '^ractl_max_pages ' $OQ/replaceables
check "grep -q '^ractl_max_pages -\$' $OQ/replaceables" "ractl_max_pages replaceable"

step "BPF replacement of the livepatch's replaceable"
oqbpf -t 600 /ra_max.bpf.o > /tmp/out 2>&1 & B=$!
for i in $(seq 50); do
	grep -q '^ractl_max_pages [^-]' $OQ/replaceables && break
	sleep 0.1
done
grep '^ractl_max_pages ' $OQ/replaceables
check "grep -q '^ractl_max_pages [^-]' $OQ/replaceables" "replacement attached"
reads
step "rmmod while attached"
echo 0 > $LP/enabled 2>&1; echo "disable while attached: $?"; settle
rmmod livepatch_ra_max 2>&1; echo "rmmod while attached: $?"
check "lsmod | grep -q '^livepatch_ra_max '" "module stays while its replacement is attached"
kill $B; wait $B
cat /tmp/out | grep -v '^libbpf'
check '[ "$(var nr_calls)" -gt 0 ]' "replacement called"
check '[ "$(var max_default)" -gt 8 ]' "the default (a kfunc in the livepatch) returned windows above the cap"
check '[ "$(var nr_capped)" -gt 0 ]' "replacement capped windows"
for i in $(seq 50); do
	grep -q '^ractl_max_pages -$' $OQ/replaceables && break
	sleep 0.1
done
check "grep -q '^ractl_max_pages -\$' $OQ/replaceables" "detached"

step "disable and unload"
[ -d $LP ] && [ "$(cat $LP/enabled)" = 1 ] && { echo 0 > $LP/enabled; settle; }
for i in $(seq 50); do
	rmmod livepatch_ra_max 2>/dev/null && break
	sleep 0.1
done
check "! lsmod | grep -q '^livepatch_ra_max '" "unloaded"
check "! grep -q '^ractl_max_pages ' $OQ/replaceables" "replaceable gone"
reads; echo "reads after unloading: ok"

step "dmesg"; dmesg | grep -i -E "bug|warn|btf|livepatch|oqueue|Call Trace" | head -30
echo "FAILS=$FAILS"
echo OQUEUE_LIVEPATCH_BPF_DONE
poweroff -f
