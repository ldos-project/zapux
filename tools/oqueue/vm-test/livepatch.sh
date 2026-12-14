#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Livepatching alongside OQueues: the upstream sample livepatch, function
# OQueues on the patched function and its replacement, and disabling and
# unloading the patch while they are observed. Needs
# CONFIG_SAMPLE_LIVEPATCH=m. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
step() { echo; echo "=== $* ==="; }
LP=/sys/kernel/livepatch
# Wait for a patch's transition to finish (every task switched over).
settle() {
	i=0
	while [ "$(cat $LP/$1/transition 2>/dev/null)" = 1 ] && [ $i -lt 50 ]; do
		sleep 0.1; i=$((i + 1))
	done
	if [ -d $LP/$1 ]; then
		echo "$1: enabled $(cat $LP/$1/enabled) transition $(cat $LP/$1/transition)"
	else
		echo "$1: removed"
	fi
}

step "before"; cat /proc/cmdline
step "insmod livepatch-sample"; insmod /livepatch-sample.ko; settle livepatch_sample
cat /proc/cmdline
step "observing the patched function and its replacement"
# Neither is strongly observable: read their weak histories.
exec 3< $OQ/fn/cmdline_proc_show/entry/weak_observe
exec 4< $OQ/fn/livepatch_cmdline_proc_show/entry/weak_observe
cat /proc/cmdline > /dev/null
echo "cmdline_proc_show entries: $(oqcat - <&3 | wc -l)"
echo "livepatch_cmdline_proc_show entries: $(oqcat - <&4 | wc -l)"
step "disable and unload while observed"
echo 0 > $LP/livepatch_sample/enabled; settle livepatch_sample
cat /proc/cmdline
echo "cmdline_proc_show entries after disabling: $(oqcat - <&3 | wc -l)"
echo "livepatch_cmdline_proc_show entries after disabling: $(oqcat - <&4 | wc -l)"
exec 4<&-
rmmod livepatch_sample; echo "rmmod: $?"
ls $OQ/fn/livepatch_cmdline_proc_show 2>&1
exec 3<&-

step "dmesg"; dmesg | grep -i -E "bug|warn|livepatch|oqueue|Call Trace" | head -20
echo OQUEUE_LIVEPATCH_DONE
poweroff -f
