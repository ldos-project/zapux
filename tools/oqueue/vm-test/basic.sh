#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Functional checks of oqueuefs and function OQueues. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t tracefs none /sys/kernel/tracing
OQ=/sys/kernel/oqueue
step() { echo; echo "=== $* ==="; }
step mount; mount -t oqueue none $OQ && ls -la $OQ
step "fn count"; time ls $OQ/fn | wc -l; ls $OQ/fn | grep -x -e vfs_read -e ksys_read -e do_sys_openat2
step "ls fn/ksys_read"; ls -la $OQ/fn/ksys_read $OQ/fn/ksys_read/entry
step "missing fn"; ls $OQ/fn/not_a_real_function 2>&1; ls $OQ/fn/ksys_read/bogus 2>&1
step "duplicate names"; grep -e instances -e function $OQ/fn/t_next/entry/metadata.yaml
step "strong_functions"; cat $OQ/strong_functions
step "weak-only function"; ls $OQ/fn/ksys_read/entry; grep strong_observable $OQ/fn/ksys_read/entry/metadata.yaml
cat $OQ/fn/ksys_read/entry/strong_observe 2>&1 | head -1
step metadata; cat $OQ/fn/vfs_read/entry/metadata.yaml
step "btf: signed return"; exec 3< $OQ/fn/do_sys_openat2/exit/weak_observe
cat /nonexistent 2>/dev/null; oqcat - <&3 | grep -m1 '"ret":-2'; exec 3<&-
grep -e prototype -e ret: $OQ/fn/do_sys_openat2/exit/metadata.yaml
step "btf: handle_mm_fault"; cat $OQ/fn/handle_mm_fault/entry/metadata.yaml | sed -n '/prototype/,$p'
timeout 5 oqcat -n 1 $OQ/fn/handle_mm_fault/entry/strong_observe & sleep 0.3; ls / >/dev/null; wait
step "btf: edge cases"
for f in _printk do_mmap; do grep -e prototype -e truncated -e "name:" $OQ/fn/$f/entry/metadata.yaml; done
grep -e prototype -e ret: $OQ/fn/ns_to_timespec64/exit/metadata.yaml
step "strong entry"; oqcat -n 2 $OQ/fn/vfs_read/entry/strong_observe & sleep 0.5; dd if=/proc/version of=/dev/null 2>/dev/null; wait
step "strong exit"; oqcat -n 2 $OQ/fn/vfs_read/exit/strong_observe & sleep 0.5; dd if=/proc/version of=/dev/null 2>/dev/null; wait
step "metadata after detach"; cat $OQ/fn/vfs_read/exit/metadata.yaml
step "weak"; exec 3< $OQ/fn/do_sys_openat2/entry/weak_observe
for i in 1 2 3 4 5; do dd if=/proc/version of=/dev/null 2>/dev/null; done
oqcat - <&3 | wc -l; echo "second read (expect 0):"; oqcat - <&3 | wc -l
dd if=/etc/hostname of=/dev/null 2>/dev/null; echo "after one more open (expect >=1):"; oqcat - <&3 | wc -l
cat $OQ/fn/do_sys_openat2/entry/metadata.yaml | grep attached
exec 3<&-
step "weak cursors"; W=$OQ/fn/read_zero/entry/weak_observe; exec 3< $W
dd if=/dev/zero of=/dev/null bs=1 count=3000 2>/dev/null
echo "lines (expect 1024): $(oqcat - <&3 2>/tmp/missed | wc -l)"; cat /tmp/missed
echo "recent 3: $(oqcat -r 3 $W | wc -l)"
timeout 5 oqcat -f -r 0 -n 2 $W > /tmp/follow & sleep 0.5
dd if=/dev/zero of=/dev/null bs=1 count=2 2>/dev/null; wait; echo "follow got (expect 2): $(wc -l < /tmp/follow)"
exec 3<&-
step "revoke"; { for i in $(seq 400); do ls -R /sys/kernel/mm >/dev/null 2>&1; done; timeout 5 oqcat - | wc -l; } < $OQ/fn/handle_mm_fault/entry/strong_observe
grep -e revocations -e attached $OQ/fn/handle_mm_fault/entry/metadata.yaml
step "dmesg"; dmesg | grep -i -E "bug|warn|kasan|lockdep|circular|rcu.*stall|soft lockup|hung|Call Trace" | head -20
echo OQUEUE_TEST_DONE
poweroff -f
