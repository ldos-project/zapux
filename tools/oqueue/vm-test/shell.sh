#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Interactive shell with oqueuefs mounted and the sample module loaded.
# Run via: run.sh KERNEL_TREE shell.sh   (quit: exit, or Ctrl-A X)
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t tracefs none /sys/kernel/tracing
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
[ -f /oqueue_sample.ko ] && insmod /oqueue_sample.ko
cat <<'HELP'

oqueuefs is mounted at /sys/kernel/oqueue ($OQ). Try:
  cat $OQ/strong_functions
  cat $OQ/fn/vfs_write/entry/metadata.yaml
  oqcat -n 5 $OQ/fn/handle_mm_fault/entry/strong_observe & ls >/dev/null
  oqcat -n 3 $OQ/fn/vfs_write/exit/strong_observe
  oqcat -r 5 $OQ/samples/oqueue/ticks/weak_observe
  oqcat -f -r 0 $OQ/fn/do_sys_openat2/exit/weak_observe &   # then: ls /nope
Exit the shell to power off.

HELP
export OQ PS1='oqvm# '
setsid cttyhack sh
poweroff -f
