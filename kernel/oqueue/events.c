// SPDX-License-Identifier: GPL-2.0
/*
 * Trampolines for the defined OQueues in <linux/oqueue_events.h>. This file
 * is built with ftrace instrumentation, unlike the rest of kernel/oqueue, so
 * that the trampolines can be probed.
 */

#define OQUEUE_CREATE_EVENTS
#include <linux/oqueue_events.h>
