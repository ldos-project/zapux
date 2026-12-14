# SPDX-License-Identifier: GPL-2.0
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS ?= -static

all: oqcat app-signal-demo vm-test/pi_contend

oqcat: oqcat.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

app-signal-demo: app-signal-demo.c ../../samples/oqueue/oqueue_app_signal.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

vm-test/pi_contend: vm-test/pi_contend.c
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

clean:
	rm -f oqcat app-signal-demo vm-test/pi_contend

.PHONY: all clean
