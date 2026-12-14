// SPDX-License-Identifier: GPL-2.0
/*
 * Contend on a priority-inheritance mutex: a holder thread keeps it for
 * hold_ms at a time while the main thread waits for it, ROUNDS times, so the
 * kernel's PI futex paths block and hand off.
 *
 * Usage: pi_contend [rounds] [hold_ms]
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t m;
static int rounds = 5, hold_ms = 20;
static pthread_barrier_t b;

static void *holder(void *arg __attribute__((unused)))
{
	for (int i = 0; i < rounds; i++) {
		pthread_mutex_lock(&m);
		pthread_barrier_wait(&b);	/* the waiter may now block */
		usleep(hold_ms * 1000);
		pthread_mutex_unlock(&m);
		pthread_barrier_wait(&b);	/* the waiter got the lock */
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_mutexattr_t ma;
	pthread_t t;

	if (argc > 1)
		rounds = atoi(argv[1]);
	if (argc > 2)
		hold_ms = atoi(argv[2]);
	pthread_mutexattr_init(&ma);
	pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT);
	pthread_mutex_init(&m, &ma);
	pthread_barrier_init(&b, NULL, 2);
	pthread_create(&t, NULL, holder, NULL);
	for (int i = 0; i < rounds; i++) {
		pthread_barrier_wait(&b);
		pthread_mutex_lock(&m);
		pthread_mutex_unlock(&m);
		pthread_barrier_wait(&b);
	}
	pthread_join(t, NULL);
	printf("pi_contend: %d rounds done\n", rounds);
	return 0;
}
