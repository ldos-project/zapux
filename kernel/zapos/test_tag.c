// SPDX-License-Identifier: GPL-2.0
/*
 * Test-only (CONFIG_ZAPOS_TEST): sets, their writers, and a function
 * between a replaceable and a writer, in another translation unit from the
 * replaceables (test_replaceable.c), so that only the call graph connects
 * them:
 *
 *   zapos_test_prot	protected, FREE: no replacement may write it; an
 *			arg-rewriter may reach it
 *   zapos_test_fifo	a cache whose order is its contents (SEMANTICORDER):
 *			no replacement, arg-rewriter or action may reach it,
 *			whatever its class
 *   zapos_test_sorted	reconstructible, kept sorted by key (DERIVED): a
 *			policy may write and reorder it; recovery rebuilds it
 *			and sorts it again
 */
#include <linux/compiler.h>
#include <linux/zapos.h>
#include <linux/sort.h>
#include <linux/string.h>

int zapos_test_elems[16];
ZAPOS_PROTECTED_VAR(zapos_test_prot, zapos_test_elems, ZAPOS_ORDER_FREE);

int zapos_test_queue[16];
int zapos_test_keys[16];

void zapos_test_store(int x);
void zapos_test_middle(int x);
void zapos_test_push(int x);
void zapos_test_insert(int x);

noinline void zapos_test_store(int x)
{
	WRITE_ONCE(zapos_test_elems[x & 15], x);
}
ZAPOS_WRITES(zapos_test_prot, zapos_test_store);

noinline void zapos_test_middle(int x)
{
	zapos_test_store(x + 1);
}

static void zapos_test_queue_purge(void)
{
	memset(zapos_test_queue, 0, sizeof(zapos_test_queue));
}
ZAPOS_CACHE_VAR(zapos_test_fifo, zapos_test_queue, ZAPOS_ORDER_SEMANTICORDER,
	       zapos_test_queue_purge);

noinline void zapos_test_push(int x)
{
	WRITE_ONCE(zapos_test_queue[x & 15], x);
}
ZAPOS_WRITES(zapos_test_fifo, zapos_test_push);

/* Nothing to rebuild the keys from: they are test data. */
static void zapos_test_keys_rebuild(void)
{
}

static int zapos_test_key_cmp(const void *a, const void *b)
{
	return *(const int *)a - *(const int *)b;
}

static void zapos_test_keys_resort(void)
{
	sort(zapos_test_keys, ARRAY_SIZE(zapos_test_keys), sizeof(int),
	     zapos_test_key_cmp, NULL);
}
ZAPOS_RECONSTRUCTIBLE_VAR(zapos_test_sorted, zapos_test_keys,
			 ZAPOS_ORDER_DERIVED(zapos_test_keys_resort),
			 zapos_test_keys_rebuild);

noinline void zapos_test_insert(int x)
{
	WRITE_ONCE(zapos_test_keys[x & 15], x);
}
ZAPOS_WRITES(zapos_test_sorted, zapos_test_insert);
