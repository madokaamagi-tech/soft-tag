/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_OBJECT_REUSE_H
#define _LINUX_OBJECT_REUSE_H

#include <linux/types.h>

struct object_reuse_pool;

/*
 * Research allocator, built with CONFIG_KASAN_HW_TAGS. All calls may sleep.
 * max_ranges counts physical backing ranges, including retired ranges retained
 * by page_alias; it is not a maximum number of objects or live allocations.
 * Requires MTE-capable hardware and enabled, synchronous hardware KASAN.
 */
struct object_reuse_pool *object_reuse_pool_create(unsigned int max_ranges);

/*
 * Return a zeroed, 16-byte-aligned, MTE-tagged pointer, or ERR_PTR(error).
 * Supported sizes: 1 .. PAGE_ALIAS_MAX_PAGES * PAGE_SIZE.
 * Use only the returned tagged pointer; do not remove its top-byte tag.
 * These allocations are NOT kmalloc allocations: do not call kfree on them,
 * use virt_to_phys, or pass them to interfaces requiring slab/linear memory.
 */
void *object_reuse_alloc(struct object_reuse_pool *pool, size_t bytes);

/*
 * NULL is accepted. Otherwise, supply the exact, still-live tagged base pointer.
 * The caller must stop all readers/writers before free. An error leaves ownership
 * with the caller: retain ptr and retry free, but do not dereference it again.
 */
int object_reuse_free(struct object_reuse_pool *pool, const void *ptr);

/*
 * Return -EBUSY while any objects remain live. Before successful destruction,
 * callers must also ensure no saved stale pointer can ever be used again.
 * Destruction releases reserved aliases and ends the stale-pointer guarantee.
 * Serialize destruction with all other calls; retain pool on any error.
 */
int object_reuse_pool_destroy(struct object_reuse_pool *pool);

#endif
