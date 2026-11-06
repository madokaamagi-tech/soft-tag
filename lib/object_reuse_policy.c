// SPDX-License-Identifier: GPL-2.0
/*
 * Non-evaluating object-tag reuse allocator layered over page_reuse_policy.c.
 * There is deliberately no initcall, fault probe, trial loop, or seed option.
 *
 * xv6 correspondence:
 *   used_granules[]    -> occupied bitmap: cleared when an object is freed
 *   used_object_tags[] -> history[]: NOT cleared on an ordinary object free
 *   alloc_vpa_page()   -> page_alias_alloc(): supplies a never-reused alias
 *
 * Each 16-byte granule remembers every LIVE tag previously issued there during
 * the current alias lifetime. A new object's tag must be absent from the UNION
 * of the histories of ALL its granules. This handles differently sized and
 * partially overlapping objects, not just repeated equal-size allocations.
 *
 * The page backend owns physical pages and all 16 VA reservations. When the
 * last small object leaves a page, the backend invalidates the whole alias.
 * Only after a fresh alias is obtained may object history be reset: stale
 * pointers then fail address translation even if their MTE tag is issued again.
 *
 * This implements object HISTORY, like xv6 eval/objhist.c's history-only path.
 * The generic xv6 allocator also excludes live neighbors' tags. That is a
 * separate spatial policy and is deliberately not combined with this policy.
 */
#include <linux/bitmap.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kasan-enabled.h>
#include <linux/kasan-tags.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/object_reuse.h>
#include <linux/page_alias.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>

#include <asm/barrier.h>
#include <asm/memory.h>
#include <asm/mte-kasan.h>

#define OR_GRANULE_SIZE 16U
#define OR_GRANULES (PAGE_SIZE / OR_GRANULE_SIZE)
/* Linux uses F0..FD for live tags: logical tags 0..13, including zero. */
#define OR_NR_TAGS (KASAN_TAG_MAX - KASAN_TAG_MIN + 1)
#define OR_LIVE_MASK ((u16)GENMASK(OR_NR_TAGS - 1, 0))

struct or_small_page {
	struct list_head node;
	void *raw;                 /* Allocator-private native FF pointer. */
	unsigned int live_objects;
	bool draining;             /* Failed last-object unmap: retry free only. */
	DECLARE_BITMAP(occupied, OR_GRANULES);
	u16 history[OR_GRANULES];
};

struct or_object {
	struct list_head node;
	void *ptr;                 /* Exact tagged value returned to the caller. */
	void *raw;                 /* Dedicated page lease for a large object. */
	struct or_small_page *page; /* NULL means a dedicated large object. */
	unsigned int first, ngrans;
	size_t rounded;
	bool free_retagged;         /* Do not STG again after a partial unmap. */
};

struct object_reuse_pool {
	struct mutex lock;
	struct page_alias_pool *backing;
	struct list_head pages;
	struct list_head objects;
	bool closing;
};

/*
 * Internal raw pointers have top byte FF. With this kernel's TCR_TCMA1 setting,
 * these accesses bypass the tag check. Never return raw to a consumer.
 * Use the existing architecture helper only after the MTE capability check in
 * create(); it accepts the FULL KASAN tag byte, not just a logical nibble.
 */
static void or_set_tags(void *raw, size_t bytes, u8 full_tag)
{
	mte_set_mem_tag_range(raw, bytes, full_tag, false);
	dsb(ish);
}

static void *or_tagged(void *raw, unsigned int tag)
{
	return (void *)__tag_set(raw, KASAN_TAG_MIN + tag);
}

/* -1 means tag exhaustion for this particular free interval. */
static int or_choose_tag(struct or_small_page *page, unsigned int first,
			 unsigned int ngrans)
{
	u16 used = 0;
	u8 candidates[OR_NR_TAGS];
	unsigned int i, n = 0;

	for (i = first; i < first + ngrans; i++)
		used |= page->history[i];
	for (i = 0; i < OR_NR_TAGS; i++)
		if (!(used & BIT(i)))
			candidates[n++] = i;
	return n ? candidates[get_random_u32_below(n)] : -1;
}

/*
 * First-fit placement, random selection among unused tags. Exhausting the tag
 * set in one hole does NOT justify forgetting history: try another hole/page.
 * This is the same placement rule as xv6 find_free_range_with_tag().
 */
static int or_find_hole(struct or_small_page *page, unsigned int ngrans,
			int *tag)
{
	unsigned int first;

	for (first = 0; first + ngrans <= OR_GRANULES; first++) {
		if (find_next_bit(page->occupied, first + ngrans, first) <
		    first + ngrans)
			continue;
		*tag = or_choose_tag(page, first, ngrans);
		if (*tag >= 0)
			return first;
	}
	return -1;
}

/*
 * Reuse an inactive metadata record, but obtain its actual alias from the page
 * policy. It may have different backing pages; either way the VA is fresh.
 * Never rotate/revoke a page that still contains other live objects.
 */
static struct or_small_page *or_new_small_page(struct object_reuse_pool *pool)
{
	struct or_small_page *page, *idle = NULL;
	bool added = false;
	void *raw;

	list_for_each_entry(page, &pool->pages, node) {
		if (!page->raw) {
			idle = page;
			break;
		}
	}
	if (!idle) {
		idle = kzalloc(sizeof(*idle), GFP_KERNEL);
		if (!idle)
			return ERR_PTR(-ENOMEM);
		added = true;
	}
	raw = page_alias_alloc(pool->backing, PAGE_SIZE);
	if (IS_ERR(raw)) {
		if (added)
			kfree(idle);
		return raw;
	}

	/*
	 * All unused granules start with Linux's free tag FE (logical 14).
	 * xv6 used free tag 0; this allocator allows zero as a live tag.
	 * Reset history ONLY here, after obtaining the fresh page alias.
	 */
	or_set_tags(raw, PAGE_SIZE, KASAN_TAG_INVALID);
	bitmap_zero(idle->occupied, OR_GRANULES);
	memset(idle->history, 0, sizeof(idle->history));
	idle->live_objects = 0;
	idle->draining = false;
	idle->raw = raw;
	if (added)
		list_add_tail(&idle->node, &pool->pages);
	return idle;
}

struct object_reuse_pool *object_reuse_pool_create(unsigned int max_ranges)
{
	struct object_reuse_pool *pool;
	struct page_alias_pool *backing;

	/*
	 * Immediate fault experiments require synchronous checking. The tagged
	 * backend additionally checks the MTE capability and enabled KASAN.
	 */
	if (!kasan_hw_tags_enabled() || system_uses_mte_async_or_asymm_mode())
		return ERR_PTR(-EOPNOTSUPP);
	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool)
		return ERR_PTR(-ENOMEM);
	backing = page_alias_pool_create_tagged(max_ranges);
	if (IS_ERR(backing)) {
		kfree(pool);
		return (void *)backing;
	}
	pool->backing = backing;
	mutex_init(&pool->lock);
	INIT_LIST_HEAD(&pool->pages);
	INIT_LIST_HEAD(&pool->objects);
	return pool;
}

void *object_reuse_alloc(struct object_reuse_pool *pool, size_t bytes)
{
	struct or_small_page *page = NULL, *candidate;
	struct or_object *obj;
	unsigned int ngrans, i;
	int first = -1, tag = -1;
	void *raw, *result;

	/* Check the size before rounding to avoid overflow in ALIGN. */
	if (IS_ERR_OR_NULL(pool) || !bytes ||
	    bytes > PAGE_ALIAS_MAX_PAGES * (size_t)PAGE_SIZE)
		return ERR_PTR(-EINVAL);
	obj = kzalloc(sizeof(*obj), GFP_KERNEL);
	if (!obj)
		return ERR_PTR(-ENOMEM);
	obj->rounded = ALIGN(bytes, OR_GRANULE_SIZE);
	mutex_lock(&pool->lock);
	if (pool->closing) {
		result = ERR_PTR(-ESHUTDOWN);
		goto failed;
	}

	if (bytes > PAGE_SIZE) {
		/*
		 * A large object owns a dedicated lease covering 2..8 pages.
		 * Its next generation ALWAYS receives a fresh alias, so persistent
		 * object history on that dedicated range adds no reuse protection.
		 * The unused tail remains poisoned; no other object shares it.
		 */
		raw = page_alias_alloc(pool->backing, bytes);
		if (IS_ERR(raw)) {
			result = raw;
			goto failed;
		}
		or_set_tags(raw, PAGE_ALIGN(bytes), KASAN_TAG_INVALID);
		tag = get_random_u32_below(OR_NR_TAGS);
		obj->raw = raw;
	} else {
		ngrans = obj->rounded / OR_GRANULE_SIZE;
		list_for_each_entry(candidate, &pool->pages, node) {
			if (!candidate->raw || candidate->draining)
				continue;
			first = or_find_hole(candidate, ngrans, &tag);
			if (first >= 0) {
				page = candidate;
				break;
			}
		}
		if (!page) {
			page = or_new_small_page(pool);
			if (IS_ERR(page)) {
				result = (void *)page;
				goto failed;
			}
			/* Fresh page: every granule is free and every tag unused. */
			first = 0;
			tag = or_choose_tag(page, first, ngrans);
		}
		bitmap_set(page->occupied, first, ngrans);
		for (i = first; i < first + ngrans; i++)
			page->history[i] |= BIT(tag);
		page->live_objects++;
		obj->page = page;
		obj->first = first;
		obj->ngrans = ngrans;
		raw = (char *)page->raw + first * OR_GRANULE_SIZE;
	}

	/* No fallible operation follows the metadata/history commit above. */
	or_set_tags(raw, obj->rounded, KASAN_TAG_MIN + tag);
	obj->ptr = or_tagged(raw, tag);
	memset(obj->ptr, 0, obj->rounded);
	list_add_tail(&obj->node, &pool->objects);
	result = obj->ptr;
	mutex_unlock(&pool->lock);
	return result;
failed:
	mutex_unlock(&pool->lock);
	kfree(obj);
	return result;
}

int object_reuse_free(struct object_reuse_pool *pool, const void *ptr)
{
	struct or_object *obj;
	struct or_small_page *page;
	void *raw;
	int ret = -EINVAL;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	if (!ptr)
		return 0;
	mutex_lock(&pool->lock);
	if (pool->closing) {
		ret = -ESHUTDOWN;
		goto out;
	}

	list_for_each_entry(obj, &pool->objects, node) {
		/*
		 * Do NOT strip the pointer tag here. A stale pointer with an old
		 * tag must not be allowed to free a newer object at the same VA.
		 */
		if (obj->ptr != ptr)
			continue;
		page = obj->page;
		raw = page ? (char *)page->raw +
			obj->first * OR_GRANULE_SIZE : obj->raw;
		if (!obj->free_retagged) {
			or_set_tags(raw, obj->rounded, KASAN_TAG_INVALID);
			obj->free_retagged = true;
		}

		if (!page || page->live_objects == 1) {
			if (page)
				page->draining = true;
			ret = page_alias_free(pool->backing,
					      page ? page->raw : obj->raw);
			/*
			 * PTE invalidation can fail after partial progress. Keep
			 * metadata and occupancy for retry; do not STG the alias
			 * again, and do not allocate other objects into that page.
			 */
			if (ret)
				goto out;
			if (page) {
				page->raw = NULL;
				page->draining = false;
			}
		}
		if (page) {
			bitmap_clear(page->occupied, obj->first, obj->ngrans);
			page->live_objects--;
			/* Keep history[]: clearing it here reintroduces tag reuse. */
		}
		list_del(&obj->node);
		kfree(obj);
		ret = 0;
		goto out;
	}
out:
	mutex_unlock(&pool->lock);
	return ret;
}

int object_reuse_pool_destroy(struct object_reuse_pool *pool)
{
	struct or_small_page *page, *tmp;
	int ret;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	mutex_lock(&pool->lock);
	if (!list_empty(&pool->objects)) {
		ret = -EBUSY;
		goto out;
	}
	pool->closing = true;
	/*
	 * All page leases have already been freed with their last object.
	 * The caller must also quiesce all stale pointers before this call:
	 * the backend briefly restores aliases for vunmap, then releases VAs.
	 */
	ret = page_alias_pool_destroy(pool->backing);
	if (ret)
		goto out;
	list_for_each_entry_safe(page, tmp, &pool->pages, node) {
		list_del(&page->node);
		kfree(page);
	}
out:
	mutex_unlock(&pool->lock);
	if (!ret) {
		mutex_destroy(&pool->lock);
		kfree(pool);
	}
	return ret;
}
