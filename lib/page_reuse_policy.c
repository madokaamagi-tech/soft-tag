#include <linux/bitops.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kasan-enabled.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/page_alias.h>
#include <linux/prandom.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include <asm/barrier.h>
#include <asm/memory.h>
#include <asm/mte-kasan.h>
#include <asm/cpufeature.h>
#include <asm/pgtable.h>
#include <asm/set_memory.h>

#define PA_FULL ((u16)GENMASK(PAGE_ALIAS_COUNT - 1, 0))

struct pa_range {
	struct list_head node;
	struct page *pages[PAGE_ALIAS_MAX_PAGES];
	void *alias[PAGE_ALIAS_COUNT];
	unsigned int npages;
	u16 used_aliases;
	int active;
	bool live;
	bool retired;
	/* Original physical tags must survive our temporary ownership of pages. */
	u8 *saved_tags;
	bool tags_saved;
};

struct page_alias_pool {
	struct mutex lock;
	struct list_head ranges;
	unsigned int nr_ranges, max_ranges;
	bool closing;
	bool tagged; /* Opt-in: Normal-Tagged aliases for the object allocator. */
	bool eval_seeded;
	struct rnd_state eval_rng;
};

/*
 * pa_valid(...)
 * -> set_memory_valid(...)
 *   -> update PTE_VALID
 *   -> flush_tlb_kernel_range(start, end)
 */
static int pa_valid(struct pa_range *r, unsigned int alias, bool enable)
{
	return set_memory_valid((unsigned long)__tag_reset(r->alias[alias]), r->npages, enable);
}

/*
 * These helpers are research-only additions to the page backend. Snapshot the
 * original page_alloc/KASAN tags before the object layer changes them, then
 * restore them before returning the physical pages to page_alloc. Plain pools
 * never execute MTE instructions or allocate a tag snapshot.
 */
static void pa_save_tags(struct pa_range *r)
{
#ifdef CONFIG_KASAN_HW_TAGS
	unsigned int g, n = r->npages * PAGE_SIZE / 16;

	for (g = 0; g < n; g++)
		r->saved_tags[g] = mte_get_mem_tag((char *)r->alias[0] + g * 16);
	r->tags_saved = true;
#endif
}

static void pa_restore_tags(struct pa_range *r)
{
#ifdef CONFIG_KASAN_HW_TAGS
	unsigned int g, n = r->npages * PAGE_SIZE / 16;

	if (!r->tags_saved)
		return;
	for (g = 0; g < n; g++)
		mte_set_mem_tag_range((char *)r->alias[0] + g * 16, 16,
				      r->saved_tags[g], false);
	dsb(ish);
#endif
}

/*
 * Release resources only after an unpublished construction fails, or at
 * final pool shutdown after the caller guarantees no saved pointer can be used.
 */
static int pa_release(struct pa_range *r)
{
	unsigned int i;
	int ret;

	for (i = 0; i < PAGE_ALIAS_COUNT; i++) {
		if (!r->alias[i])
			continue;
		
		ret = pa_valid(r, i, true);
		if (ret)
			return ret;
	}
	/* All aliases are valid here; no stale pointer may be in use at shutdown. */
	pa_restore_tags(r);
	for (i = 0; i < PAGE_ALIAS_COUNT; i++) {
		if (r->alias[i]) {
			vunmap(r->alias[i]);
			r->alias[i] = NULL;
		}

	}
	for (i = 0; i < r->npages; i++) {
		if (!r->pages[i])
			continue;

		__free_page(r->pages[i]);
		r->pages[i] = NULL;
	}

	kfree(r->saved_tags);
	r->saved_tags = NULL;
	return 0;
}

static struct pa_range *pa_new_range(struct page_alias_pool *pool, unsigned int npages)
{
	struct pa_range *r;
	unsigned int i;
	int ret = -ENOMEM;

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) 
		return ERR_PTR(-ENOMEM);
	r->npages = npages;
	r->active = -1;

	list_add_tail(&r->node, &pool->ranges);
	pool->nr_ranges++;

	if (pool->tagged) {
		r->saved_tags = kmalloc(npages * PAGE_SIZE / 16, GFP_KERNEL);
		if (!r->saved_tags)
			goto failed;
	}

	for (i = 0; i < npages; i++) {
		r->pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!r->pages[i])
			goto failed;
	}
	
	for (i = 0; i < PAGE_ALIAS_COUNT; i++) {
		/* KASAN does not automatically retag these VM_MAP pages. */
		r->alias[i] = vmap(r->pages, npages, VM_MAP,
			pool->tagged ? pgprot_tagged(PAGE_KERNEL) : PAGE_KERNEL);
		if (!r->alias[i]) {
			ret = -ENOMEM;
			goto failed;
		}
		/* Capture once while alias 0 is valid, before the first lease. */
		if (pool->tagged && i == 0)
			pa_save_tags(r);
		ret = pa_valid(r, i, false);
		if (ret)
			goto failed;
	}
	return r;

failed:
	r->retired = true;
	if (!pa_release(r)) {
		list_del(&r->node);
		pool->nr_ranges--;
		kfree(r);
	}
	return ERR_PTR(ret);
}

static u32 pa_random_below(struct page_alias_pool *pool, u32 bound)
{
	u32 value, threshold;

	if (!pool->eval_seeded)
		return get_random_u32_below(bound);

	if (bound == 1)
		return 0;

	threshold = -bound % bound;

	do {
		value = prandom_u32_state(&pool->eval_rng);
	} while (value < threshold);

	return value % bound;
}

static void *pa_activate(struct page_alias_pool *pool, struct pa_range *r)
{
	unsigned int candidates[PAGE_ALIAS_COUNT];
	unsigned int count = 0, next;
	int ret, undo;

	for (next = 0; next < PAGE_ALIAS_COUNT; next++) 
		if (!(r->used_aliases & BIT(next)))
			candidates[count++] = next;

	if (!count) {
		r->retired = true;
		return ERR_PTR(-ENOSPC);
	}

	next = candidates[pa_random_below(pool, count)];

	r->used_aliases |= BIT(next);

	ret = pa_valid(r, next, true);
	if (ret) {
		 undo = pa_valid(r, next, false);
		 r->active = undo ? (int)next : -1;
		 r->retired = true;
		 return ERR_PTR(ret);
	}
	
	memset(r->alias[next], 0, (size_t)r->npages * PAGE_SIZE);
	r->active = next;
	r->live = true;
	return r->alias[next];
}

struct page_alias_pool *page_alias_pool_create(unsigned int max_ranges)
{
	struct page_alias_pool *pool;
	int ret;

	if (!max_ranges)
		return ERR_PTR(-EINVAL);
	ret = wait_for_random_bytes();
	if (ret)
		return ERR_PTR(ret);
	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool)
		return ERR_PTR(-ENOMEM);
	mutex_init(&pool->lock);
	INIT_LIST_HEAD(&pool->ranges);
	pool->max_ranges = max_ranges;

	return pool;
}

/*
 * Ordinary page_alias_pool_create() and its seeded test variant retain their
 * existing PAGE_KERNEL behavior. The object allocator owns a separate tagged
 * pool: merely setting pointer/allocation tags on PAGE_KERNEL mappings does
 * not enable MTE checking on those aliases.
 */
struct page_alias_pool *page_alias_pool_create_tagged(unsigned int max_ranges)
{
#ifdef CONFIG_KASAN_HW_TAGS
	struct page_alias_pool *pool;

	if (!kasan_hw_tags_enabled() || !system_supports_mte())
		return ERR_PTR(-EOPNOTSUPP);
	pool = page_alias_pool_create(max_ranges);
	if (!IS_ERR(pool))
		pool->tagged = true;
	return pool;
#else
	return ERR_PTR(-EOPNOTSUPP);
#endif
}

struct page_alias_pool *
page_alias_pool_create_seeded_for_test(unsigned int max_ranges, u64 seed)
{
	struct page_alias_pool *pool;

	pool = page_alias_pool_create(max_ranges);
	if (IS_ERR(pool))
		return pool;

	prandom_seed_state(&pool->eval_rng, seed);
	pool->eval_seeded = true;

	return pool;
}

void *page_alias_alloc(struct page_alias_pool *pool, size_t bytes)
{
	struct pa_range *r;
	unsigned int npages;
	void *ptr;

	if (IS_ERR_OR_NULL(pool) || !bytes || bytes > PAGE_ALIAS_MAX_PAGES * (size_t) PAGE_SIZE)
		return ERR_PTR(-EINVAL);
	npages = DIV_ROUND_UP(bytes, PAGE_SIZE);

	mutex_lock(&pool->lock);
	if (pool->closing) {
		ptr = ERR_PTR(-ESHUTDOWN);
		goto out;
	}

	list_for_each_entry(r, &pool->ranges, node) {
		if (r->live || r->retired || r->npages != npages)
			continue;
		if (r->used_aliases == PA_FULL) {
			r->retired = true;
			continue;
		}
		ptr = pa_activate(pool, r);
		goto out;
	}

	if (pool->nr_ranges >= pool->max_ranges) {
		ptr = ERR_PTR(-ENOSPC);
		goto out;
	}
	r = pa_new_range(pool, npages);
	ptr = IS_ERR(r) ? (void *)r : pa_activate(pool, r);
out:
	mutex_unlock(&pool->lock);
	return ptr;
}

int page_alias_free(struct page_alias_pool *pool, const void *ptr)
{
	struct pa_range *r;
	const void *base;
	int ret = -EINVAL;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	if (!ptr)
		return 0;

	base = __tag_reset(ptr);
	mutex_lock(&pool->lock);
	if (pool->closing) {
		ret = -ESHUTDOWN;
		goto out;
	}

	list_for_each_entry(r, &pool->ranges, node) {
		if (!r->live || base != __tag_reset(r->alias[r->active]))
			continue;

		ret = pa_valid(r, r->active, false);
		if (ret) {
			r->retired = true;
			goto out;
		}

		r->active = -1;
		r->live = false;
		if (r->used_aliases == PA_FULL)
			r->retired = true;

		goto out;
	}
out:
	mutex_unlock(&pool->lock);
	return ret;
}

int page_alias_pool_destroy(struct page_alias_pool *pool)
{
	struct pa_range *r, *tmp;
	int ret = 0;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	mutex_lock(&pool->lock);

	list_for_each_entry(r, &pool->ranges, node) {
		if (r->live) {
			ret = -EBUSY;
			goto out;
		}
	}

	pool->closing = true;
	list_for_each_entry_safe(r, tmp, &pool->ranges, node) {
		ret = pa_release(r);
		if (ret)
			goto out;
		list_del(&r->node);
		pool->nr_ranges--;
		kfree(r);
	}
out:
	mutex_unlock(&pool->lock);
	if (!ret) {
		mutex_destroy(&pool->lock);
		kfree(pool);
	}
	return ret;
}

