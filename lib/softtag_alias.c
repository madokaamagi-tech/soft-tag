#include <linux/errno.h>
#include <linux/interrupt.h>
#include <linux/kasan.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/panic.h>
#include <linux/softtag_alias.h>
#include <linux/softtag_alias_test.h>
#include <linux/softtag_history.h>
#include <linux/vmalloc.h>

#include <asm/mte-kasan.h>
#include <asm/pgtable.h>
#include <asm/set_memory.h>

#define ALIAS_COUNT	16
#define ALIAS_PAGES	4
#define ALIAS_OBJECTS	128

struct alias_page {
	struct page *page;
	void *aliases[ALIAS_COUNT];
	unsigned int used;
	unsigned int live;
	bool active;
	bool exposed;	/* an alias from this page has been returned to the caller */
};

struct alias_object {
	void *base;	/* the address without a tag */
	void *raw;	/* the address with an MTE tag */
	struct alias_page *page;
	bool published;	/* passed to the user */
};

static DEFINE_MUTEX(alias_lock);
static struct kmem_cache *alias_cache;
static struct alias_page pages[ALIAS_PAGES];
static struct alias_object objects[ALIAS_OBJECTS];
static unsigned int nr_pages, nr_objects;
static bool stopped;
static unsigned int page_limit = ALIAS_PAGES;
static unsigned int object_limit = ALIAS_OBJECTS;
static unsigned int generation_limit = ALIAS_COUNT;
static enum softtag_alias_inject inject_point;
static unsigned int inject_skip;
static struct softtag_alias_stats stats;

/* 
 * Decides whether to cause a fault or not. 
 * point represents the operation being tested.
 */
static bool alias_inject(enum softtag_alias_inject point)
{
	if (inject_point != point)
		return false;
	if (inject_skip) {
		inject_skip--;
		return false;
	}
	inject_point = SAT_INJECT_NONE;
	return true;
}

static void alias_failure(enum softtag_alias_reason reason, bool stop)
{
	stats.failures++;
	stats.reason = reason;
	stopped |= stop;
	pr_info("SOFTTAG_ALIAS reason=%u stopped=%u failures=%llu\n",
			reason, stopped, stats.failures);
}

int softtag_alias_test_limits(unsigned int npage, unsigned int nobject, unsigned int ngen)
{
	int ret = 0;

	mutex_lock(&alias_lock);
	if (alias_cache || nr_pages || nr_objects)
		ret = -EBUSY;
	else if (npage > ALIAS_PAGES || !nobject || nobject > ALIAS_OBJECTS ||
			!ngen || ngen > ALIAS_COUNT)
		ret = -EINVAL;
	else {
		page_limit = npage;
		object_limit = nobject;
		generation_limit = ngen;
	}
	mutex_unlock(&alias_lock);
	return ret;
}

/* Set when the check fails */
int softtag_alias_test_inject(enum softtag_alias_inject point, unsigned int skip)
{
	int ret = 0;

	mutex_lock(&alias_lock);
	if (point < SAT_INJECT_RAW || point > SAT_INJECT_PUBLISH)
		ret = -EINVAL;
	else if (inject_point != SAT_INJECT_NONE || stopped)
		ret = -EBUSY;
	else {
		inject_point = point;
		inject_skip = skip;
	}
	mutex_unlock(&alias_lock);
	return ret;
}

void softtag_alias_test_stats(struct softtag_alias_stats *out)
{
	unsigned int i;

	mutex_lock(&alias_lock);
	*out = stats;
	out->pages = nr_pages;
	out->objects = nr_objects;
	out->stopped = stopped;
	out->live = 0;
	for (i = 0; i < nr_pages; i++)
		out->live += pages[i].live;
	mutex_unlock(&alias_lock);
}

/* Register a cache to enable both tag history tracking and page aliasing */
int softtag_alias_register(struct kmem_cache *cache)
{
	int ret;
	
	if (!kasan_hw_tags_enabled() || system_uses_mte_async_or_asymm_mode())
		return -EOPNOTSUPP;
	mutex_lock(&alias_lock);
	ret = softtag_history_register(cache);
	if (!ret)
		smp_store_release(&alias_cache, cache);
	mutex_unlock(&alias_lock);
	return ret;
}

/* Check if the target cache is the same as the argument and is registered */
bool softtag_alias_cache(const struct kmem_cache *cache)
{
	struct kmem_cache *target = smp_load_acquire(&alias_cache);
	
	return target && target == cache;
}

/* Find the alias range containing the target pointer */
static struct alias_page *alias_lookup(const void *ptr,
					unsigned int *generation,
					unsigned long *offset)
{
	unsigned long address = (unsigned long)kasan_reset_tag(ptr);
	unsigned long start;
	unsigned int i, g, count = smp_load_acquire(&nr_pages);
	void *aliases;

	for (i = 0; i < count; i++) {
		for (g = 0; g < ALIAS_COUNT; g++) {
			aliases = READ_ONCE(pages[i].aliases[g]);
			if (!aliases)
				continue;

			start = (unsigned long)kasan_reset_tag(aliases);

			if (address >= start && address - start < PAGE_SIZE) {
				*generation = g;
				*offset = address - start;
				return &pages[i];
			}
		}
	}
	
	return NULL;
}

bool softtag_alias_address(const void *ptr)
{
	unsigned int generation;
	unsigned long offset;

	if (!smp_load_acquire(&alias_cache) || !ptr || !is_vmalloc_addr(ptr))
		return false;

	return alias_lookup(ptr, &generation, &offset) != NULL;
}

static struct alias_object *alias_find(void *base)
{
	unsigned int i;

	for (i = 0; i < nr_objects; i++)
		if (objects[i].base == base)
			return &objects[i];

	return NULL;
}

static int alias_valid(void *aliases, bool enable)
{
	return set_memory_valid((unsigned long)kasan_reset_tag(aliases), 1, enable);
}

/* Only aliases that have never been published may be unmapped. */
static void alias_discard(struct alias_page *p)
{
	unsigned int i;
	void *alias;

	if (p->exposed || p->live)
		panic("SOFTTAG_ALIAS: discard of published VA\n");
	for (i = 0; i < ALIAS_COUNT; i++) {
		alias = READ_ONCE(p->aliases[i]);
		if (!alias) 
			continue;
		if (alias_valid(alias, true))
			panic("SOFTTAG_ALIAS: unpublished alias restore failed\n");
		WRITE_ONCE(p->aliases[i], NULL);
		vunmap(kasan_reset_tag(alias));
		stats.unmaps++;
	}
	p->page = NULL;
	p->used = 0;
	p->live = 0;
	p->active = false;
	p->exposed = false;
}

/* 
 * Get the alias info of raw 
 * If it doesn't exist, create 16 new aliases
 */
static struct alias_page *alias_get_page(void *raw)
{
	struct page *page = virt_to_head_page(kasan_reset_tag(raw));
	struct alias_page *p;
	unsigned int i;
	void *alias;

	for (i = 0; i < nr_pages; i++)
		if (pages[i].page == page)
			return &pages[i];	
	if (compound_order(page)) {
		alias_failure(SAT_ORDER, true);
		return NULL;
	}		
	if (nr_pages == page_limit) {
		alias_failure(SAT_PAGE_LIMIT, true);
		return NULL;
	}
	
	p = &pages[nr_pages];
	p->page = page;

	for (i = 0; i < ALIAS_COUNT; i++) {
		alias = alias_inject(SAT_INJECT_VMAP) ? NULL :
			vmap(&page, 1, VM_MAP, pgprot_tagged(PAGE_KERNEL));
		if (!alias) {
			alias_failure(SAT_VMAP, true);
			alias_discard(p);
			return NULL;
		}
		WRITE_ONCE(p->aliases[i], alias);
		stats.maps++;
		if (alias_valid(alias, false)) {
			alias_failure(SAT_VMAP, true);
			alias_discard(p);
			return NULL;
		}
	}
	/* Publish the page only after all its alias mappings are ready. */
	smp_store_release(&nr_pages, nr_pages + 1);
	return p;
}

/*
 * Invalidate aliases and flush TLB after the last object is freed.
 * Return the tag exhausted regions to SLUB.
 */
static void alias_close(struct alias_page *p, unsigned long caller)
{
	void *held;

	if (alias_valid(p->aliases[p->used - 1], false))
		panic("SOFTTAG_ALIAS: old alias invalidation failed\n");

	p->active = false;
	stats.closes++;

	pr_info("SOFTTAG_ALIAS close generation=%u live=0\n", p->used - 1);

	if (p->used == generation_limit) {
		alias_failure(SAT_GENERATION_LIMIT, true);
		return;
	}

	softtag_history_reset_page(p->page);

	while ((held = softtag_history_take_held(p->page)))
		softtag_slub_release_held(alias_cache, held, caller);
}

void *softtag_alias_alloc(struct kmem_cache *cache, gfp_t flags,
				unsigned long caller)
{
	struct alias_object *object;
	struct alias_page *p = NULL;
	void *raw, *result = NULL;
	unsigned long offset;

	if (!gfpflags_allow_blocking(flags) || 
	    in_interrupt() || irqs_disabled() || in_atomic())
		return NULL;

	mutex_lock(&alias_lock);

	if (stopped)
		goto out;

	raw = alias_inject(SAT_INJECT_RAW) ? NULL :
		softtag_slub_alloc_raw(cache, flags, caller);
	if (!raw) {
		alias_failure(SAT_RAW, false);
		goto out;
	}
	stats.raw_allocs++;

	object = alias_find(kasan_reset_tag(raw));
	/* A full table still permits reuse of an already tracked address. */
	if (!object && nr_objects == object_limit) {
		alias_failure(SAT_OBJECT_LIMIT, true);
		goto rollback;
	}

	p = alias_get_page(raw);
	if (!p)
		goto rollback;

	if (!p->active) {
		if (p->used == generation_limit) {
			alias_failure(SAT_GENERATION_LIMIT, true);
			goto rollback;
		}

		if (alias_inject(SAT_INJECT_ACTIVATE) ||
		    alias_valid(p->aliases[p->used], true)) {
			if (alias_valid(p->aliases[p->used], false))
				panic("SOFTTAG_ALIAS: activation rollback failed\n");
			alias_failure(SAT_ACTIVATE, true);
			goto rollback;
		}

		p->used++;
		p->active = true;
	}

	if (alias_inject(SAT_INJECT_PUBLISH)) {
		alias_failure(SAT_PUBLISH, true);
		goto rollback;
	}

	if (!object) {
		object = &objects[nr_objects++];
		object->base = kasan_reset_tag(raw);
		object->page = p;
	}

	if (object->published)
		panic("SOFTTAG_ALIAS: duplicate live allocation\n");

	object->raw = raw;
	object->published = true;
	p->live++;
	p->exposed = true;

	offset = (unsigned long)object->base & (PAGE_SIZE - 1);

	result = (void *)arch_kasan_set_tag(
			(char *)p->aliases[p->used - 1] + offset,
			arch_kasan_get_tag(raw));

	goto out;

rollback:
	softtag_slub_free_raw(cache, raw, caller);
	if (!softtag_history_freed(raw))
		panic("SOFTTAG_ALIAS: rollback did not complete history hook\n");
	stats.rollbacks++;

	if (p && !p->exposed) {
		if (p != &pages[nr_pages - 1])
			panic("SOFTTAG_ALIAS: unexpected unpublished page\n");
		smp_store_release(&nr_pages, nr_pages - 1);
		alias_discard(p);
	} else if (p && p->active && !p->live) {
		alias_close(p, caller);
	}

out:
	if (!result)
		stats.null_returns++;
	mutex_unlock(&alias_lock);
	return result;
}

void softtag_alias_free(struct kmem_cache *cache, void *ptr, unsigned long caller)
{
	struct alias_object *object;
	struct alias_page *p;
	unsigned int generation;
	unsigned long offset;
	void *base;

	if (!ptr)
		return;

	if (in_interrupt() || irqs_disabled() || in_atomic()) {
		pr_err("SOFTTAG_ALIAS free rejected: requires sleepable context\n");
		return;
	}

	mutex_lock(&alias_lock);

	p = alias_lookup(ptr, &generation, &offset);

	if (cache != alias_cache || !p || !p->active || generation != p->used - 1)
		goto rejected;

	base = (char *)kasan_reset_tag(page_address(p->page)) + offset;
	object = alias_find(base);

	if (!object || !object->published || object->page != p ||
	    arch_kasan_get_tag(ptr) != arch_kasan_get_tag(object->raw))
		goto rejected;

	softtag_slub_free_raw(cache, object->raw, caller);

	if (!softtag_history_freed(object->raw))
		panic("SOFTTAG_ALIAS: free did not complete KASAN history hook\n");

	object->published = false;

	if (!--p->live)
		alias_close(p, caller);
	
	mutex_unlock(&alias_lock);
	return;

rejected:
	pr_err("SOFTTAG_ALIAS free rejected: stale, tag, base or cache ptr=%px\n",
	       ptr);
	mutex_unlock(&alias_lock);
}

int softtag_alias_info(const void *ptr, struct softtag_alias_info *info)
{
	struct alias_object *object;
	struct alias_page *p;
	unsigned long offset;
	int ret = -ENOENT;

	mutex_lock(&alias_lock);

	p = alias_lookup(ptr, &info->generation, &offset);

	if (p) {
		info->base = (unsigned long)kasan_reset_tag(page_address(p->page)) + offset;
		info->live = p->live;

		object = alias_find((void *)info->base);

		if (object)
			ret = softtag_history_read(object->raw, &info->used, &info->held);
	}

	mutex_unlock(&alias_lock);
	return ret;
}

