#include <linux/errno.h>
#include <linux/interrupt.h>
#include <linux/kasan.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/panic.h>
#include <linux/softtag_alias.h>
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

/* Register a cache to enable both tag history tracking and page aliasing */
int softtag_alias_register(struct kmem_cache *cache)
{
	int ret;
	
	if (!kasan_hw_tags_enabled() ||
	    system_uses_mte_async_or_asymm_mode())
		return -EOPNOTSUPP;

	ret = softtag_history_register(cache);

	if (!ret)
		smp_store_release(&alias_cache, cache);
	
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
	unsigned int i, g, count = READ_ONCE(nr_pages);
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

/* 
 * Get the alias info of raw 
 * If it doesn't exist, create 16 new aliases
 */
static struct alias_page *alias_get_page(void *raw)
{
	struct page *page = virt_to_head_page(kasan_reset_tag(raw));
	struct alias_page *p;
	unsigned int i;
	void *aliases;

	for (i = 0; i < nr_pages; i++)
		if (pages[i].page == page)
			return &pages[i];
	
	if (compound_order(page) || nr_pages == ALIAS_PAGES)
		return NULL;

	p = &pages[nr_pages++];
	p->page = page;

	for (i = 0; i < ALIAS_COUNT; i++) {
		aliases = vmap(&page, 1, VM_MAP, pgprot_tagged(PAGE_KERNEL));

		if (!aliases)
			return NULL;
		WRITE_ONCE(p->aliases[i], aliases);

		if (alias_valid(aliases, false))
			panic("SOFTTAG_ALIAS: initial invalidation failed\n");
	}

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

	pr_info("SOFTTAG_ALIAS close generation=%u live=0\n", p->used - 1);

	if (p->used == ALIAS_COUNT) {
		stopped = true;
		pr_info("SOFTTAG_ALIAS exhausted: new allocations stopped\n");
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
	struct alias_page *p;
	void *raw, *result = NULL;
	unsigned long offset;

	if (!gfpflags_allow_blocking(flags) || 
	    in_interrupt() || irqs_disabled() || in_atomic())
		return NULL;

	mutex_lock(&alias_lock);

	if (stopped || nr_objects == ALIAS_OBJECTS)
		goto out;

	raw = softtag_slub_alloc_raw(cache, flags, caller);
	if (!raw)
		goto out;

	p = alias_get_page(raw);
	if (!p)
		goto rollback;

	if (!p->active) {
		if (p->used == ALIAS_COUNT)
			goto rollback;

		if (alias_valid(p->aliases[p->used], true)) {
			if (alias_valid(p->aliases[p->used], false))
				panic("SOFTTAG_ALIAS: activation rollback failed\n");
			goto rollback;
		}

		p->used++;
		p->active = true;
	}

	object = alias_find(kasan_reset_tag(raw));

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

	offset = (unsigned long)object->base & (PAGE_SIZE - 1);

	result = (void *)arch_kasan_set_tag(
			(char *)p->aliases[p->used - 1] + offset,
			arch_kasan_get_tag(raw));

	goto out;

rollback:
	stopped = true;
	softtag_slub_free_raw(cache, raw, caller);

	pr_err("SOFTTAG_ALIAS setup failed: order, capacity or mapping; cache stopped\n");

out:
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

