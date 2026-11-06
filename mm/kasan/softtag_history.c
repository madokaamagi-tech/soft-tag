#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/kasan.h>
#include <linux/mm.h>
#include <linux/panic.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/softtag_history.h>
#include <linux/spinlock.h>

#include "../slab.h"

#define HISTORY_LIMIT 256
#define HISTORY_TAGS (KASAN_TAG_MAX - KASAN_TAG_MIN + 1)
#define HISTORY_FULL ((u16)GENMASK(HISTORY_TAGS - 1, 0))

struct history_entry {
	void *base;		/* untagged object address */
	struct page *page;	/* head page of the slab it belongs to */
	u16 used;		/* used tags (remains after free) */
	bool live;		/* used by the caller or not */
	bool held;		/* held by KASAN and not reusable by SLUB */
};

static struct history_entry entries[HISTORY_LIMIT];
static unsigned int nr_entries;
static struct kmem_cache *history_cache;
static DEFINE_RAW_SPINLOCK(history_lock);

static struct history_entry *history_find(const void *base)
{
	unsigned int i;
	
	for (i = 0; i < nr_entries; i++) 
		if (entries[i].base == base)
			return &entries[i];

	return NULL;
}

int softtag_history_register(struct kmem_cache *cache) 
{
	unsigned long flags;
	int ret = 0;

	if (!kasan_hw_tags_enabled() || !cache ||
	    cache->object_size != 32 || cache->align < 16 ||
	    cache->ctor || !(cache->flags & SLAB_NO_MERGE) ||
	    (cache->flags & SLAB_TYPESAFE_BY_RCU))
		return -EINVAL;

	raw_spin_lock_irqsave(&history_lock, flags);

	if (history_cache)
		ret = -EBUSY;
	else 
		smp_store_release(&history_cache, cache);

	raw_spin_unlock_irqrestore(&history_lock, flags);
	return ret;
}

bool softtag_history_cache(const struct kmem_cache *cache)
{
	return cache == smp_load_acquire(&history_cache);
}

u8 softtag_history_tag(const void *object)
{
	void *base = kasan_reset_tag(object);
	struct history_entry *entry;
	u8 candidates[HISTORY_TAGS], tag;
	unsigned int i, count = 0;
	unsigned long flags;
	const char *error = "retained/exhausted object was allocated again";

	raw_spin_lock_irqsave(&history_lock, flags);
	entry = history_find(base);

	if (!entry) {
		if (nr_entries== HISTORY_LIMIT) {
			error = "256 history entries exhausted";
			goto failed;
		}
		entry = &entries[nr_entries++];
		entry->base = base;
		entry->page = virt_to_head_page(base);
	}

	if (entry->live || entry->held || entry->used == HISTORY_FULL)
		goto failed;

	for (i = 0; i < HISTORY_TAGS; i++)
		if (!(entry->used & BIT(i)))
			candidates[count++] = i;

	tag = candidates[get_random_u32_below(count)];

	entry->used |= BIT(tag);
	entry->live = true;

	raw_spin_unlock_irqrestore(&history_lock, flags);

	return KASAN_TAG_MIN + tag;

failed:
	raw_spin_unlock_irqrestore(&history_lock, flags);
	panic("SOFTTAG_HISTORY: %s\n", error);
}

bool softtag_history_free(const void *object)
{
	struct history_entry *entry;
	unsigned long flags;
	unsigned int i;
	bool pinned = false, hold;

	raw_spin_lock_irqsave(&history_lock, flags);

	entry = history_find(kasan_reset_tag(object));

	if (!entry || !entry->live || entry->held) {
		raw_spin_unlock_irqrestore(&history_lock, flags);
		panic("SOFTTAG_HISTORY: invalid tracked free\n");
	}

	for (i = 0; i < nr_entries; i++) {
		if (entries[i].page == entry->page && entries[i].held) {
			pinned = true;
			break;
		}
	}
	
	hold = !pinned || entry->used == HISTORY_FULL;

	entry->live = false;
	entry->held = hold;

	raw_spin_unlock_irqrestore(&history_lock, flags);

	return hold;
}

int softtag_history_read(const void *object, u16 *used, bool *held)
{
	struct history_entry *entry;
	unsigned long flags;
	int ret = -ENOENT;

	raw_spin_lock_irqsave(&history_lock, flags);

	entry = history_find(kasan_reset_tag(object));

	if (entry) {
		*used = entry->used;
		*held = entry->held;
		ret = 0;
	}

	raw_spin_unlock_irqrestore(&history_lock, flags);
	return ret;
}
