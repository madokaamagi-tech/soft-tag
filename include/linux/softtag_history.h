#ifndef _LINUX_SOFTTAG_HISTORY_H
#define _LINUX_SOFTTAG_HISTORY_H

#include <linux/types.h>

struct kmem_cache;
struct page;

#ifdef CONFIG_KASAN_HW_TAGS

int softtag_history_register(struct kmem_cache *cache);
bool softtag_history_cache(const struct kmem_cache *cache);

/* record unused tags */
u8 softtag_history_tag(const void *object);
bool softtag_history_free(const void *object);
int softtag_history_read(const void *object, u16 *used, bool *held);

void softtag_history_reset_page(struct page *page);
void *softtag_history_take_held(struct page *page);
bool softtag_history_freed(const void *object);

#else

static inline bool softtag_history_cache(const struct kmem_cache *cache)
{
	return false;
}

static inline u8 softtag_history_tag(const void *object)
{
	return 0;
}

static inline bool softtag_history_free(const void *object)
{
	return false;
}

#endif
#endif
