#ifndef _LINUX_SOFTTAG_ALIAS_H
#define _LINUX_SOFTTAG_ALIAS_H

#include <linux/gfp_types.h>
#include <linux/types.h>

struct kmem_cache;

struct softtag_alias_info {
	unsigned long base;
	unsigned int generation;
	unsigned int live;
	u16 used;
	bool held;
};

#ifdef CONFIG_KASAN_HW_TAGS

int softtag_alias_register(struct kmem_cache *cache);
int softtag_alias_info(const void *ptr, struct softtag_alias_info *info);
bool softtag_alias_cache(const struct kmem_cache *cache);
bool softtag_alias_address(const void *ptr);
void *softtag_alias_alloc(struct kmem_cache *cache, gfp_t flags, unsigned long caller);
void softtag_alias_free(struct kmem_cache *cache, void *ptr, unsigned long caller);
void *softtag_slub_alloc_raw(struct kmem_cache *cache, gfp_t flags, unsigned long caller);
void softtag_slub_free_raw(struct kmem_cache *cache, void *ptr, unsigned long caller);
void softtag_slub_release_held(struct kmem_cache *cache, void *ptr, unsigned long caller);

#else

static inline bool softtag_alias_cache(const struct kmem_cache *cache)
{
	return false;
}

static inline bool softtag_alias_address(const void *ptr)
{
	return false;
}

static inline void *softtag_alias_alloc(struct kmem_cache *cache,
			gfp_t flags, unsigned long caller)
{
	return NULL;
}

static inline void softtag_alias_free(struct kmem_cache *cache,
		void *ptr, unsigned long caller)
{
}

#endif
#endif
