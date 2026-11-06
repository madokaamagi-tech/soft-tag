#ifndef MM_SOFTTAG_CACHE_TRACE_H
#define MM_SOFTTAG_CACHE_TRACE_H

#include <linux/kasan.h>
#include <linux/printk.h>
#include <linux/string.h>

static inline void softtag_cache_trace(struct kmem_cache *cache,
				       const char *event,
				       const void *object)
{
#ifdef CONFIG_KASAN_HW_TAGS
	if (!object || !kasan_hw_tags_enabled() ||
	    strcmp(cache->name, "softtag_probe_cache"))
		return;
	pr_info("SOFTTAG_PATH %s cache=%s ptr=%px base=%px tag=%#x\n",
			event, cache->name, object, kasan_reset_tag(object),
			(unsigned int)arch_kasan_get_tag(object));
#endif
}

#endif
