#ifndef _LINUX_PAGE_ALIAS_H
#define _LINUX_PAGE_ALIAS_H

#include <linux/types.h>

#define PAGE_ALIAS_COUNT	16
#define PAGE_ALIAS_MAX_PAGES	8

struct page_alias_pool;
struct page_alias_pool *page_alias_pool_create(unsigned int max_ranges);
/* Opt-in tagged mappings; owns/restores physical MTE tags at final shutdown. */
struct page_alias_pool *page_alias_pool_create_tagged(unsigned int max_ranges);
struct page_alias_pool *page_alias_pool_create_seeded_for_test(unsigned int max_ranges, u64 seed);
void *page_alias_alloc(struct page_alias_pool *pool, size_t bytes);
int page_alias_free(struct page_alias_pool *pool, const void *ptr);
int page_alias_pool_destroy(struct page_alias_pool *pool);

#endif

