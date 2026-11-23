#ifndef SOFTTAG_HEAP_H
#define SOFTTAG_HEAP_H

#include <stddef.h>

struct softtag_heap;
struct softtag_heap *softtag_heap_create(size_t page_size);
struct softtag_heap_stats {
	size_t no_tag_for_free_extent_page_probes;
	size_t no_extent_page_probes;
	size_t requests_without_unused_page_slot;
};

void *softtag_malloc(struct softtag_heap *heap, size_t size);
void *softtag_calloc(struct softtag_heap *heap, size_t count, size_t size);
void *softtag_realloc(struct softtag_heap *heap, void *pointer, size_t size);

int softtag_free(struct softtag_heap *heap, void *pointer);
int softtag_heap_destroy(struct softtag_heap *heap);
int softtag_heap_get_stats(struct softtag_heap *heap, struct softtag_heap_stats *stats);

#endif
