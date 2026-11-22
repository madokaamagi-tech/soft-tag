#ifndef SOFTTAG_HEAP_H
#define SOFTTAG_HEAP_H

#include <stddef.h>

struct softtag_heap;
struct softtag_heap *softtag_heap_create(size_t page_size);

void *softtag_malloc(struct softtag_heap *heap, size_t size);
void *softtag_calloc(struct softtag_heap *heap, size_t count, size_t size);
void *softtag_realloc(struct softtag_heap *heap, void *pointer, size_t size);

int softtag_free(struct softtag_heap *heap, void *pointer);
int softtag_heap_destroy(struct softtag_heap *heap);

#endif
