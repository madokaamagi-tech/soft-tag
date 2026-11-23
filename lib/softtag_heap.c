#define _GNU_SOURCE

#include "softtag_heap.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif

#define GRANULE_SIZE	16
#define TAG_COUNT	16
#define SOFTTAG_PAGE_SLOTS	4

enum probe_failure_reason {
	PROBE_FAILURE_NONE,
	PROBE_FAILURE_NO_EXTENT,
	PROBE_FAILURE_NO_TAG
};

struct probe_allocator {
	int fd;
	size_t page_size;
	size_t granules;
	unsigned char *page;
	uint16_t *history;
	unsigned char *occupied;
	unsigned char *live_tags;
	unsigned char **live;
	size_t *lengths;
	size_t *requested_sizes;
	void **aliases;
	size_t alias_count;
	size_t live_count;
	int broken;
	enum probe_failure_reason last_failure;
};

static unsigned char *tag_pointer(unsigned char *address, unsigned int tag)
{
	uintptr_t value = (uintptr_t)address;

	value &= ~(UINT64_C(0xff) << 56);
	value |= (uintptr_t)tag << 56;
	return (unsigned char *)value;
}

static void set_memory_tag(unsigned char *tagged_address)
{
	__asm__ volatile("stg %0, [%0]" : : "r"(tagged_address) : "memory");
}

static int probe_track_alias(struct probe_allocator *allocator,
			     unsigned char *alias)
{
	void **aliases;

	if (allocator->alias_count >= SIZE_MAX / sizeof(*aliases)) {
		errno = ENOMEM;
		return -1;
	}
	aliases = realloc(allocator->aliases,
			  (allocator->alias_count + 1) * sizeof(*aliases));
	if (aliases == NULL)
		return -1;

	allocator->aliases = aliases;
	allocator->aliases[allocator->alias_count++] = alias;
	return 0;
}

static void probe_allocator_release(struct probe_allocator *allocator)
{
	size_t i;
	int saved_errno = errno;

	for (i = 0; i < allocator->alias_count; i++)
		(void)munmap(allocator->aliases[i], allocator->page_size);
	if (allocator->fd >= 0)
		(void)close(allocator->fd);
	free(allocator->aliases);
	free(allocator->history);
	free(allocator->occupied);
	free(allocator->live_tags);
	free(allocator->live);
	free(allocator->lengths);
	free(allocator->requested_sizes);
	memset(allocator, 0, sizeof(*allocator));
	allocator->fd = -1;
	errno = saved_errno;
}

static int probe_allocator_init(struct probe_allocator *allocator,
				size_t page_size)
{
	unsigned char *alias;
	size_t granules;

	memset(allocator, 0, sizeof(*allocator));
	allocator->fd = -1;
	if (page_size == 0 || page_size % GRANULE_SIZE != 0) {
		errno = EINVAL;
		return -1;
	}
	granules = page_size / GRANULE_SIZE;
	allocator->page_size = page_size;
	allocator->granules = granules;
	allocator->history = calloc(granules, sizeof(*allocator->history));
	allocator->occupied = calloc(granules, sizeof(*allocator->occupied));
	allocator->live_tags = calloc(granules, sizeof(*allocator->live_tags));
	allocator->live = calloc(granules, sizeof(*allocator->live));
	allocator->lengths = calloc(granules, sizeof(*allocator->lengths));
	allocator->requested_sizes = calloc(granules,
					    sizeof(*allocator->requested_sizes));
	if (allocator->history == NULL || allocator->occupied == NULL ||
	    allocator->live_tags == NULL || allocator->live == NULL ||
	    allocator->lengths == NULL || allocator->requested_sizes == NULL) {
		errno = ENOMEM;
		goto fail;
	}

	allocator->fd = memfd_create("softtag-heap", MFD_CLOEXEC);
	if (allocator->fd < 0)
		goto fail;
	if (page_size > (size_t)INT64_MAX) {
		errno = EOVERFLOW;
		goto fail;
	}
	if (ftruncate(allocator->fd, (off_t)page_size) != 0)
		goto fail;

	alias = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_MTE,
		     MAP_SHARED, allocator->fd, 0);
	if (alias == MAP_FAILED)
		goto fail;
	if (probe_track_alias(allocator, alias) != 0) {
		int saved_errno = errno;
		(void)munmap(alias, page_size);
		errno = saved_errno;
		goto fail;
	}
	allocator->page = alias;
	return 0;

fail:
	{
		int saved_errno = errno;
		probe_allocator_release(allocator);
		errno = saved_errno;
	}
	return -1;
}

static int probe_activate_generation(struct probe_allocator *allocator)
{
	unsigned char *alias;

	if (allocator->broken) {
		errno = EIO;
		return -1;
	}
	if (allocator->page != NULL)
		return 0;

	alias = mmap(NULL, allocator->page_size, PROT_READ | PROT_WRITE | PROT_MTE,
		     MAP_SHARED, allocator->fd, 0);
	if (alias == MAP_FAILED)
		return -1;
	if (probe_track_alias(allocator, alias) != 0) {
		int saved_errno = errno;
		(void)munmap(alias, allocator->page_size);
		errno = saved_errno;
		return -1;
	}
	allocator->page = alias;
	memset(allocator->history, 0,
	       allocator->granules * sizeof(*allocator->history));
	return 0;
}

static unsigned char *probe_alloc(struct probe_allocator *allocator, size_t size)
{
	size_t needed, first, i;
	unsigned int tag;
	uint16_t used;
	unsigned char *pointer;
	int saw_free_extent = 0;

	if (allocator->broken) {
		errno = EIO;
		return NULL;
	}
	if (size == 0 || size > allocator->page_size) {
		errno = EINVAL;
		return NULL;
	}
	needed = size / GRANULE_SIZE + (size % GRANULE_SIZE != 0);
	if (probe_activate_generation(allocator) != 0)
		return NULL;

	for (first = 0; first <= allocator->granules - needed; first++) {
		used = 0;
		for (i = 0; i < needed; i++) {
			if (allocator->occupied[first + i])
				break;
			used |= allocator->history[first + i];
		}
		if (i != needed)
			continue;
		saw_free_extent = 1;
		if (first > 0 && allocator->occupied[first - 1])
			used |= (uint16_t)(1u << allocator->live_tags[first - 1]);
		if (first + needed < allocator->granules &&
		    allocator->occupied[first + needed])
			used |= (uint16_t)(1u <<
				allocator->live_tags[first + needed]);

		for (tag = 1; tag < TAG_COUNT; tag++)
			if ((used & (uint16_t)(1u << tag)) == 0)
				break;
		if (tag == TAG_COUNT)
			continue;

		for (i = 0; i < needed; i++) {
			size_t index = first + i;
			unsigned char *granule = allocator->page + index * GRANULE_SIZE;

			allocator->occupied[index] = 1;
			allocator->history[index] |= (uint16_t)(1u << tag);
			allocator->live_tags[index] = (unsigned char)tag;
			set_memory_tag(tag_pointer(granule, tag));
		}
		pointer = tag_pointer(allocator->page + first * GRANULE_SIZE, tag);
		memset(pointer, 0, needed * GRANULE_SIZE);
		allocator->live[first] = pointer;
		allocator->lengths[first] = needed;
		allocator->requested_sizes[first] = size;
		allocator->live_count++;
		return pointer;
	}

	allocator->last_failure = saw_free_extent ?
		PROBE_FAILURE_NO_TAG : PROBE_FAILURE_NO_EXTENT;

	errno = ENOSPC;
	return NULL;
}

static int probe_free(struct probe_allocator *allocator, void *pointer)
{
	size_t first, i, needed;

	if (allocator->broken || allocator->page == NULL) {
		errno = EIO;
		return -1;
	}
	for (first = 0; first < allocator->granules; first++)
		if (allocator->live[first] == pointer)
			break;
	if (first == allocator->granules) {
		errno = EINVAL;
		return -1;
	}

	needed = allocator->lengths[first];
	for (i = 0; i < needed; i++) {
		size_t index = first + i;
		unsigned char *granule = allocator->page + index * GRANULE_SIZE;

		set_memory_tag(tag_pointer(granule, 0));
		allocator->occupied[index] = 0;
		allocator->live_tags[index] = 0;
	}
	allocator->live[first] = NULL;
	allocator->lengths[first] = 0;
	allocator->requested_sizes[first] = 0;
	allocator->live_count--;
	if (allocator->live_count == 0) {
		if (mprotect(allocator->page, allocator->page_size, PROT_NONE) != 0) {
			allocator->broken = 1;
			return -1;
		}
		allocator->page = NULL;
	}
	return 0;
}

struct softtag_page {
	struct probe_allocator core;
	int initialized;
};

struct softtag_heap {
	pthread_mutex_t mutex;
	size_t page_size;
	struct softtag_page pages[SOFTTAG_PAGE_SLOTS];
	struct softtag_heap_stats stats;
	int initialized;
	int closing;
};

static int softtag_page_cleanup_locked(struct softtag_page *page);

static int softtag_page_cleanup_locked(struct softtag_page *page)
{
	if (!page->initialized)
		return 0;
	if (page->core.live_count != 0) {
		errno = EBUSY;
		return -1;
	}

	probe_allocator_release(&page->core);
	page->initialized = 0;
	return 0;
}

static int softtag_find_object_locked(struct softtag_heap *heap, void *pointer,
				      struct probe_allocator **owner,
				      size_t *owner_index)
{
	unsigned int page_index;
	size_t index;

	for (page_index = 0; page_index < SOFTTAG_PAGE_SLOTS; page_index++) {
		struct softtag_page *page = &heap->pages[page_index];

		if (!page->initialized)
			continue;
		for (index = 0; index < page->core.granules; index++) {
			if (page->core.live[index] == pointer) {
				*owner = &page->core;
				*owner_index = index;
				return 0;
			}
		}
	}
	errno = EINVAL;
	return -1;
}

static void *softtag_malloc_locked(struct softtag_heap *heap, size_t size)
{
	unsigned int i;

	if (!heap->initialized || heap->closing) {
		errno = EINVAL;
		return NULL;
	}

	if (size == 0 || size > heap->page_size) {
		errno = EINVAL;
		return NULL;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &heap->pages[i];
		void *pointer;

		if (!page->initialized)
			continue;

		pointer = probe_alloc(&page->core, size);
		if (pointer != NULL)
			return pointer;

		if (errno != ENOSPC)
			return NULL;

		if (page->core.last_failure == PROBE_FAILURE_NO_TAG)
			heap->stats.no_tag_for_free_extent_page_probes++;
		else if (page->core.last_failure == PROBE_FAILURE_NO_EXTENT)
			heap->stats.no_extent_page_probes++;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &heap->pages[i];

		if (page->initialized)
			continue;

		if (probe_allocator_init(&page->core, heap->page_size) != 0)
			return NULL;

		page->initialized = 1;
		{
			void *pointer = probe_alloc(&page->core, size);

			if (pointer == NULL) {
				int saved_errno = errno;

				(void)softtag_page_cleanup_locked(page);
				errno = saved_errno;
			}

			return pointer;
		}
	}
	heap->stats.requests_without_unused_page_slot++;
	errno = ENOSPC;
	return NULL;
}

static void *softtag_calloc_locked(struct softtag_heap *heap, size_t count, size_t size)
{
	size_t total;
	void *pointer;

	if (count != 0 && size > SIZE_MAX / count) {
		errno = EOVERFLOW;
		return NULL;
	}

	total = count * size;
	if (total == 0) {
		errno = EINVAL;
		return NULL;
	}

	pointer = softtag_malloc_locked(heap, total);
	if (pointer == NULL)
		return NULL;

	memset(pointer, 0, total);
	return pointer;
}

static int softtag_free_locked(struct softtag_heap *heap, void *pointer)
{
	struct probe_allocator *owner;
	size_t owner_index;

	if (pointer == NULL)
		return 0;

	if (!heap->initialized || heap->closing) {
		errno = EINVAL;
		return -1;
	}

	if (softtag_find_object_locked(heap, pointer, &owner, &owner_index) != 0)
		return -1;

	return probe_free(owner, pointer);
}

static void *softtag_realloc_locked(struct softtag_heap *heap,
					void *old_pointer, size_t new_size)
{
	struct probe_allocator *owner;
	size_t owner_index;
	size_t old_size;
	size_t copy_size;
	void *new_pointer;

	if (old_pointer == NULL)
		return softtag_malloc_locked(heap, new_size);

	if (new_size == 0) {
		if (softtag_free_locked(heap, old_pointer) != 0)
			return NULL;
		return NULL;
	}

	if (!heap->initialized || heap->closing) {
		errno = EINVAL;
		return NULL;
	}

	if (softtag_find_object_locked(heap, old_pointer, &owner, &owner_index) != 0)
		return NULL;

	old_size = owner->requested_sizes[owner_index];

	new_pointer = softtag_malloc_locked(heap, new_size);
	if (new_pointer == NULL)
		return NULL;

	copy_size = old_size < new_size ? old_size : new_size;
	memcpy(new_pointer, old_pointer, copy_size);

	if (softtag_free_locked(heap, old_pointer) != 0) {
		int saved_errno = errno;

		(void)softtag_free_locked(heap, new_pointer);
		errno = saved_errno;
		return NULL;
	}

	return new_pointer;
}

static int softtag_heap_destroy_locked(struct softtag_heap *heap)
{
	unsigned int i;

	if (!heap->initialized) {
		errno = EINVAL;
		return -1;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		if (heap->pages[i].initialized && heap->pages[i].core.live_count != 0) {
			errno = EBUSY;
			return -1;
		}
	}

	heap->closing = 1;

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		if (softtag_page_cleanup_locked(&heap->pages[i]) != 0)
			return -1;
	}

	heap->initialized = 0;
	return 0;
}

static void softtag_lock(struct softtag_heap *heap)
{
	int error;

	error = pthread_mutex_lock(&heap->mutex);
	if (error != 0) {
		fprintf(stderr, "pthread_mutex_lock: %s\n", strerror(error));
		abort();
	}
}

static void softtag_unlock(struct softtag_heap *heap)
{
	int error;

	error = pthread_mutex_unlock(&heap->mutex);
	if (error != 0) {
		fprintf(stderr, "pthread_mutex_unlock: %s\n", strerror(error));
		abort();
	}
}

struct softtag_heap *softtag_heap_create(size_t page_size)
{
	struct softtag_heap *heap;
	long system_page_size;
	unsigned int i;
	int error;

	system_page_size = sysconf(_SC_PAGESIZE);
	if (system_page_size <= 0 || page_size == 0 ||
	    page_size % (size_t)system_page_size != 0 ||
	    page_size % GRANULE_SIZE != 0) {
		errno = EINVAL;
		return NULL;
	}

	heap = calloc(1, sizeof(*heap));
	if (heap == NULL)
		return NULL;

	error = pthread_mutex_init(&heap->mutex, NULL);
	if (error != 0) {
		free(heap);
		errno = error;
		return NULL;
	}

	heap->page_size = page_size;

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++)
		heap->pages[i].core.fd = -1;

	heap->initialized = 1;
	return heap;
}

void *softtag_malloc(struct softtag_heap *heap, size_t size)
{
	void *pointer;
	int incoming_errno = errno;
	int saved_errno;

	if (heap == NULL) {
		errno = EINVAL;
		return NULL;
	}

	softtag_lock(heap);
	pointer = softtag_malloc_locked(heap, size);
	saved_errno = errno;
	softtag_unlock(heap);

	errno = pointer != NULL ? incoming_errno : saved_errno;
	return pointer;
}

void *softtag_calloc(struct softtag_heap *heap, size_t count, size_t size)
{
	void *pointer;
	int incoming_errno = errno;
	int saved_errno;

	if (heap == NULL) {
		errno = EINVAL;
		return NULL;
	}

	softtag_lock(heap);
	pointer = softtag_calloc_locked(heap, count, size);
	saved_errno = errno;
	softtag_unlock(heap);

	errno = pointer != NULL ? incoming_errno : saved_errno;
	return pointer;
}

void *softtag_realloc(struct softtag_heap *heap, void *pointer, size_t size)
{
	void *result;
	int incoming_errno = errno;
	int saved_errno;

	if (heap == NULL) {
		errno = EINVAL;
		return NULL;
	}

	softtag_lock(heap);
	result = softtag_realloc_locked(heap, pointer, size);
	saved_errno = errno;
	softtag_unlock(heap);

	errno = (result != NULL || (pointer != NULL && size == 0)) ?
		incoming_errno : saved_errno;
	return result;
}

int softtag_free(struct softtag_heap *heap, void *pointer)
{
	int result;
	int incoming_errno = errno;
	int saved_errno;

	if (pointer == NULL)
		return 0;

	if (heap == NULL) {
		errno = EINVAL;
		return -1;
	}

	softtag_lock(heap);
	result = softtag_free_locked(heap, pointer);
	saved_errno = errno;
	softtag_unlock(heap);

	errno = result == 0 ? incoming_errno : saved_errno;
	return result;
}

int softtag_heap_get_stats(struct softtag_heap *heap,
			   struct softtag_heap_stats *stats)
{
	int incoming_errno = errno;

	if (heap == NULL || stats == NULL) {
		errno = EINVAL;
		return -1;
	}

	softtag_lock(heap);
	if (!heap->initialized) {
		softtag_unlock(heap);
		errno = EINVAL;
		return -1;
	}

	*stats = heap->stats;
	softtag_unlock(heap);

	errno = incoming_errno;
	return 0;
}

int softtag_heap_destroy(struct softtag_heap *heap)
{
	int result;
	int incoming_errno = errno;
	int saved_errno;
	int error;

	if (heap == NULL) {
		errno = EINVAL;
		return -1;
	}

	softtag_lock(heap);
	result = softtag_heap_destroy_locked(heap);
	saved_errno = errno;
	softtag_unlock(heap);

	if (result != 0) {
		errno = saved_errno;
		return -1;
	}

	error = pthread_mutex_destroy(&heap->mutex);
	if (error != 0) {
		errno = error;
		return -1;
	}

	free(heap);
	errno = incoming_errno;
	return 0;
}
