#define _GNU_SOURCE

#include "softtag_heap.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#define STRESS_THREADS		4
#define STRESS_SLOTS		8
#define STRESS_OPERATIONS	10000
#define STRESS_MAX_SIZE		256

struct stress_slot {
	unsigned char *pointer;
	size_t size;
	unsigned char value;
};

struct stress_context {
	struct softtag_heap *heap;
	unsigned int id;
	uint32_t random_state;
	unsigned int result;
	unsigned int allocation_failures;
	unsigned int realloc_failures;
};


static uint32_t stress_random(struct stress_context *context)
{
	uint32_t value = context->random_state;

	value ^= value << 13;
	value ^= value >> 17;
	value ^= value << 5;
	context->random_state = value;
	return value;
}

static void stress_fill(struct stress_slot *slot, unsigned char value)
{
	size_t i;

	for (i = 0; i < slot->size; i++)
		slot->pointer[i] = value;

	slot->value = value;
}

static int stress_check(const struct stress_slot *slot)
{
	size_t i;

	for (i = 0; i < slot->size; i++) {
		if (slot->pointer[i] != slot->value)
			return -1;
	}

	return 0;
}

static void *stress_worker(void *argument)
{
	struct stress_context *context = argument;
	struct stress_slot slots[STRESS_SLOTS] = {0};
	unsigned int operation;

	context->result = 1;

	if (prctl(PR_SET_TAGGED_ADDR_CTRL, 
			PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0) != 0)
		return NULL;

	for (operation = 0; operation < STRESS_OPERATIONS; operation++) {
		uint32_t random_value = stress_random(context);
		unsigned int slot_index = random_value % STRESS_SLOTS;
		struct stress_slot *slot = &slots[slot_index];

		if (slot->pointer == NULL) {
			size_t size = (stress_random(context) % STRESS_MAX_SIZE) + 1;
			unsigned char *pointer;

			errno = 0;
			if (random_value & 0x100)
				pointer = softtag_calloc(context->heap, 1, size);
			else 
				pointer = softtag_malloc(context->heap, size);

			if (pointer == NULL) {
				if (errno != ENOSPC)
					return NULL;
				context->allocation_failures++;
				continue;
			}

			slot->pointer = pointer;
			slot->size = size;

			if (random_value & 0x100) {
				size_t i;

				for (i = 0; i < size; i++) {
					if (pointer[i] != 0)
						return NULL;
				}
			}

			stress_fill(slot, (unsigned char)(context->id * 41 + random_value));

			continue;
		}

		if (stress_check(slot) != 0)
			return NULL;

		if ((random_value & 3) == 0) {
			if (softtag_free(context->heap, slot->pointer) != 0)
				return NULL;

			memset(slot, 0, sizeof(*slot));
			continue;
		}
		{
			size_t new_size = (stress_random(context) %
					   STRESS_MAX_SIZE) + 1;
			size_t copy_size = slot->size < new_size ? slot->size : new_size;
			unsigned char *grown;
			size_t i;

			errno = 0;
			grown = softtag_realloc(context->heap, slot->pointer, new_size);
			if (grown == NULL) {
				if (errno != ENOSPC || stress_check(slot) != 0)
					return NULL;

				context->realloc_failures++;
				continue;
			}

			for (i = 0; i < copy_size; i++) {
				if (grown[i] != slot->value)
					return NULL;
			}
			slot->pointer = grown;
			slot->size = new_size;
			stress_fill(slot, (unsigned char)(context->id * 41 + random_value));
		}
	}

	{
		unsigned int i;

		for (i = 0; i < STRESS_SLOTS; i++) {
			if (slots[i].pointer == NULL)
				continue;

			if (stress_check(&slots[i]) != 0)
				return NULL;
			
			if (softtag_free(context->heap, slots[i].pointer) != 0)
				return NULL;
		}
	}

	context->result = 0;
	return NULL;
}

int main(void)
{
	struct softtag_heap *heap;
	struct stress_context contexts[STRESS_THREADS];
	struct softtag_heap_stats stats;
	pthread_t threads[STRESS_THREADS];
	long page_size;
	unsigned int started = 0;
	unsigned int i;
	int error;

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		perror("sysconf");
		return EXIT_FAILURE;
	}

	if (prctl(PR_SET_TAGGED_ADDR_CTRL,
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0) != 0) {
		perror("PR_SET_TAGGED_ADDR_CTRL");
		return EXIT_FAILURE;
	}

	heap = softtag_heap_create((size_t)page_size);
	if (heap == NULL) {
		perror("softtag_heap_create");
		return EXIT_FAILURE;
	}

	for (i = 0; i < STRESS_THREADS; i++) {
		contexts[i].heap = heap;
		contexts[i].id = i;
		contexts[i].random_state = 0x9e3779b9U ^ (i + 1);
		contexts[i].result = 1;
		contexts[i].allocation_failures = 0;
		contexts[i].realloc_failures = 0;

		error = pthread_create(&threads[i], NULL, stress_worker, &contexts[i]);

		if (error != 0) {
			fprintf(stderr, "pthread_create failed: %d\n", error);
			break;
		}

		started++;
	}

	for (i = 0; i < started; i++) {
		error = pthread_join(threads[i], NULL);
		if (error != 0) {
			fprintf(stderr, "pthread_join failed: %d\n", error);
			return EXIT_FAILURE;
		}

		if (contexts[i].result != 0) {
			fprintf(stderr, "FAIL: worker %u detected an errpr\n", i);
			return EXIT_FAILURE;
		}
	}

	for (i = 0; i < STRESS_THREADS; i++) {
		printf("worker %u: allocation ENOSPC=%u, realloc ENOSPC=%u\n",
				i, contexts[i].allocation_failures, contexts[i].realloc_failures);
	};

	if (softtag_heap_get_stats(heap, &stats) != 0) {
		perror("softtag_heap_get_stats");
		return EXIT_FAILURE;
	}

	printf("page probes without a usable tag: %zu\n",
	       stats.no_tag_for_free_extent_page_probes);
	printf("page probes without a large enough extent: %zu\n",
	       stats.no_extent_page_probes);
	printf("failed requests with no unused page slot: %zu\n",
	       stats.requests_without_unused_page_slot);

	if (softtag_heap_destroy(heap) != 0) {
		perror("softtag_heap_destroy");
		return EXIT_FAILURE;
	}

	puts("All concurrent softtag stress checks passed.");
	return EXIT_SUCCESS;
}
