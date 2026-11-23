#define _GNU_SOURCE

#include "softtag_heap.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <asm/hwcap.h>

#ifndef HWCAP2_MTE
#define HWCAP2_MTE	(1UL << 18)
#endif

#ifndef SEGV_MTESERR
#define SEGV_MTESERR	9
#endif

static int fault_pipe_fd;

static void fault_handler(int signal_number, siginfo_t *info, void *context)
{
	int code = info->si_code;

	(void)signal_number;
	(void)context;

	if (write(fault_pipe_fd, &code, sizeof(code)) !=
	    (ssize_t)sizeof(code))
		_exit(2);

	_exit(0);
}

static int expect_fault(volatile unsigned char *address, int expected_code,
			const char *description)
{
	struct sigaction action = { 0 };
	int pipe_fd[2];
	int code = 0;
	int status = 0;
	ssize_t received;
	pid_t child;

	if (pipe(pipe_fd) != 0) {
		perror("pipe");
		return -1;
	}

	child = fork();
	if (child < 0) {
		perror("fork");
		close(pipe_fd[0]);
		close(pipe_fd[1]);
		return -1;
	}

	if (child == 0) {
		close(pipe_fd[0]);
		fault_pipe_fd = pipe_fd[1];

		action.sa_sigaction = fault_handler;
		action.sa_flags = SA_SIGINFO;
		sigemptyset(&action.sa_mask);

		if (sigaction(SIGSEGV, &action, NULL) != 0)
			_exit(3);

		(void)*address;
		_exit(4);
	}

	close(pipe_fd[1]);
	do {
		received = read(pipe_fd[0], &code, sizeof(code));
	} while (received < 0 && errno == EINTR);
	close(pipe_fd[0]);

	while (waitpid(child, &status, 0) < 0) {
		if (errno == EINTR)
			continue;
		perror("waitpid");
		return -1;
	}

	if (received != (ssize_t)sizeof(code) ||
	    !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0 ||
	    code != expected_code) {
		fprintf(stderr,
			"FAIL: %s: received=%zd si_code=%d expected=%d status=%d\n",
			description, received, code, expected_code, status);
		return -1;
	}

	printf("PASS: %s: si_code=%d\n", description, code);
	return 0;
}

static int check_bytes(const unsigned char *pointer, size_t length,
		       unsigned char first_value)
{
	size_t i;

	for (i = 0; i < length; i++) {
		if (pointer[i] != (unsigned char)(first_value + i)) {
			fprintf(stderr, "FAIL: payload mismatch at byte %zu\n", i);
			return -1;
		}
	}

	return 0;
}

struct thread_test_context {
	struct softtag_heap *heap;
	unsigned int id;
	int result;
	const char *failed_at;
	int error_number;
	int observed_control;
};

static void *thread_heap_test(void *argument)
{
	struct thread_test_context *context = argument;
	unsigned char *pointer;
	unsigned char *grown;
	int control;
	size_t i;

	context->failed_at = NULL;
	context->error_number = 0;
	context->observed_control = -1;

	errno = 0;
	if (prctl(PR_SET_TAGGED_ADDR_CTRL,
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,
		  0, 0, 0) != 0) {
		context->failed_at = "PR_SET_TAGGED_ADDR_CTRL";
		context->error_number = errno;
		context->result = -1;
		return NULL;
	}

	control = prctl(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0);
	context->observed_control = control;
	if (control < 0 ||
	    (control & PR_TAGGED_ADDR_ENABLE) == 0 ||
	    (control & PR_MTE_TCF_SYNC) == 0) {
		context->failed_at = "PR_GET_TAGGED_ADDR_CTRL validation";
		context->error_number = errno;
		context->result = -1;
		return NULL;
	}

	errno = 0;
	pointer = softtag_calloc(context->heap, 1, 32);
	if (pointer == NULL) {
		context->failed_at = "softtag_calloc";
		context->error_number = errno;
		context->result = -1;
		return NULL;
	}

	if (pointer[0] != 0 || pointer[31] != 0) {
		context->failed_at = "calloc zero check";
		context->result = -1;
		return NULL;
	}

	for (i = 0; i < 32; i++)
		pointer[i] = (unsigned char)(context->id * 32 + i);

	errno = 0;
	grown = softtag_realloc(context->heap, pointer, 64);
	if (grown == NULL) {
		context->failed_at = "softtag_realloc";
		context->error_number = errno;
		context->result = -1;
		return NULL;
	}

	for (i = 0; i < 32; i++) {
		if (grown[i] != (unsigned char)(context->id * 32 + i)) {
			context->failed_at = "realloc payload check";
			context->result = -1;
			(void)softtag_free(context->heap, grown);
			return NULL;
		}
	}

	if (softtag_free(context->heap, grown) != 0) {
		context->failed_at = "softtag_free";
		context->error_number = errno;
		context->result = -1;
		return NULL;
	}

	context->result = 0;
	return NULL;
}

struct cross_thread_free_context {
	struct softtag_heap *heap;
	unsigned char *object;
	int result;
};

static void *cross_thread_free_worker(void *argument)
{
	struct cross_thread_free_context *context = argument;

	if (prctl(PR_SET_TAGGED_ADDR_CTRL,
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,
		  0, 0, 0) != 0) {
		context->result = -1;
		return NULL;
	}

	if (context->object[0] != 0x71) {
		context->result = -1;
		return NULL;
	}

	context->object[1] = 0x72;

	if (softtag_free(context->heap, context->object) != 0) {
		context->result = -1;
		return NULL;
	}

	context->result = 0;
	return NULL;
}

int main(void)
{
	struct softtag_heap *heap;
	long page_size;
	unsigned char *a;
	unsigned char *b;
	unsigned char *grown;
	unsigned char *next_generation;
	unsigned char *large;
	unsigned char *second_page;
	size_t i;

	unsigned char *failure_probe;
	unsigned char *slot_fillers[3];
	void *failed_realloc;
	size_t filler_index;

	pthread_t workers[2];
	struct thread_test_context worker_contexts[2];
	unsigned int started_workers = 0;
	unsigned int worker_index;
	unsigned int join_index;
	int thread_error;

	pthread_t cross_thread_worker;
	struct cross_thread_free_context cross_thread_context;
	unsigned char *cross_thread_object;
	unsigned char *cross_thread_anchor;

	setvbuf(stdout, NULL, _IONBF, 0);

	if ((getauxval(AT_HWCAP2) & HWCAP2_MTE) == 0) {
		fprintf(stderr, "MTE is not available on this CPU\n");
		return 77;
	}

	if (prctl(PR_SET_TAGGED_ADDR_CTRL,
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,
		  0, 0, 0) != 0) {
		perror("PR_SET_TAGGED_ADDR_CTRL");
		return EXIT_FAILURE;
	}

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		perror("sysconf(_SC_PAGESIZE)");
		return EXIT_FAILURE;
	}

	heap = softtag_heap_create((size_t)page_size);
	if (heap == NULL) {
		perror("softtag_heap_create");
		return EXIT_FAILURE;
	}

	a = softtag_malloc(heap, 32);
	b = softtag_calloc(heap, 2, 16);
	if (a == NULL || b == NULL) {
		perror("initial allocation");
		return EXIT_FAILURE;
	}

	for (i = 0; i < 32; i++)
		a[i] = (unsigned char)(0x30 + i);

	for (i = 0; i < 32; i++) {
		if (b[i] != 0) {
			fprintf(stderr, "FAIL: calloc did not zero byte %zu\n", i);
			return EXIT_FAILURE;
		}
		b[i] = (unsigned char)(0x60 + i);
	}

	puts("PASS: malloc and calloc returned accessible objects");

	if (softtag_free(heap, a) != 0) {
		perror("softtag_free(a)");
		return EXIT_FAILURE;
	}

	if (expect_fault(a, SEGV_MTESERR,
			 "freed A while B remains live") != 0)
		return EXIT_FAILURE;

	if (b[0] != 0x60) {
		fprintf(stderr, "FAIL: freeing A affected B\n");
		return EXIT_FAILURE;
	}
	puts("PASS: freeing A left B accessible");

	grown = softtag_realloc(heap, b, 64);
	if (grown == NULL) {
		perror("softtag_realloc");
		return EXIT_FAILURE;
	}

	if (check_bytes(grown, 32, 0x60) != 0)
		return EXIT_FAILURE;
	puts("PASS: realloc preserved the old payload");

	if (expect_fault(b, SEGV_MTESERR,
			 "old B pointer after realloc") != 0)
		return EXIT_FAILURE;

	if (softtag_free(heap, grown) != 0) {
		perror("softtag_free(grown)");
		return EXIT_FAILURE;
	}

	next_generation = softtag_malloc(heap, 32);
	if (next_generation == NULL) {
		perror("malloc after generation change");
		return EXIT_FAILURE;
	}

	next_generation[0] = 0x7b;
	if (expect_fault(grown, SEGV_ACCERR,
			 "old alias after generation change") != 0)
		return EXIT_FAILURE;

	puts("PASS: a new generation uses a fresh alias");

	if (softtag_free(heap, next_generation) != 0) {
		perror("softtag_free(next_generation)");
		return EXIT_FAILURE;
	}

	large = softtag_malloc(heap, (size_t)page_size - 16);
	second_page = softtag_malloc(heap, 32);
	if (large == NULL || second_page == NULL) {
		perror("multi-page allocation");
		return EXIT_FAILURE;
	}

	large[0] = 0x41;
	second_page[0] = 0x52;

	if (softtag_free(heap, large) != 0) {
		perror("softtag_free(large)");
		return EXIT_FAILURE;
	}

	if (expect_fault(large, SEGV_ACCERR,
			 "first page after its last object was freed") != 0)
		return EXIT_FAILURE;

	if (second_page[0] != 0x52) {
		fprintf(stderr, "FAIL: revoking the first page affected the second\n");
		return EXIT_FAILURE;
	}
	puts("PASS: revoking one page left the second page accessible");

	if (softtag_free(heap, second_page) != 0) {
		perror("softtag_free(second_page)");
		return EXIT_FAILURE;
	}

	failure_probe = softtag_malloc(heap, 16);
	if (failure_probe == NULL) {
		perror("malloc for realloc failure test");
		return EXIT_FAILURE;
	}

	for (i = 0; i < 16; i++) 
		failure_probe[i] = (unsigned char)(0xa0 + i);

	for (filler_index = 0; filler_index < 3; filler_index++) {
		slot_fillers[filler_index] = softtag_malloc(heap, (size_t)page_size);
		if (slot_fillers[filler_index] == NULL) {
			perror("fill page slot");
			return EXIT_FAILURE;
		}
		slot_fillers[filler_index][0] = (unsigned char)(0xc0 + filler_index);
	}
	errno = 0;

	for (worker_index = 0; worker_index < 2; worker_index++) {
		worker_contexts[worker_index].heap = heap;
		worker_contexts[worker_index].id = worker_index;
		worker_contexts[worker_index].result = -1;
		worker_contexts[worker_index].failed_at = NULL;
		worker_contexts[worker_index].error_number = 0;
		worker_contexts[worker_index].observed_control = -1;

		thread_error = pthread_create(&workers[worker_index], NULL,
				                 thread_heap_test, &worker_contexts[worker_index]);
		if (thread_error != 0) {
			fprintf(stderr, "pthread_create failed: %d\n", thread_error);

			for (join_index = 0; join_index < started_workers; join_index++)
				(void)pthread_join(workers[join_index], NULL);

			return EXIT_FAILURE;
		}

		started_workers++;
	}

	for (worker_index = 0; worker_index < started_workers; worker_index++) {
		thread_error = pthread_join(workers[worker_index], NULL);
		if (thread_error != 0) {
			fprintf(stderr, "pthread_join failed: %d\n",
				thread_error);
			return EXIT_FAILURE;
		}
		if (worker_contexts[worker_index].result != 0) {
			fprintf(stderr,
				"FAIL: worker %u at %s; errno=%d control=0x%x\n",
				worker_index,
				worker_contexts[worker_index].failed_at,
				worker_contexts[worker_index].error_number,
				worker_contexts[worker_index].observed_control);
			return EXIT_FAILURE;
		}
	}

	puts("PASS: worker threads enabled MTE and completed heap API checks");

	cross_thread_object = softtag_malloc(heap, 32);
	cross_thread_anchor = softtag_malloc(heap, 32);
	if (cross_thread_object == NULL || cross_thread_anchor == NULL) {
		perror("cross-thread allocation");
		return EXIT_FAILURE;
	}

	cross_thread_object[0] = 0x71;
	cross_thread_anchor[0] = 0x39;

	cross_thread_context.heap = heap;
	cross_thread_context.object = cross_thread_object;
	cross_thread_context.result = -1;

	thread_error = pthread_create(&cross_thread_worker, NULL,
				      cross_thread_free_worker,
				      &cross_thread_context);
	if (thread_error != 0) {
		fprintf(stderr, "pthread_create failed: %d\n", thread_error);
		return EXIT_FAILURE;
	}

	thread_error = pthread_join(cross_thread_worker, NULL);
	if (thread_error != 0) {
		fprintf(stderr, "pthread_join failed: %d\n", thread_error);
		return EXIT_FAILURE;
	}

	if (cross_thread_context.result != 0) {
		fprintf(stderr, "FAIL: worker could not access and free the object\n");
		return EXIT_FAILURE;
	}

	if (expect_fault(cross_thread_object, SEGV_MTESERR,
			 "object freed by another thread") != 0)
		return EXIT_FAILURE;

	if (cross_thread_anchor[0] != 0x39) {
		fprintf(stderr,
			"FAIL: cross-thread free affected the live anchor object\n");
		return EXIT_FAILURE;
	}
	puts("PASS: cross-thread free invalidated its object and preserved the live anchor");

	if (softtag_free(heap, cross_thread_anchor) != 0) {
		perror("softtag_free(cross_thread_anchor)");
		return EXIT_FAILURE;
	}

	if (softtag_heap_destroy(heap) != -1 || errno != EBUSY) {
		fprintf(stderr,
			"FAIL: destroy with live objects should fail with EBUSY; errno=%d\n",
			errno);
		return EXIT_FAILURE;
	}

	if (check_bytes(failure_probe, 16, 0xa0) != 0) {
		fprintf(stderr,
			"FAIL: heap became unusable after destroy returned EBUSY\n");
		return EXIT_FAILURE;
	}
	puts("PASS: destroy with live objects returned EBUSY; heap remains usable");

	errno = 0;
	failed_realloc = softtag_realloc(heap, failure_probe,
					 (size_t)page_size);
	if (failed_realloc != NULL || errno != ENOSPC) {
		fprintf(stderr,
			"FAIL: realloc with all page slots occupied should fail with ENOSPC; errno=%d\n",
			errno);
		return EXIT_FAILURE;
	}

	if (check_bytes(failure_probe, 16, 0xa0) != 0)
		return EXIT_FAILURE;
	puts("PASS: failed realloc preserved the original pointer and payload");

	if (softtag_free(heap, failure_probe) != 0) {
		perror("softtag_free(failure_probe)");
		return EXIT_FAILURE;
	}

	for (filler_index = 0; filler_index < 3; filler_index++) {
		if (softtag_free(heap, slot_fillers[filler_index]) != 0) {
			perror("softtag_free(slot_filler)");
			return EXIT_FAILURE;
		}
	}

	if (softtag_heap_destroy(heap) != 0) {
		perror("softtag_heap_destroy");
		return EXIT_FAILURE;
	}

	puts("All softtag heap checks passed.");
	return EXIT_SUCCESS;
}
