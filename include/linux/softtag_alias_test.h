#ifndef _LINUX_SOFTTAG_ALIAS_TEST_H
#define _LINUX_SOFTTAG_ALIAS_TEST_H

#include <linux/types.h>

enum softtag_alias_reason {
	SAT_OK,			/* No failures recorded yet */
	SAT_RAW,		/* Allocation of SLUB object failed */
	SAT_VMAP,		/* Creating an alias mapping failed */
	SAT_ACTIVATE,		/* Making an alias accessible failed */
	SAT_PUBLISH,		/* Inject a failure before returning the alias to the caller */
	SAT_PAGE_LIMIT,		/* The page management table is full and can't track a new backing page */
	SAT_OBJECT_LIMIT,	/* The object tracking table is full */
	SAT_GENERATION_LIMIT,	/* The page's final allowed alias generation has been retired */
	SAT_ORDER,		/* SLUB gave us more pages than the code supports */
};

enum softtag_alias_inject {
	SAT_INJECT_NONE,	/* No failure injection is armed. */
	SAT_INJECT_RAW,		/* Pretend that the internal SLUB allocation returned NULL. */
	SAT_INJECT_VMAP,	/* Pretend that an alias's vmap() call returned NULL. */
	SAT_INJECT_ACTIVATE,	/* Fail immediately before making an alias accessible */
	SAT_INJECT_PUBLISH,	/* Fail after allocation and alias preparation */
};

struct softtag_alias_stats { 
	u64 raw_allocs, rollbacks, maps, unmaps, failures, null_returns;
	unsigned int pages, objects, live, closes;
	enum softtag_alias_reason reason;
	bool stopped;
};

int softtag_alias_test_limits(unsigned int pages, unsigned int objects, unsigned int generations);
int softtag_alias_test_inject(enum softtag_alias_inject point, unsigned int skip);
void softtag_alias_test_stats(struct softtag_alias_stats *out);

#endif
