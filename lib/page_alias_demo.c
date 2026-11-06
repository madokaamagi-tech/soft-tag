// SPDX-License-Identifier: GPL-2.0
/*
 * Small example caller of the page/alias allocator.
 *
 * Enable with page_alias_demo=1 on the KERNEL command line.
 * It runs once during boot, makes two allocations, and then cleans up.
 * There are no benchmark loops or deliberate accesses through freed aliases.
 */
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/page_alias.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

static bool demo_enabled;

/* Retain ownership on a cleanup error; do not lose a live pool or buffer. */
static struct page_alias_pool *demo_pool;
static u8 *demo_buffer;

static int __init page_alias_demo_setup(char *arg)
{
	if (!arg)
		return 0;
	if (!strcmp(arg, "1"))
		demo_enabled = true;
	else if (!strcmp(arg, "0"))
		demo_enabled = false;
	else
		return 0;
	return 1;
}
__setup("page_alias_demo=", page_alias_demo_setup);

static int demo_release(void)
{
	int ret;

	if (!demo_pool)
		return 0;
	if (demo_buffer) {
		ret = page_alias_free(demo_pool, demo_buffer);
		if (ret)
			return ret;
		demo_buffer = NULL;
	}
	ret = page_alias_pool_destroy(demo_pool);
	if (!ret)
		demo_pool = NULL;
	return ret;
}

static int __init page_alias_demo_init(void)
{
	const size_t bytes = PAGE_SIZE + 16; /* A two-page allocation. */
	struct page *backing[2] = {};
	unsigned long old_address = 0;
	u8 *buffer = NULL;
	int ret = 0, cleanup;

	if (!demo_enabled)
		return 0;

	pr_info("page_alias_demo: start bytes=%zu pages=2\n", bytes);
	demo_pool = page_alias_pool_create(2);
	if (IS_ERR(demo_pool)) {
		ret = PTR_ERR(demo_pool);
		demo_pool = NULL;
		goto out;
	}

	/* 1. Allocate through the first alias and use the buffer normally. */
	buffer = page_alias_alloc(demo_pool, bytes);
	if (IS_ERR(buffer)) {
		ret = PTR_ERR(buffer);
		goto out;
	}
	demo_buffer = buffer;
	backing[0] = vmalloc_to_page(buffer);
	backing[1] = vmalloc_to_page(buffer + PAGE_SIZE);
	if (!backing[0] || !backing[1]) {
		ret = -EIO;
		goto out;
	}
	old_address = (unsigned long)buffer;
	WRITE_ONCE(buffer[0], 0x11);
	WRITE_ONCE(buffer[bytes - 1], 0x22);
	pr_info("page_alias_demo: first=%px PFNs=%lx,%lx data=%u,%u\n",
		buffer, page_to_pfn(backing[0]), page_to_pfn(backing[1]),
		READ_ONCE(buffer[0]), READ_ONCE(buffer[bytes - 1]));

	/* 2. Free invalidates the alias but keeps its physical pages in the pool. */
	ret = page_alias_free(demo_pool, demo_buffer);
	if (ret)
		goto out;
	demo_buffer = NULL;
	buffer = NULL; /* Never dereference the first alias after free. */
	pr_info("page_alias_demo: first freed; its alias is invalid\n");

	/* 3. Same-sized allocation reuses the pages through a NEW alias. */
	buffer = page_alias_alloc(demo_pool, bytes);
	if (IS_ERR(buffer)) {
		ret = PTR_ERR(buffer);
		goto out;
	}
	demo_buffer = buffer;
	if ((unsigned long)buffer == old_address ||
	    vmalloc_to_page(buffer) != backing[0] ||
	    vmalloc_to_page(buffer + PAGE_SIZE) != backing[1] ||
	    READ_ONCE(buffer[0]) || READ_ONCE(buffer[bytes - 1])) {
		pr_err("page_alias_demo: replacement identity/zeroing check failed\n");
		ret = -EIO;
		goto out;
	}

	pr_info("page_alias_demo: second=%px; same backing pages, different alias\n",
		buffer);
	WRITE_ONCE(buffer[0], 0x33);
	WRITE_ONCE(buffer[bytes - 1], 0x44);
	pr_info("page_alias_demo: second data=%u,%u\n",
		READ_ONCE(buffer[0]), READ_ONCE(buffer[bytes - 1]));
out:
	/*
	 * The example publishes no pointers to another task. Discard its saved
	 * addresses/page snapshots before final shutdown; no later stale access
	 * is attempted after releasing the pool's VA reservations.
	 */
	buffer = NULL;
	old_address = 0;
	backing[0] = backing[1] = NULL;
	cleanup = demo_release();
	if (cleanup) {
		pr_err("page_alias_demo: cleanup failed=%d; ownership retained\n",
		       cleanup);
		if (!ret)
			ret = cleanup;
	}
	if (ret)
		pr_err("page_alias_demo: failed=%d\n", ret);
	else
		pr_info("page_alias_demo: complete; pool released\n");
	return ret;
}
late_initcall(page_alias_demo_init);
