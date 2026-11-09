#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kasan.h>
#include <linux/kernel.h>
#include <linux/panic.h>
#include <linux/preempt.h>
#include <linux/slab.h>
#include <linux/softtag_alias.h>
#include <linux/string.h>

struct alias_test_object {
	u64 value[4];
};

static int alias_test_mode = -1;

static int __init softtag_alias_test_setup(char *arg)
{
	if (!arg || strlen(arg) != 1 || *arg < '0' || *arg > '3')
		return 0;

	alias_test_mode = *arg - '0';
	return 1;
}
__setup("softtag_alias_test=", softtag_alias_test_setup);

static void alias_test_fill(struct alias_test_object *p, u64 value)
{
	unsigned int i;	
	for (i = 0; i < ARRAY_SIZE(p->value); i++) 
		WRITE_ONCE(p->value[i], value + i);
}

static bool alias_test_check(struct alias_test_object *p, u64 value)
{
	unsigned int i;
	for (i = 0; i < ARRAY_SIZE(p->value); i++)
		if (READ_ONCE(p->value[i]) != value + i)
			return false;
	return true;
}

/* Attempt to read from old pointer */
static void alias_test_fault(unsigned long saved, const char *kind)
{
	u64 value;

	pr_info("SOFTTAG_ALIAS_TEST expect %s fault ptr=%px\n",
			kind, (void *)saved);

	value = READ_ONCE(((struct alias_test_object *)saved)->value[0]);

	panic("SOFTTAG_ALIAS_TEST: stale read escaped value=%llu\n", value);
}

/* 0: Normal operation, history, alias switching, and exhaustion.
 * 1: Expect MTE fault on access to an old pointer within the same alias.
 * 2: Expect translation fault on access to an old pointer after switching aliases.
 * 3: Expect translation fault on the same operation as mode_2, but with same MTE tag.
 */
static int __init softtag_alias_test_init(void)
{
	struct kmem_cache *cache, *other;
	struct alias_test_object *pin = NULL, *keeper = NULL;
	struct alias_test_object *victim = NULL, *next = NULL;
	struct softtag_alias_info info, first, keep;
	unsigned long saved = 0;
	u16 seen = 0;
	unsigned int i, tag;
	int ret;

	if (alias_test_mode < 0)
		return 0;

	cache = kmem_cache_create("softtag_alias_cache", 
			          32, 16, SLAB_NO_MERGE, NULL);

	if (!cache)
		return -ENOMEM;

	ret = softtag_alias_register(cache);
	if (ret) {
		kmem_cache_destroy(cache);
		return ret;
	}

	migrate_disable();
	ret = -EIO;

	pin = kmem_cache_alloc(cache, GFP_KERNEL);
	keeper = kmem_cache_alloc(cache, GFP_KERNEL);
	victim = kmem_cache_alloc(cache, GFP_KERNEL);
	
	if (!pin || !keeper || !victim)
		goto out;

	kmem_cache_free(cache, pin);
	pin = NULL;

	if (softtag_alias_info(victim, &first) ||
	    softtag_alias_info(keeper, &keep) ||
	    first.generation != 0 || 
	    (first.base & PAGE_MASK) != (keep.base & PAGE_MASK))
		goto out;

	saved = (unsigned long) victim;
	alias_test_fill(keeper, 0xabc0);

	for (i = 0; i < 14; i++) {
		if (i)
			victim = kmem_cache_alloc(cache, GFP_KERNEL);

		if (!victim || softtag_alias_info(victim, &info) ||
		    info.base != first.base || info.generation != 0 ||
		    kasan_reset_tag(victim) != kasan_reset_tag((void *)saved))
			goto out;

		tag = arch_kasan_get_tag(victim) - KASAN_TAG_MIN;

		if (tag >= 14 || (seen & BIT(tag)))
			goto out;

		seen |= BIT(tag);
		alias_test_fill(victim, i);

		if (!alias_test_check(victim, i) ||
		    !alias_test_check(keeper, 0xabc0))
			goto out;

		if (alias_test_mode == 1 && i == 1)
			alias_test_fault(saved, "MTE");

		kmem_cache_free(cache, victim);
		victim = NULL;
	}

	if (softtag_alias_info((void *)saved, &info) ||
	    info.used != 0x3fff || !info.held || info.live != 1 ||
	    !alias_test_check(keeper, 0xabc0))
		goto out;

	pr_info("SOFTTAG_ALIAS_TEST object-history=ok used=0x3fff keeper=ok\n");

	kmem_cache_free(cache, keeper);
	keeper = NULL;

	next = kmem_cache_alloc(cache, GFP_KERNEL);

	if (!next  || softtag_alias_info(next, &info) ||
	    info.generation != 1 || info.base != first.base ||
	    info.held || hweight16(info.used) != 1 ||
	    kasan_reset_tag(next) == kasan_reset_tag((void *)saved))
		goto out;

	alias_test_fill(next, 0xdef0);

	pr_info("SOFTTAG_ALIAS_TEST fresh-view=ok same-backing=ok history-reset=ok\n");	

	if (alias_test_mode == 2)
		alias_test_fault(saved, "translation");

	if (alias_test_mode == 3)
		alias_test_fault(
				(unsigned long)arch_kasan_set_tag(
					(void *)saved, arch_kasan_get_tag(next)),
				"translation with matching MTE tag");

	other = kmem_cache_create("softtag_alias_other", 32, 16, 
					SLAB_NO_MERGE, NULL);

	if (!other)
		goto out;

	/* try to free with an old pointer */
	kmem_cache_free(cache, (void *)saved);
	/* try to free with an address inside the object */
	kmem_cache_free(cache, (char *)next + 16);
	/* try to free with a wrong MTE tag */
	tag = KASAN_TAG_MIN + (arch_kasan_get_tag(next) - KASAN_TAG_MIN + 1) % 14;
	kmem_cache_free(cache, (void *)arch_kasan_set_tag(next, tag));
	/* try to return the pointer to a different cache */
	kmem_cache_free(other, next);
	kmem_cache_destroy(other);

	if (!alias_test_check(next, 0xdef0) ||
	    softtag_alias_info(next, &info) || info.live != 1)
		goto out;
	
	pr_info("SOFTTAG_ALIAS_TEST invalid-free-controls=ok\n");

	kmem_cache_free(cache, next);
	next = NULL;

	for (i = 2; i < 16; i++) {
		next = kmem_cache_alloc(cache, GFP_KERNEL);

		if (!next || softtag_alias_info(next, &info) ||
		    info.generation != i || info.base != first.base)
			goto out;

		alias_test_fill(next, i);
		if (!alias_test_check(next, i))
			goto out;

		kmem_cache_free(cache, next);
		next = NULL;
	}

	next = kmem_cache_alloc(cache, GFP_KERNEL);
	if (next)
		goto out;

	ret = 0;

out:
	if (pin)
		kmem_cache_free(cache, pin);
	if (victim)
		kmem_cache_free(cache, victim);
	if (keeper)
		kmem_cache_free(cache, keeper);
	if (next)
		kmem_cache_free(cache, next);

	migrate_enable();

	if (ret)
		pr_err("SOFTTAG_ALIAS_TEST FAIL: setup, reuse or policy control\n");
	else
		pr_info("SOFTTAG_ALIAS_TEST PASS: "
			 "object history, alias rotation, reset, invalid frees, 16-view stop\n");

	return ret;
}
late_initcall(softtag_alias_test_init);
