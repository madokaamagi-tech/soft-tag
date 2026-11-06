#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kasan.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/panic.h>
#include <linux/preempt.h>
#include <linux/slab.h>
#include <linux/softtag_history.h>
#include <linux/string.h>

#include <asm/mte-kasan.h>

struct history_object {
	u64 value[4];
};

static int history_mode = -1;

/*
 * 0: normal
 * 1: access with an old pointer after reuse
 * 2: access with an old pointer after tag exhaustion and free
 */
static int __init softtag_history_setup(char *arg)
{
	if (!arg || strlen(arg) != 1 || *arg < '0' || *arg > '2')
		return 0;

	history_mode = *arg - '0';
	return 1;
}
__setup("softtag_history_test=", softtag_history_setup);

static void history_fill(struct history_object *object, u64 value)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(object->value); i++)
		WRITE_ONCE(object->value[i], value + i);
}

static bool history_matches(struct history_object *object, u64 value)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(object->value); i++)
		if (READ_ONCE(object->value[i]) != value + i)
			return false;

	return true;
}

static void history_stale_probe(unsigned long saved)
{
	u64 value;

	pr_info("SOFTTAG_HISTORY expect synchronous MTE fault ptr=%px\n", (void *)saved);

	value = READ_ONCE(((struct history_object *)saved)->value[0]);

	panic("SOFTTAG_HISTORY: stale read unexpectedly succeeded: %llu\n", value);
}

static int __init softtag_history_test_init(void)
{
	struct kmem_cache *cache;
	struct history_object *pin = NULL, *keeper = NULL;
	struct history_object *victim = NULL, *next = NULL;
	unsigned long saved = 0;
	u16 used, seen = 0;
	bool held;
	unsigned int generation, tag;
	int ret;

	if (history_mode < 0)
		return 0;

	if (!kasan_hw_tags_enabled() || system_uses_mte_async_or_asymm_mode())
		return -EOPNOTSUPP;

	cache = kmem_cache_create("softtag_history_cache", sizeof(struct history_object),
					16, SLAB_NO_MERGE, NULL);
	if (!cache) 
		return -ENOMEM;

	ret = softtag_history_register(cache);
	if (ret) {
		kmem_cache_destroy(cache);
		return ret;
	}

	migrate_disable();
	ret = -EIO;

	/* pointer to the object that pins down the slab */
	pin = kmem_cache_alloc(cache, GFP_KERNEL);
	if (!pin)
		goto out;

	kmem_cache_free(cache, pin);

	if (softtag_history_read(pin, &used, &held) || !held)
		goto out;

	keeper = kmem_cache_alloc(cache, GFP_KERNEL);
	victim = kmem_cache_alloc(cache, GFP_KERNEL);
	if (!keeper || !victim)
		goto out;

	if (virt_to_head_page(kasan_reset_tag(pin)) != virt_to_head_page(kasan_reset_tag(victim)) ||
	    virt_to_page(kasan_reset_tag(keeper)) != virt_to_page(kasan_reset_tag(victim))) {
		pr_err("SOFTTAG_HISTORY setup: expected same-slab pin and same-page keeper\n");
		goto out;
	}

	history_fill(keeper, 0xabc0);
	saved = (unsigned long) victim;

	for (generation = 0; generation < 14; generation++) {
		if (generation)
			victim = kmem_cache_alloc(cache, GFP_KERNEL);
		/* if another range is allocated, don't count it as a success */
		if (!victim || kasan_reset_tag(victim) != kasan_reset_tag((void *)saved))
			goto out;

		tag = arch_kasan_get_tag(victim) - KASAN_TAG_MIN;

		if (tag >= 14 || (seen & BIT(tag)))
			goto out;

		seen |= BIT(tag);

		history_fill(victim, generation);

		if (!history_matches(victim, generation) || !history_matches(keeper, 0xabc0))
			goto out;

		pr_info("SOFTTAG_HISTORY generation=%u base=%px tag=%u used=%#x keeper=ok\n",
			generation, kasan_reset_tag(victim), tag, seen);

		if (history_mode == 1 && generation == 1)
			history_stale_probe(saved);

		kmem_cache_free(cache, victim);
		victim = NULL;

		if (softtag_history_read((void *)saved, &used, &held) ||
		    used != seen || held != (generation == 13) ||
		    !history_matches(keeper, 0xabc0))
			goto out;
	}

	next = kmem_cache_alloc(cache, GFP_KERNEL);
	if (!next || kasan_reset_tag(next) == kasan_reset_tag((void *)saved))
		goto out;

	history_fill(next, 0xdef0);

	if (!history_matches(next, 0xdef0) || !history_matches(keeper, 0xabc0))
		goto out;

	pr_info("SOFTTAG_HISTORY exhausted=%px used=%#x held=1 replacement=%px keeper=ok\n",
		kasan_reset_tag((void *)saved), seen, kasan_reset_tag(next));

	if (history_mode == 2)
		history_stale_probe(saved);

	ret = 0;

out:
	if (victim)
		kmem_cache_free(cache, victim);
	if (next)
		kmem_cache_free(cache, next);
	if (keeper)
		kmem_cache_free(cache, keeper);

	migrate_enable();

	if (ret)
		pr_err("SOFTTAG_HISTORY FAIL: setup, reuse or policy control\n");
	else
		pr_info("SOFTTAG_HISTORY PASS: 14 distinct tags, "
			"exhaustion held, keeper intact; cache retained\n");

	return ret;
}
late_initcall(softtag_history_test_init);
