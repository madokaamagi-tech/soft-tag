#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kasan-enabled.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>

struct softtag_probe_object {
	u64 value[4];
};

static bool softtag_probe_enabled;

static int __init softtag_cache_probe_setup(char *arg)
{
	if (!arg)
		return 0;
	if (!strcmp(arg, "1"))
		softtag_probe_enabled = true;
	else if (!strcmp(arg, "0"))
		softtag_probe_enabled = false;
	else
		return 0;

	return 1;
}
__setup("softtag_cache_probe=", softtag_cache_probe_setup);

static int __init softtag_cache_probe_init(void)
{
	struct kmem_cache *cache;
	struct softtag_probe_object *objects[2] = {};
	unsigned int round, i, j;
	int ret = 0;

	if (!softtag_probe_enabled)
		return 0;

	if (!kasan_hw_tags_enabled()) {
		pr_err("SOFTTAG_PROBE hardware KASAN is not enabled\n");
		return -EOPNOTSUPP;
	}

	cache = kmem_cache_create("softtag_probe_cache", sizeof(struct softtag_probe_object),
				  0, SLAB_NO_MERGE, NULL);
	if (!cache) {
		pr_err("SOFTTAG_PROBE cache creation failed\n");
		return -ENOMEM;
	}

	pr_info("SOFTTAG_PROBE start object_size=%zu rounds=2 objects=2\n",
			sizeof(struct softtag_probe_object));

	for (round = 0; round < 2; round++) {
		for (i = 0; i < ARRAY_SIZE(objects); i++) {
			pr_info("SOFTTAG_PROBE request round=%u slot=%u\n", round, i);
			objects[i] = kmem_cache_alloc(cache, GFP_KERNEL);
			if (!objects[i]) {
				ret = -ENOMEM;
				goto out;
			}
			for (j = 0; j < ARRAY_SIZE(objects[i]->value); j++)
				WRITE_ONCE(objects[i]->value[j],
					   0x100ULL * (round + 1) + 0x10ULL * i + j);
		}

		/* Verify both objects while they are still live. */
		for (i = 0; i < ARRAY_SIZE(objects); i++) {
			for (j = 0; j < ARRAY_SIZE(objects[i]->value); j++) {
				u64 expected = 0x100ULL * (round + 1) + 0x10ULL * i + j;
				if (READ_ONCE(objects[i]->value[j]) != expected) {
					ret = -EIO;
					goto out;
				}
			}
			pr_info("SOFTTAG_PROBE live-ok round=%u slot=%u ptr=%px\n",
					round, i, objects[i]);
		}

		for (i = 0; i < ARRAY_SIZE(objects); i++) {
			pr_info("SOFTTAG_PROBE release round=%u slot=%u ptr=%px\n",
					round, i, objects[i]);
			kmem_cache_free(cache, objects[i]);
			objects[i]=NULL;
		}
	}
out:
	for (i = 0; i < ARRAY_SIZE(objects); i++) 
		if (objects[i])
			kmem_cache_free(cache, objects[i]);
	kmem_cache_destroy(cache);

	if (ret)
		pr_err("SOFTTAG_PROBE FAIL error=%d\n", ret);
	else
		pr_info("SOFTTAG_PROBE PASS: four live objects checked and freed; cache destroyed\n");

	return ret;
}
late_initcall(softtag_cache_probe_init);
