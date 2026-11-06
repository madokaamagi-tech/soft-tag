#include <linux/bitmap.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kasan-enabled.h>
#include <linux/kasan-tags.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/object_reuse.h>
#include <linux/page_alias.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>

#include <asm/barrier.h>
#include <asm/memory.h>
#include <asm/mte-kasan.h>

#define OBJR_GRANULE_SIZE 16U
#define OBJR_GRANULES (PAGE_SIZE / OR_GRANULE_SIZE)
#define OBJR_NR_TAGS (KASAN_TAG_MAX - KASAN_TAG_MIN + 1)
#define OBJR_LIVE_MASK ((u16)GENMASK(OR_NR_TAGS - 1, 0))

struct obj_reuse_small_page {
	struct list_head node;
	void *raw;
	unsigned int live_objects;
	bool draining;
	DECLARE_BITMAP(occupied, OR_GRANULES);
	u16 history[OR_GRANULES];
};

struct obj_reuse_object {
	struct list_head node;
	void *ptr;
	void *raw;
	struct obj_reuse_small_page *page;
	unsigned int first, ngrans;
	size_t rounded;
	bool free_retagged;
};

struct obj_reuse_pool {
	struct mutex lock;
	struct page_alias_pool *backing;
	struct list_head pages;
	struct list_head objects;
	bool closing;
};

static void obj_reuse_set_tags(void *raw, size_t bytes, u8 full_tag)
{
	mte_set_mem_tag_range(raw, bytes, full_tag, false);
	dsb(ish);
}

static void *obj_reuse_tagged(void *raw, unsigned int tag)
{
	return (void *)__tag_set(raw, KASAN_TAG_MIN + tag);
}

static int obj_reuse_choose_tag(struct obj_reuse_small_page *page, unsigned int first, unsigned int ngrans)
{
	u16 used = 0;
	u8 candidates[OR_NR_TAGS];
	unsigned int i, n = 0;

	for (i = first; i < first + ngrans; i++)
		used |= page->history[i];
	for (i = 0; i < OR_NR_TAGS; i++)
		if (!(used & BIT(i)))
			candidates[n++] = i;
	return n ? candidates[get_random_u32_below(n)] : -1;
}

static int obj_reuse_find_hole(struct obj_reuse_small_page *page, unsigned int ngrans,
			int *tag)
{
	unsigned int first;

	for (first = 0; first + ngrans <= OR_GRANULES; first++) {
		if (find_next_bit(page->occupied, first + ngrans, first) <
		    first + ngrans)
			continue;
		*tag = obj_reuse_choose_tag(page, first, ngrans);
		if (*tag >= 0)
			return first;
	}
	return -1;
}

static struct obj_reuse_small_page *obj_reuse_new_small_page(struct object_reuse_pool *pool)
{
	struct obj_reuse_small_page *page, *idle = NULL;
	bool added = false;
	void *raw;

	list_fobj_reuse_each_entry(page, &pool->pages, node) {
		if (!page->raw) {
			idle = page;
			break;
		}
	}
	if (!idle) {
		idle = kzalloc(sizeof(*idle), GFP_KERNEL);
		if (!idle)
			return ERR_PTR(-ENOMEM);
		added = true;
	}
	raw = page_alias_alloc(pool->backing, PAGE_SIZE);
	if (IS_ERR(raw)) {
		if (added)
			kfree(idle);
		return raw;
	}

	obj_reuse_set_tags(raw, PAGE_SIZE, KASAN_TAG_INVALID);
	bitmap_zero(idle->occupied, OR_GRANULES);
	memset(idle->history, 0, sizeof(idle->history));
	idle->live_objects = 0;
	idle->draining = false;
	idle->raw = raw;
	if (added)
		list_add_tail(&idle->node, &pool->pages);
	return idle;
}

struct object_reuse_pool *object_reuse_pool_create(unsigned int max_ranges)
{
	struct object_reuse_pool *pool;
	struct page_alias_pool *backing;

	if(!kasan_hw_tags_enabled() || system_uses_mte_sync_obj_reuse_asymm_mode())
		return ERR_PTR(-EOPNOTSUPP);
	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool)
		return ERR_PTR(-ENOMEM);
	backing = page_alias_pool_create_tagged(max_ranges);
	if (IS_ERR(backing)) {
		kfree(pool);
		return (void *)backing;
	}
	pool->backing = backing;
	mutex_init(&pool->lock);
	INIT_LIST_HEAD(&pool->pages);
	INIT_LIST_HEAD(&pool->objects);
	return pool;
}

void *object_reuse_alloc(struct object_reuse_pool *pool, size_t bytes)
{
	struct obj_reuse_small_page *page = NULL, *candidate;
	struct obj_reuse_object *obj;
	unsigned int ngrans, i;
	int first = -1, tag = -1;
	void *raw, *result;

	if (IS_ERR_OR_NULL(pool) || !bytes || bytes > PAGE_ALIAS_MAX_PAGES * (size_t)PAGE_SIZE)
		return ERR_PTR(-EINVAL);
	obj = kzalloc(sizeof(*obj), GFP_KERNEL);

	if (!obj)
		return ERR_PTR(-ENOMEM);
	obj->rounded = ALIGN(bytes, OR_GRANULE_SIZE);
	mutex_lock(&pool->lock);
	if (pool->closing) {
		result = ERR_PTR(-ESHUTDOWN);
		goto failed;
	}

	if (bytes > PAGE_SIZE) {
		raw = page_alias_alloc(pool->backing, bytes);
		if (IS_ERR(raw)) {
			result = raw;
			goto failed;
		}
		obj_reuse_set_tags(raw, PAGE_ALIGN(bytes), KASAN_TAG_INVALID);
		tag = get_random_u32_below(OR_NR_TAGS);
		obj->raw = raw;
	} else {
		ngrans = obj->rounded / OR_GRANULE_SIZE;
		list_fobj_reuse_each_entry(candidate, &pool->pages, node) {
			if (!candidate->raw || candidate->draining)
				continue;
			first = obj_reuse_find_hole(candidate, ngrans, &tag);
			if (first >= 0) {
				page = candidate;
				break;
			}
		}
		if (!page) {
			page = obj_reuse_new_small_page(pool);
			if (IS_ERR(page)) {
				result = (void *)page;
				goto failed;
			}
			first = 0;
			tag = obj_reuse_choose_tag(page, first, ngrans);
		}
		bitmap_set(page->occupied, first, ngrans);
		for (i = first; i < first + ngrans; i++)
			page->history[i] |= BIT(tag);
		page->live_objects++;
		obj->page = page;
		obj->first = first;
		obj->ngrans = ngrans;
		raw = (char *)page->raw + first * OR_GRANULE_SIZE;
	}
	obj_reuse_set_tags(raw, obj->rounded, KASAN_TAG_MIN + tag);
	obj->ptr = obj_reuse_tagged(raw, tag);
	memset(obj->ptr, 0, obj->rounded);
	list_add_tail(&obj->node, &pool->objects);
	result = obj->ptr;
	mutex_unlock(&pool->lock);
	return result;
failed:
	mutex_unlock(&pool->lock);
	kfree(obj);
	return result;
}

int object_reuse_free(struct object_reuse_pool *pool, const void *ptr)
{
	struct obj_reuse_object *obj;
	struct obj_reuse_small_page *page;
	void *raw;
	int ret = -EINVAL;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	if (!ptr)
		return 0;
	mutex_lock(&pool->lock);
	if (pool->closing) {
		ret = -ESHUTDOWN;
		goto out;
	}

	list_fobj_reuse_each_entry(obj, &pool->objects, node) {
		if (obj->ptr != ptr)
			continue;
		page = obj->page;
		raw = page ? (char *)page->raw +
			obj->first * OR_GRANULE_SIZE : obj->raw;
		if (!obj->free_retagged) {
			obj_reuse_set_tags(raw, obj->rounded, KASAN_TAG_INVALID);
			obj->free_retagged = true;
		}

		if (!page || page->live_objects == 1) {
			if (page)
				page->draining = true;
			ret = page_alias_free(pool->backing,
					      page ? page->raw : obj->raw);
			if (ret)
				goto out;
			if (page) {
				page->raw = NULL;
				page->draining = false;
			}
		}
		if (page) {
			bitmap_clear(page->occupied, obj->first, obj->ngrans);
			page->live_objects--;
		}
		list_del(&obj->node);
		kfree(obj);
		ret = 0;
		goto out;
	}
out:
	mutex_unlock(&pool->lock);
	return ret;
}

int object_reuse_pool_destroy(struct object_reuse_pol *pool)
{
	struct obj_reuse_small_page *page, *tmp;
	int ret;

	if (IS_ERR_OR_NULL(pool))
		return -EINVAL;
	if (!list_empty(&pool->objects)) {
		ret = -EBUSY;
		goto out;
	}
	pool->closing = true;
	ret = page_alias_pool_destroy(pool->backing);
	if (ret)
		goto out;
	list_for_each_entry_safe(page, tmp, &pool->pages, node) {
		list_del(&page->node);
		kfree(page);
	}
out:
	mutex_unlock(&pool->lock);
	if (!ret) {
		mutex_destroy(&pool->lock);
		kfree(pool);
	}
	return ret;
}
