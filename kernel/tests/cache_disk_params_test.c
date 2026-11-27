// SPDX-License-Identifier: GPL-2.0-only
/* Host K-unit for the Phase 4 local-disk cache parameter contract
 * (dtfs_cache_disk.h).  It exercises the exact boundaries frozen by
 * UC-033 A10: percent 1..90, bytes=0 semantics, min_free/block_bytes
 * limits, path safety and the capacity/admission arithmetic.  The same
 * header compiles into dtfs.ko, so a pass here is evidence about the
 * module's own validator, not a parallel reimplementation.
 *
 * Build/run (dtfs-ci image, pinned GCC):
 *   gcc-13 -std=gnu11 -Wall -Wextra -Werror -I kernel \
 *       kernel/tests/cache_disk_params_test.c -o /tmp/cdisktest && /tmp/cdisktest
 */
#include "dtfs_cache_disk.h"

#include <stdio.h>
#include <stdlib.h>

static unsigned long checks;
static unsigned long failures;

#define CHECK(cond) do {						\
	checks++;							\
	if (!(cond)) {							\
		failures++;						\
		fprintf(stderr, "FAIL %s:%d: %s\n",			\
			__FILE__, __LINE__, #cond);			\
	}								\
} while (0)

#define CHECK_RET(expr, want) do {					\
	int got_ = (expr);						\
	checks++;							\
	if (got_ != (want)) {						\
		failures++;						\
		fprintf(stderr, "FAIL %s:%d: %s = %d, want %d\n",	\
			__FILE__, __LINE__, #expr, got_, (want));	\
	}								\
} while (0)

static struct dtfs_cdisk_config base_config(void)
{
	struct dtfs_cdisk_config cfg;

	cfg.enabled = true;
	cfg.verify = true;
	cfg.percent = DTFS_CDISK_PERCENT_DEFAULT;
	cfg.bytes = 0;
	cfg.min_free_bytes = DTFS_CDISK_MIN_FREE_DEFAULT;
	cfg.block_bytes = DTFS_CDISK_BLOCK_DEFAULT;
	cfg.path = "/var/lib/dtfs-cache";
	return cfg;
}

static void test_parse_u64(void)
{
	u64 value = 0;

	CHECK_RET(dtfs_cdisk_parse_u64("", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("-1", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("+1", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64(" 1", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("1 ", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("1x", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("0", &value), 0);
	CHECK(value == 0);
	CHECK_RET(dtfs_cdisk_parse_u64("0", &value), 0);
	CHECK_RET(dtfs_cdisk_parse_u64("1073741824", &value), 0);
	CHECK(value == 1073741824ULL);
	CHECK_RET(dtfs_cdisk_parse_u64("18446744073709551615", &value), 0);
	CHECK(value == ~0ULL);
	CHECK_RET(dtfs_cdisk_parse_u64("18446744073709551616", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_u64("0000000000000000000001", &value),
		  -EINVAL); /* more than 20 digits */
}

static void test_parse_bool(void)
{
	bool value = false;

	CHECK_RET(dtfs_cdisk_parse_bool("true", &value), 0);
	CHECK(value);
	CHECK_RET(dtfs_cdisk_parse_bool("false", &value), 0);
	CHECK(!value);
	CHECK_RET(dtfs_cdisk_parse_bool("1", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_bool("0", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_bool("yes", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_bool("TRUE", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_bool(NULL, &value), -EINVAL);
}

static void test_parse_percent(void)
{
	unsigned int value = 0;

	CHECK_RET(dtfs_cdisk_parse_percent("0", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_percent("1", &value), 0);
	CHECK(value == 1);
	CHECK_RET(dtfs_cdisk_parse_percent("90", &value), 0);
	CHECK(value == 90);
	CHECK_RET(dtfs_cdisk_parse_percent("91", &value), -EINVAL);
	CHECK_RET(dtfs_cdisk_parse_percent("4294967296", &value), -EINVAL);
}

static void test_path(void)
{
	CHECK(dtfs_cdisk_path_valid("/var/lib/dtfs-cache"));
	CHECK(dtfs_cdisk_path_valid("/"));
	CHECK(!dtfs_cdisk_path_valid(NULL));
	CHECK(!dtfs_cdisk_path_valid(""));
	CHECK(!dtfs_cdisk_path_valid("relative/path"));
	CHECK(!dtfs_cdisk_path_valid("/a/../b"));
	CHECK(!dtfs_cdisk_path_valid("/.."));
	CHECK(!dtfs_cdisk_path_valid("/a//b"));
	CHECK(!dtfs_cdisk_path_valid("/a/"));
	CHECK(!dtfs_cdisk_path_valid("/a,b"));
	CHECK(!dtfs_cdisk_path_valid("/a\tb"));
	{
		char *long_path = malloc(DTFS_CDISK_PATH_MAX + 1);

		if (!long_path) {
			CHECK(0);
			return;
		}
		long_path[0] = '/';
		memset(long_path + 1, 'a', DTFS_CDISK_PATH_MAX);
		long_path[DTFS_CDISK_PATH_MAX] = '\0';
		CHECK(!dtfs_cdisk_path_valid(long_path));
		free(long_path);
	}
}

static void test_validate(void)
{
	struct dtfs_cdisk_config cfg = base_config();

	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	CHECK_RET(dtfs_cdisk_validate(NULL), -EINVAL);

	/* percent boundaries */
	cfg = base_config();
	cfg.percent = 0;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.percent = 1;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.percent = 90;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.percent = 91;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);

	/* block_bytes: page floor, 64 MiB ceiling, power of two required */
	cfg = base_config();
	cfg.block_bytes = 0;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.block_bytes = 4095;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.block_bytes = 4096;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.block_bytes = 4096 * 3;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.block_bytes = 1ULL << 20;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.block_bytes = 64ULL << 20;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.block_bytes = (64ULL << 20) + 1;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);

	/* bytes=0 derives from percent; a nonzero cap must hold one entry
	 * and stay above the free-space floor. */
	cfg = base_config();
	cfg.bytes = 0;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.bytes = (1ULL << 20) - 1;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.bytes = 1ULL << 20;
	cfg.min_free_bytes = 1ULL << 20;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.min_free_bytes = (1ULL << 20) - 1;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);

	/* path required only when the node switch is on */
	cfg = base_config();
	cfg.path = NULL;
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
	cfg.enabled = false;
	CHECK_RET(dtfs_cdisk_validate(&cfg), 0);
	cfg.path = "relative";
	CHECK_RET(dtfs_cdisk_validate(&cfg), -EINVAL);
}

static void test_capacity(void)
{
	u64 total = 100ULL << 30; /* 100 GiB */
	u64 pct = 50ULL << 30;

	CHECK(dtfs_cdisk_effective_capacity(total, 0, 50) == pct);
	CHECK(dtfs_cdisk_effective_capacity(total, 10ULL << 30, 50) ==
	      (10ULL << 30)); /* absolute cap is smaller */
	CHECK(dtfs_cdisk_effective_capacity(total, 80ULL << 30, 50) == pct);
	CHECK(dtfs_cdisk_effective_capacity(total, 0, 1) == (1ULL << 30));
	CHECK(dtfs_cdisk_effective_capacity(total, 0, 90) == (90ULL << 30));
	CHECK(dtfs_cdisk_effective_capacity(99, 0, 90) == 89);
	/* 32-bit-total style arithmetic must not overflow */
	CHECK(dtfs_cdisk_effective_capacity(~0ULL, 0, 90) < ~0ULL);

	CHECK(dtfs_cdisk_fits(0, 10, 10));
	CHECK(!dtfs_cdisk_fits(0, 10, 11));
	CHECK(dtfs_cdisk_fits(5, 10, 5));
	CHECK(!dtfs_cdisk_fits(5, 10, 6));
	CHECK(!dtfs_cdisk_fits(11, 10, 0));
	/* used+need must not wrap into a false admit */
	CHECK(!dtfs_cdisk_fits(~0ULL - 2, ~0ULL, 4));

	CHECK(dtfs_cdisk_min_free_ok(10, 5, 5));
	CHECK(!dtfs_cdisk_min_free_ok(10, 5, 6));
	CHECK(!dtfs_cdisk_min_free_ok(4, 5, 0));
	CHECK(!dtfs_cdisk_min_free_ok(2, ~0ULL - 1, 4));
}

int main(void)
{
	test_parse_u64();
	test_parse_bool();
	test_parse_percent();
	test_path();
	test_validate();
	test_capacity();

	if (failures) {
		fprintf(stderr, "cache_disk_params: %lu/%lu checks failed\n",
			failures, checks);
		return 1;
	}
	printf("cache_disk_params: PASS (%lu checks)\n", checks);
	return 0;
}
