/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host C unit test for Bazel digest xattr (`user.sha256`), lazy <= 2 GiB
 * eligibility, generation-preconditioned store race protection (D01-C5), and
 * W3 host aggregate <= 80% bandwidth cap invariants.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DTFS_DIGEST_XATTR_NAME "user.sha256"
#define DTFS_DIGEST_RAW_BYTES 32U
#define DTFS_DIGEST_DEFAULT_MAX_BYTES (2ULL * 1024ULL * 1024ULL * 1024ULL)

static bool dtfs_digest_name_valid(const char *name)
{
	if (!name || strncmp(name, "user.", 5) != 0)
		return false;
	size_t len = strlen(name);
	return len > 5 && len <= 255;
}

static int dtfs_digest_lazy_eligible(uint32_t kind_is_reg, uint64_t size,
				     uint64_t max_bytes, bool enabled)
{
	if (!enabled || !kind_is_reg)
		return -ENODATA;
	if (size > max_bytes)
		return -ENODATA;
	return 0;
}

static int dtfs_digest_preconditioned_set(uint64_t snapshot_gen,
					  uint64_t live_gen,
					  const uint8_t *raw_digest,
					  size_t digest_len)
{
	if (!raw_digest || digest_len != DTFS_DIGEST_RAW_BYTES)
		return -EINVAL;
	if (snapshot_gen != live_gen)
		return -ESTALE;
	return 0;
}

static uint64_t dtfs_host_bw_effective_bps(uint64_t link_mbps, uint32_t pct)
{
	if (pct < 1U)
		pct = 1U;
	if (pct > 100U)
		pct = 100U;
	return (link_mbps * 1000000ULL * (uint64_t)pct) / 100ULL;
}

static bool dtfs_bw_exempt_op(uint16_t op)
{
	return op == 1U || op == 19U || op == 27U || op == 28U ||
	       op == 33U || op == 34U;
}

int main(void)
{
	/* 1. Bazel --unix_digest_hash_attribute_name=user.sha256 contract */
	assert(strcmp(DTFS_DIGEST_XATTR_NAME, "user.sha256") == 0);
	assert(strstr(DTFS_DIGEST_XATTR_NAME, "dtfs") == NULL);
	assert(dtfs_digest_name_valid(DTFS_DIGEST_XATTR_NAME));
	assert(!dtfs_digest_name_valid("trusted.sha256"));
	assert(!dtfs_digest_name_valid("user."));
	assert(!dtfs_digest_name_valid(NULL));

	/* 2. Lazy <= 2 GiB cap & oversize ENODATA fallback (no fabrication) */
	assert(dtfs_digest_lazy_eligible(1, 0, DTFS_DIGEST_DEFAULT_MAX_BYTES, true) == 0);
	assert(dtfs_digest_lazy_eligible(1, DTFS_DIGEST_DEFAULT_MAX_BYTES,
					 DTFS_DIGEST_DEFAULT_MAX_BYTES, true) == 0);
	assert(dtfs_digest_lazy_eligible(1, DTFS_DIGEST_DEFAULT_MAX_BYTES + 1ULL,
					 DTFS_DIGEST_DEFAULT_MAX_BYTES, true) == -ENODATA);
	assert(dtfs_digest_lazy_eligible(0, 4096, DTFS_DIGEST_DEFAULT_MAX_BYTES, true) == -ENODATA);
	assert(dtfs_digest_lazy_eligible(1, 4096, DTFS_DIGEST_DEFAULT_MAX_BYTES, false) == -ENODATA);

	/* 3. Raw 32-byte SHA256 value & D01-C5 concurrent write race rejection */
	uint8_t digest32[DTFS_DIGEST_RAW_BYTES] = { 0xe3, 0xb0, 0xc4, 0x42 };
	assert(dtfs_digest_preconditioned_set(7, 7, digest32, 32) == 0);
	assert(dtfs_digest_preconditioned_set(7, 8, digest32, 32) == -ESTALE);
	assert(dtfs_digest_preconditioned_set(7, 7, digest32, 64) == -EINVAL);

	/* 4. W3 host <= 80% aggregate bandwidth cap & control-plane exemptions */
	assert(dtfs_host_bw_effective_bps(20000ULL, 80U) == 16000000000ULL);
	assert(dtfs_bw_exempt_op(1U) && dtfs_bw_exempt_op(19U) &&
	       dtfs_bw_exempt_op(27U) && dtfs_bw_exempt_op(33U) &&
	       dtfs_bw_exempt_op(34U));
	assert(!dtfs_bw_exempt_op(9U) && !dtfs_bw_exempt_op(10U) &&
	       !dtfs_bw_exempt_op(31U) && !dtfs_bw_exempt_op(32U));

	printf("digest-xattr & host-bw unit checks: PASS\n");
	return 0;
}
