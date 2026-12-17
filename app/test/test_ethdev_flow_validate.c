/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Stephen Hemminger
 */

#include <string.h>

#include <rte_common.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_flow.h>
#include <rte_bus_vdev.h>

#include "test.h"

/*
 * The device independent parts of the flow API: the checks done before a
 * rule reaches the driver, and what happens to a rule that passes them.
 *
 * Neither can be reached through testpmd. Its parser requires the trailing
 * "end" token and only produces valid enum values, so a malformed rule is
 * rejected as a syntax error before the library sees it, and no driver it
 * can drive accepts a rule without hardware behind it.
 *
 * A port is needed whose driver supplies flow operations, otherwise
 * rte_flow_ops_get() fails with ENOSYS before any check runs. The null
 * driver provides them and accepts exactly one rule: a pattern and an
 * action list holding nothing but VOID. That gives two usable sentinels.
 * A rule built from VOID returns success only if it reached the driver,
 * and any rule the driver cannot honour comes back as ENOTSUP, so an
 * EINVAL can only have come from the library.
 */

#define NULL_VDEV_NAME "net_null_flow_validate"

/* Guaranteed to be out of range of the item and action tables. */
#define BOGUS_TYPE INT32_MAX

static uint16_t test_port_id = RTE_MAX_ETHPORTS;

static int
testsuite_setup(void)
{
	int ret;

	ret = rte_vdev_init(NULL_VDEV_NAME, NULL);
	if (ret != 0) {
		printf("failed to create %s: %s\n", NULL_VDEV_NAME,
		       rte_strerror(-ret));
		return TEST_SKIPPED;
	}

	ret = rte_eth_dev_get_port_by_name(NULL_VDEV_NAME, &test_port_id);
	if (ret != 0) {
		printf("failed to find port for %s\n", NULL_VDEV_NAME);
		rte_vdev_uninit(NULL_VDEV_NAME);
		return TEST_FAILED;
	}

	return TEST_SUCCESS;
}

static void
testsuite_teardown(void)
{
	if (test_port_id != RTE_MAX_ETHPORTS)
		rte_vdev_uninit(NULL_VDEV_NAME);
	test_port_id = RTE_MAX_ETHPORTS;
}

/*
 * A rule that is well formed and that the null driver accepts: it asks to
 * match nothing and to do nothing. Used wherever a test needs one part of
 * a rule to be beyond reproach while it varies another.
 */
static const struct rte_flow_attr good_attr = {
	.ingress = 1,
};

static const struct rte_flow_item good_pattern[] = {
	{ .type = RTE_FLOW_ITEM_TYPE_VOID },
	{ .type = RTE_FLOW_ITEM_TYPE_END },
};

static const struct rte_flow_action good_actions[] = {
	{ .type = RTE_FLOW_ACTION_TYPE_VOID },
	{ .type = RTE_FLOW_ACTION_TYPE_END },
};

/* A rule the library accepts but the null driver has no way to honour. */
static const struct rte_flow_item match_pattern[] = {
	{ .type = RTE_FLOW_ITEM_TYPE_ETH },
	{ .type = RTE_FLOW_ITEM_TYPE_END },
};

static const struct rte_flow_action drop_actions[] = {
	{ .type = RTE_FLOW_ACTION_TYPE_DROP },
	{ .type = RTE_FLOW_ACTION_TYPE_END },
};

/*
 * Run one validation and check it was refused in the expected way.
 *
 * An ENOTSUP from the null driver means the rule passed the library checks
 * and was handed down. Anything else was rejected by the library before the
 * driver was called, which is what the error type then describes.
 */
static int
check_validate(const char *what,
	       const struct rte_flow_attr *attr,
	       const struct rte_flow_item *pattern,
	       const struct rte_flow_action *actions,
	       int expected_errno,
	       enum rte_flow_error_type expected_type)
{
	struct rte_flow_error error;
	int ret;

	/* Poisoned so that a stale type is not mistaken for a real one. */
	memset(&error, 0x11, sizeof(error));

	ret = rte_flow_validate(test_port_id, attr, pattern, actions, &error);

	TEST_ASSERT(ret == -expected_errno,
		    "%s: expected %d (%s), got %d (%s)", what,
		    -expected_errno, rte_strerror(expected_errno),
		    ret, rte_strerror(rte_errno));
	TEST_ASSERT(rte_errno == expected_errno,
		    "%s: rte_errno is %d, expected %d", what,
		    rte_errno, expected_errno);
	TEST_ASSERT(error.type == expected_type,
		    "%s: error type is %d, expected %d", what,
		    error.type, expected_type);

	return TEST_SUCCESS;
}

/*
 * Reached the driver, which then refused it because the null device cannot
 * match or act on traffic. The error type says which part it objected to,
 * and that it is not one of the library's own types confirms the rule was
 * passed down rather than stopped on the way.
 */
static int
check_passed_down(const char *what,
		  const struct rte_flow_attr *attr,
		  const struct rte_flow_item *pattern,
		  const struct rte_flow_action *actions,
		  enum rte_flow_error_type expected_type)
{
	return check_validate(what, attr, pattern, actions, ENOTSUP,
			      expected_type);
}

/*
 * A rule the whole stack agrees to: the library checks pass and the null
 * driver accepts it. The error structure must be left alone on success.
 */
static int
check_accepted(const char *what,
	       const struct rte_flow_attr *attr,
	       const struct rte_flow_item *pattern,
	       const struct rte_flow_action *actions)
{
	struct rte_flow_error error;
	int ret;

	memset(&error, 0x11, sizeof(error));

	ret = rte_flow_validate(test_port_id, attr, pattern, actions, &error);

	TEST_ASSERT(ret == 0, "%s: expected success, got %d (%s): %s", what,
		    ret, rte_strerror(rte_errno),
		    error.message != NULL ? error.message : "no message");

	return TEST_SUCCESS;
}

/*
 * rte_flow_create() does the same checks before calling the driver.
 * Only rules that fail, in the library or the driver, are passed here;
 * the rule the driver accepts is covered separately, since it returns
 * a handle to release.
 */
static int
check_create(const char *what,
	     const struct rte_flow_attr *attr,
	     const struct rte_flow_item *pattern,
	     const struct rte_flow_action *actions,
	     int expected_errno,
	     enum rte_flow_error_type expected_type)
{
	struct rte_flow_error error;
	struct rte_flow *flow;

	memset(&error, 0x11, sizeof(error));

	flow = rte_flow_create(test_port_id, attr, pattern, actions, &error);

	TEST_ASSERT(flow == NULL, "%s: rule was unexpectedly created", what);
	TEST_ASSERT(rte_errno == expected_errno,
		    "%s: rte_errno is %d (%s), expected %d (%s)", what,
		    rte_errno, rte_strerror(rte_errno),
		    expected_errno, rte_strerror(expected_errno));
	TEST_ASSERT(error.type == expected_type,
		    "%s: error type is %d, expected %d", what,
		    error.type, expected_type);

	return TEST_SUCCESS;
}

static int
test_flow_create_checks(void)
{
	static const struct rte_flow_attr no_dir = { 0 };
	struct rte_flow_item bogus_pattern[] = {
		{ .type = (enum rte_flow_item_type)BOGUS_TYPE },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_attr reserved = { .ingress = 1, .reserved = 1 };

	/* A rule the driver will not honour still reaches it. */
	TEST_ASSERT_SUCCESS(check_create("drop action", &good_attr,
			good_pattern, drop_actions, ENOTSUP,
			RTE_FLOW_ERROR_TYPE_ACTION), "");

	TEST_ASSERT_SUCCESS(check_create("NULL attr", NULL, good_pattern,
			good_actions, EINVAL, RTE_FLOW_ERROR_TYPE_ATTR), "");
	TEST_ASSERT_SUCCESS(check_create("NULL pattern", &good_attr, NULL,
			good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ITEM_NUM), "");
	TEST_ASSERT_SUCCESS(check_create("NULL actions", &good_attr,
			good_pattern, NULL, EINVAL,
			RTE_FLOW_ERROR_TYPE_ACTION_NUM), "");
	TEST_ASSERT_SUCCESS(check_create("no direction", &no_dir,
			good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");
	TEST_ASSERT_SUCCESS(check_create("reserved set", &reserved,
			good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");
	TEST_ASSERT_SUCCESS(check_create("unknown item", &good_attr,
			bogus_pattern, good_actions, ENOTSUP,
			RTE_FLOW_ERROR_TYPE_ITEM), "");

	return TEST_SUCCESS;
}

/*
 * rte_flow_actions_update() takes an action list from the application too,
 * and checks it the same way. The flow handle is passed straight to the
 * driver, so a NULL one is harmless here: the null driver has no
 * actions_update operation, so a list which passes the checks ends up as
 * ENOSYS.
 */
static int
check_actions_update(const char *what,
		     const struct rte_flow_action *actions,
		     int expected_errno,
		     enum rte_flow_error_type expected_type)
{
	struct rte_flow_error error;
	int ret;

	memset(&error, 0x11, sizeof(error));

	ret = rte_flow_actions_update(test_port_id, NULL, actions, &error);

	TEST_ASSERT(ret == -expected_errno,
		    "%s: expected %d (%s), got %d (%s)", what,
		    -expected_errno, rte_strerror(expected_errno),
		    ret, rte_strerror(rte_errno));
	TEST_ASSERT(error.type == expected_type,
		    "%s: error type is %d, expected %d", what,
		    error.type, expected_type);

	return TEST_SUCCESS;
}

static int
test_flow_actions_update_checks(void)
{
	struct rte_flow_action unterminated[RTE_FLOW_MAX_ACTION + 1] = { 0 };
	struct rte_flow_action bogus[] = {
		{ .type = (enum rte_flow_action_type)BOGUS_TYPE },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};
	unsigned int i;

	/* A well formed list reaches the driver, which has no update op. */
	TEST_ASSERT_SUCCESS(check_actions_update("valid actions", good_actions,
			ENOSYS, RTE_FLOW_ERROR_TYPE_UNSPECIFIED), "");

	TEST_ASSERT_SUCCESS(check_actions_update("NULL actions", NULL,
			EINVAL, RTE_FLOW_ERROR_TYPE_ACTION_NUM), "");

	TEST_ASSERT_SUCCESS(check_actions_update("unknown action", bogus,
			ENOTSUP, RTE_FLOW_ERROR_TYPE_ACTION), "");

	for (i = 0; i < RTE_DIM(unterminated); i++)
		unterminated[i].type = RTE_FLOW_ACTION_TYPE_VOID;
	TEST_ASSERT_SUCCESS(check_actions_update("no END", unterminated,
			EINVAL, RTE_FLOW_ERROR_TYPE_ACTION_NUM), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_good(void)
{
	/* The no-op rule is accepted all the way through the driver. */
	TEST_ASSERT_SUCCESS(check_accepted("no-op rule", &good_attr,
			good_pattern, good_actions), "");

	/*
	 * A rule the library is happy with but the driver cannot honour. The
	 * error points at the offending item or action, which only the driver
	 * is in a position to name.
	 */
	TEST_ASSERT_SUCCESS(check_passed_down("match pattern", &good_attr,
			match_pattern, good_actions,
			RTE_FLOW_ERROR_TYPE_ITEM), "");
	TEST_ASSERT_SUCCESS(check_passed_down("drop action", &good_attr,
			good_pattern, drop_actions,
			RTE_FLOW_ERROR_TYPE_ACTION), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_missing_args(void)
{
	TEST_ASSERT_SUCCESS(check_validate("NULL attr", NULL, good_pattern,
			good_actions, EINVAL, RTE_FLOW_ERROR_TYPE_ATTR), "");

	TEST_ASSERT_SUCCESS(check_validate("NULL pattern", &good_attr, NULL,
			good_actions, EINVAL, RTE_FLOW_ERROR_TYPE_ITEM_NUM), "");

	TEST_ASSERT_SUCCESS(check_validate("NULL actions", &good_attr,
			good_pattern, NULL, EINVAL,
			RTE_FLOW_ERROR_TYPE_ACTION_NUM), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_direction(void)
{
	static const struct rte_flow_attr no_dir = { 0 };
	static const struct rte_flow_attr egress = { .egress = 1 };
	static const struct rte_flow_attr transfer = { .transfer = 1 };
	static const struct rte_flow_attr both = {
		.ingress = 1, .egress = 1,
	};
	static const struct rte_flow_attr transfer_ingress = {
		.transfer = 1, .ingress = 1,
	};
	static const struct rte_flow_attr transfer_egress = {
		.transfer = 1, .egress = 1,
	};

	TEST_ASSERT_SUCCESS(check_validate("no direction", &no_dir,
			good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");

	/* Egress only, and both directions at once, are accepted. */
	TEST_ASSERT_SUCCESS(check_accepted("egress", &egress, good_pattern,
			good_actions), "");
	TEST_ASSERT_SUCCESS(check_accepted("ingress and egress", &both,
			good_pattern, good_actions), "");

	/*
	 * A transfer rule needs no direction, and must not carry one. The
	 * library lets it through; the null driver has no switch domain to
	 * apply it to, so it is the driver that objects.
	 */
	TEST_ASSERT_SUCCESS(check_passed_down("transfer", &transfer,
			good_pattern, good_actions,
			RTE_FLOW_ERROR_TYPE_ATTR_TRANSFER), "");
	TEST_ASSERT_SUCCESS(check_validate("transfer with ingress",
			&transfer_ingress, good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");
	TEST_ASSERT_SUCCESS(check_validate("transfer with egress",
			&transfer_egress, good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_reserved(void)
{
	struct rte_flow_attr attr;

	/* Reserved bits must be rejected whatever else the rule asks for. */
	memset(&attr, 0, sizeof(attr));
	attr.ingress = 1;
	attr.reserved = 1;
	TEST_ASSERT_SUCCESS(check_validate("reserved with ingress", &attr,
			good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");

	memset(&attr, 0, sizeof(attr));
	attr.transfer = 1;
	attr.reserved = 1;
	TEST_ASSERT_SUCCESS(check_validate("reserved with transfer", &attr,
			good_pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ATTR), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_unknown_type(void)
{
	struct rte_flow_item pattern[] = {
		{ .type = (enum rte_flow_item_type)BOGUS_TYPE },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action actions[] = {
		{ .type = (enum rte_flow_action_type)BOGUS_TYPE },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};

	TEST_ASSERT_SUCCESS(check_validate("unknown item", &good_attr, pattern,
			good_actions, ENOTSUP, RTE_FLOW_ERROR_TYPE_ITEM), "");

	TEST_ASSERT_SUCCESS(check_validate("unknown action", &good_attr,
			good_pattern, actions, ENOTSUP,
			RTE_FLOW_ERROR_TYPE_ACTION), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_private_type(void)
{
	/* Negative types belong to the driver and must be passed through. */
	struct rte_flow_item pattern[] = {
		{ .type = (enum rte_flow_item_type)-1 },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action actions[] = {
		{ .type = (enum rte_flow_action_type)-1 },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};

	TEST_ASSERT_SUCCESS(check_passed_down("private item", &good_attr,
			pattern, good_actions,
			RTE_FLOW_ERROR_TYPE_ITEM), "");

	TEST_ASSERT_SUCCESS(check_passed_down("private action", &good_attr,
			good_pattern, actions,
			RTE_FLOW_ERROR_TYPE_ACTION), "");

	return TEST_SUCCESS;
}

/*
 * A list of exactly the limit, counting the END element, is still valid.
 * One element longer has no END within reach and must be rejected.
 */
static int
test_flow_validate_pattern_limit(void)
{
	struct rte_flow_item pattern[RTE_FLOW_MAX_PATTERN + 1] = { 0 };
	unsigned int i;

	for (i = 0; i < RTE_DIM(pattern); i++)
		pattern[i].type = RTE_FLOW_ITEM_TYPE_VOID;

	pattern[RTE_FLOW_MAX_PATTERN - 1].type = RTE_FLOW_ITEM_TYPE_END;
	TEST_ASSERT_SUCCESS(check_accepted("pattern at limit", &good_attr,
			pattern, good_actions), "");

	pattern[RTE_FLOW_MAX_PATTERN - 1].type = RTE_FLOW_ITEM_TYPE_VOID;
	pattern[RTE_FLOW_MAX_PATTERN].type = RTE_FLOW_ITEM_TYPE_END;
	TEST_ASSERT_SUCCESS(check_validate("pattern past limit", &good_attr,
			pattern, good_actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ITEM_NUM), "");

	return TEST_SUCCESS;
}

static int
test_flow_validate_action_limit(void)
{
	struct rte_flow_action actions[RTE_FLOW_MAX_ACTION + 1] = { 0 };
	unsigned int i;

	for (i = 0; i < RTE_DIM(actions); i++)
		actions[i].type = RTE_FLOW_ACTION_TYPE_VOID;

	actions[RTE_FLOW_MAX_ACTION - 1].type = RTE_FLOW_ACTION_TYPE_END;
	TEST_ASSERT_SUCCESS(check_accepted("actions at limit", &good_attr,
			good_pattern, actions), "");

	actions[RTE_FLOW_MAX_ACTION - 1].type = RTE_FLOW_ACTION_TYPE_VOID;
	actions[RTE_FLOW_MAX_ACTION].type = RTE_FLOW_ACTION_TYPE_END;
	TEST_ASSERT_SUCCESS(check_validate("actions past limit", &good_attr,
			good_pattern, actions, EINVAL,
			RTE_FLOW_ERROR_TYPE_ACTION_NUM), "");

	return TEST_SUCCESS;
}

/*
 * The accepted rule goes through the whole lifecycle. This is the only path
 * that reaches the driver's create, destroy and flush operations, and so the
 * only one where the library's handling of a successful rule is exercised.
 */
static int
test_flow_rule_lifecycle(void)
{
	struct rte_flow_error error;
	struct rte_flow *flow, *flow2;
	int ret;

	memset(&error, 0x11, sizeof(error));
	flow = rte_flow_create(test_port_id, &good_attr, good_pattern,
			       good_actions, &error);
	TEST_ASSERT(flow != NULL, "create failed: %s (%s)",
		    rte_strerror(rte_errno),
		    error.message != NULL ? error.message : "no message");

	memset(&error, 0x11, sizeof(error));
	ret = rte_flow_destroy(test_port_id, flow, &error);
	TEST_ASSERT(ret == 0, "destroy failed: %d (%s)", ret,
		    rte_strerror(rte_errno));

	/* A handle which was already destroyed is no longer known. */
	memset(&error, 0x11, sizeof(error));
	ret = rte_flow_destroy(test_port_id, flow, &error);
	TEST_ASSERT(ret == -EINVAL, "destroy of stale handle returned %d", ret);
	TEST_ASSERT(error.type == RTE_FLOW_ERROR_TYPE_HANDLE,
		    "stale handle error type is %d, expected %d", error.type,
		    RTE_FLOW_ERROR_TYPE_HANDLE);

	/* Flush releases what is left behind. */
	flow = rte_flow_create(test_port_id, &good_attr, good_pattern,
			       good_actions, &error);
	TEST_ASSERT(flow != NULL, "create failed: %s",
		    rte_strerror(rte_errno));
	flow2 = rte_flow_create(test_port_id, &good_attr, good_pattern,
				good_actions, &error);
	TEST_ASSERT(flow2 != NULL, "second create failed: %s",
		    rte_strerror(rte_errno));
	TEST_ASSERT(flow2 != flow, "two rules got the same handle");

	memset(&error, 0x11, sizeof(error));
	ret = rte_flow_flush(test_port_id, &error);
	TEST_ASSERT(ret == 0, "flush failed: %d (%s)", ret,
		    rte_strerror(rte_errno));

	/* Flushing again with nothing left must still succeed. */
	ret = rte_flow_flush(test_port_id, &error);
	TEST_ASSERT(ret == 0, "flush of empty list failed: %d", ret);

	return TEST_SUCCESS;
}

/* A bad port must be reported as such, not as a bad rule. */
static int
test_flow_validate_bad_port(void)
{
	struct rte_flow_error error;
	int ret;

	memset(&error, 0x11, sizeof(error));
	ret = rte_flow_validate(RTE_MAX_ETHPORTS, NULL, NULL, NULL, &error);

	TEST_ASSERT(ret == -ENODEV, "expected ENODEV, got %d (%s)",
		    ret, rte_strerror(rte_errno));

	return TEST_SUCCESS;
}

static struct unit_test_suite flow_validate_testsuite = {
	.suite_name = "flow validate",
	.setup = testsuite_setup,
	.teardown = testsuite_teardown,
	.unit_test_cases = {
		TEST_CASE(test_flow_validate_good),
		TEST_CASE(test_flow_validate_missing_args),
		TEST_CASE(test_flow_validate_direction),
		TEST_CASE(test_flow_validate_reserved),
		TEST_CASE(test_flow_validate_unknown_type),
		TEST_CASE(test_flow_validate_private_type),
		TEST_CASE(test_flow_validate_pattern_limit),
		TEST_CASE(test_flow_validate_action_limit),
		TEST_CASE(test_flow_rule_lifecycle),
		TEST_CASE(test_flow_validate_bad_port),
		TEST_CASE(test_flow_create_checks),
		TEST_CASE(test_flow_actions_update_checks),
		TEST_CASES_END()
	}
};

static int
test_flow_validate(void)
{
	return unit_test_suite_runner(&flow_validate_testsuite);
}

REGISTER_FAST_TEST(ethdev_flow_validate_autotest, NOHUGE_OK, ASAN_OK,
		   test_flow_validate);
