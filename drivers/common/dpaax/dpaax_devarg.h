/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 NXP
 */

#ifndef _DPAAX_DEVARG_H_
#define _DPAAX_DEVARG_H_
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <rte_common.h>
#include <rte_devargs.h>
#include <rte_kvargs.h>
#include <rte_log.h>

#include <dev_driver.h>

static inline __rte_format_printf(3, 4) void
dpaax_devargs_dump(uint32_t level, int logtype, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	rte_vlog(level, logtype, fmt, ap);
	va_end(ap);
}

struct dpaax_devargs {
	const char *arg_key;
	void (*handle)(void *vdev, const char *key, int val);
	uint32_t flag_bit;
};

/* Shared expansions for a driver's devargs X-macro list.
 *
 * A driver declares its argument list once as a list-macro that takes the
 * per-entry operator as a parameter, for example:
 *
 *   #define MY_DEVARGS(ENTRY) \
 *     ENTRY("drv_foo", foo_handler, 0) \
 *     ENTRY("drv_bar", NULL, MY_BAR_FLAG)
 *
 * The same list then generates both the parse table and the registered
 * valid-args string by passing the matching operator below:
 *
 *   static const struct dpaax_devargs s_my_devargs[] = {
 *     MY_DEVARGS(DPAAX_DEVARG_TABLE_ENTRY)
 *   };
 *   RTE_PMD_REGISTER_PARAM_STRING(name, MY_DEVARGS(DPAAX_DEVARG_STRING_ENTRY));
 *
 * This keeps each key spelled exactly once.
 */
#define DPAAX_DEVARG_TABLE_ENTRY(key, handle, flag) {key, handle, flag},
#define DPAAX_DEVARG_STRING_ENTRY(key, handle, flag) key "=<int> "

static inline void
dpaax_get_devargs_impl(const struct dpaax_devargs *dev_args,
	uint32_t arg_num, struct rte_device *rdev, void *dev,
	uint32_t *flags, int logtype)
{
	struct rte_kvargs *kvlist;
	struct rte_kvargs_pair *pair;
	uint32_t arg_idx, kv_idx;
	uint32_t flag_bit;
	char *end = NULL;
	long parsed;
	int val;

	if (!rdev->devargs || !rdev->devargs->args || !*rdev->devargs->args)
		return;

	kvlist = rte_kvargs_parse(rdev->devargs->args, NULL);
	if (!kvlist) {
		dpaax_devargs_dump(RTE_LOG_WARNING, logtype,
			"Device %s: failed to parse devargs; ignoring all options "
			"and leaving current settings unchanged\n", rdev->name);
		return;
	}

	for (kv_idx = 0; kv_idx < kvlist->count; kv_idx++) {
		pair = &kvlist->pairs[kv_idx];
		for (arg_idx = 0; arg_idx < arg_num; arg_idx++) {
			if (strcmp(pair->key, dev_args[arg_idx].arg_key))
				continue;

			if (!pair->value) {
				dpaax_devargs_dump(RTE_LOG_WARNING, logtype,
					"Argument(%s)'s val is not set\n", pair->key);
				continue;
			}
			errno = 0;
			parsed = strtol(pair->value, &end, 0);
			if (errno || end == pair->value || *end != '\0' ||
					parsed < INT_MIN || parsed > INT_MAX) {
				dpaax_devargs_dump(RTE_LOG_WARNING, logtype,
					"Invalid integer value '%s' for argument %s\n",
					pair->value, pair->key);
				continue;
			}
			val = (int)parsed;

			if ((!dev_args[arg_idx].flag_bit || !flags) &&
			    !dev_args[arg_idx].handle) {
				dpaax_devargs_dump(RTE_LOG_WARNING, logtype,
					"No action for argument(%s)\n", pair->key);
				continue;
			}

			if (flags) {
				flag_bit = dev_args[arg_idx].flag_bit;
				if (val)
					*flags |= flag_bit;
				else
					*flags &= ~flag_bit;
			}

			if (dev_args[arg_idx].handle)
				dev_args[arg_idx].handle(dev, pair->key, val);
		}
	}

	rte_kvargs_free(kvlist);
}

#define dpaax_get_devargs(dev_args, dev, flags, logtype) \
	dpaax_get_devargs_impl((dev_args), RTE_DIM(dev_args), \
		(dev)->device, (dev), (flags), (logtype))
#endif /* _DPAAX_DEVARG_H_ */
