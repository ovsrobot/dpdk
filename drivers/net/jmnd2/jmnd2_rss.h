/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_RSS_H_
#define _JMND2_RSS_H_

#include <rte_ethdev.h>

#define JMND2_RSS_HASH_KEY_LEN 40

extern const uint8_t jmnd2_rss_hash_default_key[JMND2_RSS_HASH_KEY_LEN];

struct jmnd2_rss_info {
	uint64_t rss_hf;
	uint8_t rss_htype;
	uint8_t rss_key_len;
	uint8_t rss_key[JMND2_RSS_HASH_KEY_LEN];
	uint16_t rss_ind_tbl_len;
	uint8_t rss_ind_tbl[RTE_ETH_RSS_RETA_SIZE_512];
};

enum jmnd2_hash_algo {
	JMND_HASH_ALGO_TOEPLITZ = 0,
	JMND_HASH_ALGO_SYMMETRIC_TOEPLITZ,
	JMND_HASH_ALGO_XOR,
};

enum jmnd2_rss_hash_level {
	/**
	 * select inner packet
	 */
	JMND_HASH_LEVEL_INNER_PACKET = 0,

	/**
	 * when packet has two tunnel header, use inner tunnel
	 * when has one tunnel, use tunnel
	 */
	JMND_HASH_LEVEL_INNER_TUNNEL,

	/**
	 * when packet has two tunnel, use outer tunnel
	 */
	JMND_HASH_LEVEL_OUTER_TUNNEL,
};

int
jmnd2_rss_reta_update(struct rte_eth_dev *dev,
		      struct rte_eth_rss_reta_entry64 *reta_conf,
		      uint16_t reta_size);

int
jmnd2_rss_reta_query(struct rte_eth_dev *dev,
		     struct rte_eth_rss_reta_entry64 *reta_conf,
		     uint16_t reta_size);

int
jmnd2_rss_hash_update(struct rte_eth_dev *dev,
		      struct rte_eth_rss_conf *rss_conf);

int
jmnd2_rss_hash_conf_get(struct rte_eth_dev *dev,
			struct rte_eth_rss_conf *rss_conf);

int
jmnd2_get_default_rss_config(uint64_t *rss_hash_types);
#endif
