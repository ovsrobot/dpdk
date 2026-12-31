/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_CMD_API_H_
#define _JMND2_CMD_API_H_

#include <stdint.h>

#include <rte_common.h>
#include <rte_memzone.h>
#include <rte_spinlock.h>

#define JMND_DESC_CMD_DATA_LEN		1024

#define JMND_ADMIN_Q_ENTRY_NUM_MAX	32
#define JMND_CMD_PATH_ENTRY_NUM_MAX	1
#define JMND_INLINE_CMD_DATA_LEN_MAX	36 /* in bytes */
#define JMND_CMD_POLL_MAX_NUM		(1000000)

#define JMND_CMD_DATA_DIRECTION_INPUT	0
#define JMND_CMD_DATA_DIRECTION_OUTPUT	1

enum jmnd_cmd_send_status {
	CMD_SEND_STAT_SEND_ERR = -2,
	CMD_SEND_STAT_OUT_BUF_ERR = -4,
};

struct jmnd_cmd_input_header {
	uint16_t command_op;
	uint16_t command_id;
};

static inline void *
jmnd_cmd_in_data(struct jmnd_cmd_input_header *hdr)
{
	return hdr + 1;
}

struct jmnd_cmd_output_header {
	uint32_t error_type : 24;
	uint32_t status : 8;
};

static inline void *
jmnd_cmd_out_data(struct jmnd_cmd_output_header *hdr)
{
	return hdr + 1;
}

struct jmnd_channel_mem {
	void *addr;
	rte_iova_t iova;
	const struct rte_memzone *mz;
	uint32_t len;
};

struct jmnd_cmd_channel;
struct jmnd_cmd_channel_param;

/*
 * OPs
 */
typedef int32_t (*jmnd_cmd_channel_init_t)(struct jmnd_cmd_channel *channel,
					   struct jmnd_cmd_channel_param *param);
typedef int32_t (*jmnd_cmd_channel_cleanup_t)(struct jmnd_cmd_channel *channel);
typedef int32_t (*jmnd_cmd_send_cpy_t)(struct jmnd_cmd_channel *channel, char *cmd_data,
				       int32_t cmd_data_size, int32_t result_buf_size);
typedef int32_t (*jmnd_cmd_poll_result_t)(struct jmnd_cmd_channel *channel, uint8_t cid,
					  char *result_addr, int32_t *result_length);

struct jmnd_cmd_channel_ops {
	jmnd_cmd_channel_init_t init;
	jmnd_cmd_channel_cleanup_t cleanup;
	jmnd_cmd_send_cpy_t send_cpy;
	jmnd_cmd_poll_result_t poll_result;
};

/*
 * Data Structures
 */
/*Command Transport Layer - Mem Entry*/
struct __rte_packed_begin jmnd_cmd_bd {
	uint8_t signature;
	uint8_t block_num;
	uint8_t reserved;
	uint8_t cid;
	uint32_t cmd_data_length;
	uint64_t next_pointer;
	uint32_t next_length;
	char cmd_data[];
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_entry {
	uint32_t input_length;
	uint32_t output_length;
	uint32_t input_bd_iova_lo;
	uint32_t input_bd_iova_hi;
	uint32_t output_bd_iova_lo;
	uint32_t output_bd_iova_hi;
	uint32_t inline_cmd_data[9];
	uint8_t owner:1;
	uint8_t output_inline:1;
	uint8_t input_inline:1;
	uint8_t event_notify:1;
	uint8_t status:4;
	uint8_t signature;
#define JMND_CMD_PROTOCOL_RAW 0
	uint8_t cmd_encap_type;
	uint8_t cid;
} __rte_packed_end;

enum cmd_entry_owner {
	CMD_ENTRY_DRV_PROCESSING,
	CMD_ENTRY_DEV_PROCESSING = 1,
};

enum jmnd_cmd_entry_status {
	CMD_ENTRY_NO_ERR,
	CMD_ENTRY_DEV_CHECK_ERR = 1,
	CMD_ENTRY_CMD_BD_CID_ERR = 2,
	CMD_ENTRY_CMD_BD_FORMAT_ERR = 3,
	CMD_ENTRY_OUT_BUF_ERR = 4,
	CMD_ENTRY_OWNER_BIT_ERR = 5,
};

/*Command Channel Layer - Common*/
typedef enum {
	JMND_CMD_CHANNEL_CMD_PATH = 0,
	JMND_CMD_CHANNEL_MAX,
} jmnd_cmd_channel_type_t;

#define JMND_CMD_CHANNEL_NAME_SIZE 32

struct jmnd_cmd_channel {
	char name[JMND_CMD_CHANNEL_NAME_SIZE];
	jmnd_cmd_channel_type_t type;
	/* Serializes channel send/poll access; held by callers (e.g. jmnd2_cmd_send_bcr()). */
	rte_spinlock_t lock;
	struct jmnd_cmd_channel_ops ops;
	void *info;
};

/*Command Channel Layer - Adminq & Cmd Path*/
union jmnd_evt_path_status {
	struct {
		uint8_t event_busy : 1;
		uint8_t event_inline : 1;
		uint8_t reserved2 : 6;
	};
	uint8_t event_path_status;
};

struct jmnd_common_space {
	uint16_t fw_ver_minor;
	uint16_t fw_ver_major;
	uint16_t fw_revision;
	uint16_t cmd_interface_rev;
	uint8_t ctrl_path_status;
	uint8_t ctrl_path_caps;
	uint8_t dev_status;
	uint8_t reset_dev;
	union {
		uint32_t cmd_doorbell;
		struct {
			uint32_t cmd_path_doorbell : 1;
			uint32_t reserved0 : 31;
		};
	};

	uint8_t cmd_path_entry[64];
	uint8_t reserved1[32];
	uint8_t event_buffer[32];
	uint32_t event_buffer_base_addr_low;
	uint32_t event_buffer_base_addr_high;
	union jmnd_evt_path_status evt_status;
	uint8_t event_buffer_size;
	uint16_t event_vector;
	uint16_t event_credit_doorbell;
	uint16_t reserved3;
	uint16_t reserved4;
	uint16_t admin_queue_size;
	uint32_t admin_queue_doorbell;
	uint32_t admin_queue_base_addr_low;
	uint32_t admin_queue_base_addr_high;
	uint32_t shared_resource_lock;
	uint32_t shared_resource_doorbell;
	uint32_t extra_admin_doorbell;
	uint8_t reserved5[52];
	uint64_t timestamp;
	uint8_t debug_info[64];
};

struct jmnd_cmd_param_adminq {
	uint32_t entry_num;
	struct jmnd_common_space *cfg;
};

struct jmnd_cmd_entry_item {
	int16_t entry_id;
	struct jmnd_cmd_channel *channel;
	volatile struct jmnd_cmd_entry *entry; /*VA*/
	struct jmnd_cmd_bd *input_bd; /*VA*/
	struct jmnd_cmd_bd *output_bd; /*VA*/
	struct jmnd_cmd_entry_item *next;
};

struct jmnd_cmd_channel_adminq {
	struct jmnd_channel_mem **entry_input_bd_mems;
	struct jmnd_channel_mem **entry_output_bd_mems;
	struct jmnd_cmd_entry *entry_base;
	int32_t entry_num;
	void *doorbell_addr;
	struct jmnd_cmd_entry_item *entry_items;
	struct jmnd_cmd_entry_item *free_entry_head;
	struct jmnd_cmd_entry_item *busy_entry_head;
};

struct jmnd_cmd_channel_param {
	jmnd_cmd_channel_type_t channel_type;
	union {
		struct jmnd_cmd_param_adminq adminq;
	} param;
};

/*
 * APIs
 */
struct jmnd_cmd_channel *
jmnd2_cmd_channel_create(const char *name, struct jmnd_cmd_channel_param *param);
int32_t
jmnd2_cmd_channel_destroy(struct jmnd_cmd_channel *channel);

int32_t
jmnd2_cmd_send(struct jmnd_cmd_channel *channel, char *cmd_data,
	       int32_t cmd_data_size, int32_t result_buf_size);
int32_t
jmnd2_cmd_poll_result(struct jmnd_cmd_channel *channel, char *result_addr,
		     int32_t *result_length);

void
jmnd2_cmd_set_status_and_error_type(void *out_data,
				   uint8_t status,
				   uint32_t error_type);

void
jmnd2_cmd_channel_register(jmnd_cmd_channel_type_t type,
			   const struct jmnd_cmd_channel_ops *ops);

#endif /* _JMND2_CMD_API_H_ */
