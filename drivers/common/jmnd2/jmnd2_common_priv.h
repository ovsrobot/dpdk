/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_COMMON_PRIV_H_
#define _JMND2_COMMON_PRIV_H_


#include <stdbool.h>
#include <stdint.h>
#include <sys/queue.h>

#include <rte_bitops.h>
#include <rte_pci.h>

#include "jmnd2_cmd_api.h"

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#define JMND_CAP_DESC_LEN         8
#define JMND_DEV_RESET            1

#define JMND_BAR0_FOR_VIRTIO 0
#define JMND_MSI_NO_VECTOR 0xFFFF

#define JMND_WAIT_DEV_STATUS_TO_INIT_TIMES 1000

#define PCI_MAX_BAR_NUM 6

#define PCI_VENDOR_ID_JMND			0x1F53
#define PCI_DEVICE_ID_JMND2_PF 0x1B20
#define PCI_DEVICE_ID_JMND2_VF 0x1B21

enum jmnd_eswitch_mode {
	JMND_ESWITCH_LEGACY,
};

enum jmnd_dev_status {
	JMND_DEV_STATUS_INIT            = (0),
	JMND_DEV_STATUS_ACK             = (1 << 0),
	JMND_DEV_STATUS_DRIVER          = (1 << 1),
	JMND_DEV_STATUS_CAPS_OK         = (1 << 2),
	JMND_DEV_STATUS_CTRL_PATH_OK    = (1 << 3),
	JMND_DEV_STATUS_FAIL            = (1 << 7),
	JMND_DEV_STATUS_INITING         = (0xFF),
};

enum jmnd_space_type {
	JMND_COMMON_SPACE_TYPE = 1,
	JMND_NET_SPACE_TYPE,
	JMND_RDMA_SPACE_TYPE,
	JMND_OFFLOAD_SPACE_TYPE,
	JMND_RESOURCE_SPACE_TYPE,
};

enum jmnd_ctrl_path_cap {
	JMND_COMMAND_PATH = 1 << 0,
	JMND_ADMIN_Q      = 1 << 1,
	JMND_EVENT_PATH   = 1 << 2,
	JMND_EVENT_CQ     = 1 << 3,
};

enum jmnd_ctrl_path_status {
	JMND_COMMAND_PATH_OK = 1 << 0,
	JMND_ADMIN_Q_OK      = 1 << 1,
	JMND_EVENT_PATH_OK   = 1 << 2,
	JMND_EVENT_CQ_OK     = 1 << 3,
};

enum jmnd_init_code {
	INIT_NO_ERR,
	INIT_NO_NET_CAP_ERR = -2,
	INIT_RESET_FAIL = -3,
	INIT_CTRL_PATH_ERR = -4,
	INIT_DESC_HEADER_ERR = -5,
};

struct jmnd_desc_header {
	uint32_t magic_num;
	uint32_t cap_cnt : 8;
	uint32_t config_len : 12;
	uint32_t config_offset : 12;
};

struct jmnd_desc_body_type {
	uint32_t cap_type:8;
	uint32_t ru_size:12;
	uint32_t ru_max:12;
	uint32_t length:12;
	uint32_t offset:20;
};

enum e_jmnd_evt_entry_type {
	E_EVT_ENTRY_LSC = 0x201,
};

struct jmnd_evt_entry {
	uint16_t event_data_length : 8;
	uint16_t event_sub_type : 8;
	uint16_t event_type;
	uint8_t event_data[];
};

/* sizes in double words */
#define JMND_EVT_ENTRY_LEN_MAX 7
#define JMND_EVT_ENTRY_HDR_SIZE 1
#define JMND_EVT_BUFF_HDR_SIZE 1

struct jmnd_evt_buff {
	/* dw0 */
	uint8_t bd_size : 3; /* for cq event */
	uint8_t bd_type : 2; /* for cq event */
	uint8_t rsv : 2; /* for cq event */
	uint8_t wrap_counter : 1; /* for cq event */
	uint8_t event_seq;
	uint8_t event_signature;
	uint8_t event_entry_length;
	/* dw1-dw7 event_entries, max JMND_EVT_ENTRY_LEN_MAX DWORDS */
	uint8_t event_entries[JMND_EVT_ENTRY_LEN_MAX * 4];
};

struct jmnd_net_cfg_space {
	uint32_t doorbell;
};

struct jmnd_p_cfg {
	struct jmnd_common_space *p_common_cfg_space;
	struct jmnd_net_cfg_space *p_net_cfg_space;
};

enum jmnd_class {
	JMND_CLASS_ETH = RTE_BIT32(0),
};

struct jmnd_public_data {
	void *bar_addr[PCI_MAX_BAR_NUM];
	struct jmnd_cmd_channel *cmd_channel;
	struct jmnd_p_cfg cfg;
};

struct jmnd_common_device {
	struct rte_device *dev;

	TAILQ_ENTRY(jmnd_common_device) next;
	struct jmnd_public_data pub_data;
	uint32_t classes_loaded;
};

/**
 * Initialization function for the driver called during device probing.
 */
typedef int (jmnd_class_driver_probe_t)(struct jmnd_common_device *cdev);

/**
 * Uninitialization function for the driver called during hot-unplugging.
 */
typedef int (jmnd_class_driver_remove_t)(struct jmnd_common_device *cdev);

/**
 * A structure describing a jmnd common class driver.
 */
struct jmnd_class_driver {
	TAILQ_ENTRY(jmnd_class_driver) next;
	enum jmnd_class drv_class;            /**< Class of this driver. */
	const char *name;                     /**< Driver name. */
	jmnd_class_driver_probe_t *probe;     /**< Device probe function. */
	jmnd_class_driver_remove_t *remove;   /**< Device remove function. */
	const struct rte_pci_id *id_table;    /**< ID table, NULL terminated. */
	uint8_t probe_again;
	/**< Device already probed can be probed again to check new device. */
	uint8_t intr_lsc; /**< Supports link state interrupt. */
	uint8_t intr_rmv; /**< Supports device remove interrupt. */
};

/* Common bus driver: */

int jmnd2_common_dev_probe(struct rte_device *pci_dev, uint32_t dev_class);
int jmnd2_common_dev_remove(struct rte_device *pci_dev);

/* Common PCI bus driver: */

void jmnd2_common_pci_init(void);
int jmnd2_common_driver_on_register_pci(struct jmnd_class_driver *driver);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* _JMND2_COMMON_PRIV_H_ */
