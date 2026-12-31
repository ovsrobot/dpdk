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

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#define PCI_MAX_BAR_NUM 6

#define PCI_VENDOR_ID_JMND			0x1F53
#define PCI_DEVICE_ID_JMND2_PF 0x1B20
#define PCI_DEVICE_ID_JMND2_VF 0x1B21

enum jmnd_eswitch_mode {
	JMND_ESWITCH_LEGACY,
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

enum jmnd_class {
	JMND_CLASS_ETH = RTE_BIT32(0),
};

struct jmnd_public_data {
	void *bar_addr[PCI_MAX_BAR_NUM];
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
