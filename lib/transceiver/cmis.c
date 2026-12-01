/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Roman Khromenok
 *
 * Decode the CMIS lower memory and page 00h (OIF-CMIS-05.4).
 * Page 01h and the banked pages are not part of this 256-byte layout.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <rte_bitops.h>

#include "sff_common.h"

/* Lower memory, OIF-CMIS-05.4 Table 8-4 and Table 8-5 */
#define CMIS_ID				0
#define CMIS_REV			1
#define CMIS_MGMT			2
#define CMIS_STATE			3
#define CMIS_FLAGS			8
#define CMIS_MON_FLAGS			9
#define CMIS_TEMP			14
#define CMIS_VCC			16
#define CMIS_FW_MAJOR			39
#define CMIS_FW_MINOR			40
#define CMIS_FAULT			41
#define CMIS_MEDIA_TYPE			85
#define CMIS_APP			86
#define CMIS_APP_COUNT			8
#define CMIS_APP_LEN			4

/* Page 00h, Table 8-27. Stored at offset 128 of the flat EEPROM image */
#define CMIS_VENDOR_NAME		129
#define CMIS_VENDOR_OUI			145
#define CMIS_VENDOR_PN			148
#define CMIS_VENDOR_REV			164
#define CMIS_VENDOR_SN			166
#define CMIS_DATE			182
#define CMIS_POWER_CLASS		200
#define CMIS_MAX_POWER			201
#define CMIS_CABLE_LEN			202
#define CMIS_CONNECTOR			203
#define CMIS_MEDIA_TECH			212
#define CMIS_CHKSUM_FIRST		128
#define CMIS_CHKSUM_LAST		221
#define CMIS_CHKSUM			222

#define CMIS_MEMORY_MODEL		RTE_BIT32(7)
#define CMIS_STATE_MASK			0x0e
#define CMIS_STATE_SHIFT		1

static uint16_t
cmis_be16(const uint8_t *data)
{
	return (uint16_t)((data[0] << 8) | data[1]);
}

static bool
cmis_is_zero(const uint8_t *data, unsigned int first, unsigned int last)
{
	unsigned int i;

	for (i = first; i <= last; i++)
		if (data[i] != 0)
			return false;
	return true;
}

static void
cmis_show_text(const uint8_t *data, unsigned int first, unsigned int last,
		const char *name, struct sff_output *d)
{
	if (cmis_is_zero(data, first, last)) {
		sff_output_field(d, name, "unspecified");
		return;
	}
	sff_show_ascii(data, first, last, name, d);
}

static void
cmis_show_flag(const char *name, uint8_t value, uint8_t mask,
		struct sff_output *d)
{
	sff_output_field(d, name, (value & mask) ? "On" : "Off");
}

static void
cmis_show_state(uint8_t code, struct sff_output *d)
{
	static const char * const name[] = {
		"reserved",
		"ModuleLowPwr",
		"ModulePwrUp",
		"ModuleReady",
		"ModulePwrDn",
		"ModuleFault",
		"reserved",
		"reserved",
	};

	sff_output_field(d, "Module state", name[code & 7]);
}

static void
cmis_show_firmware(const uint8_t *data, struct sff_output *d)
{
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];
	uint8_t major = data[CMIS_FW_MAJOR];
	uint8_t minor = data[CMIS_FW_MINOR];

	if (major == 0 && minor == 0)
		strlcpy(value, "none", sizeof(value));
	else if (major == 0xff && minor == 0xff)
		strlcpy(value, "invalid", sizeof(value));
	else
		snprintf(value, sizeof(value), "%u.%u", major, minor);
	sff_output_field(d, "Active firmware version", value);
}

static void
cmis_show_fault(uint8_t code, struct sff_output *d)
{
	static const char * const name[] = {
		[1] = "TEC runaway",
		[2] = "data memory corrupted",
		[3] = "program memory corrupted",
		[4] = "transmitter fault",
		[5] = "receiver fault",
		[6] = "temperature related fault",
	};
	const char *text = "reserved";

	if (code == 0)
		return;
	if (code < RTE_DIM(name) && name[code] != NULL)
		text = name[code];
	sff_output_field(d, "Module fault cause", text);
}

static void
cmis_show_media_type(uint8_t code, struct sff_output *d)
{
	static const char * const name[] = {
		[0x00] = "undefined",
		[0x01] = "optical, MMF",
		[0x02] = "optical, SMF",
		[0x03] = "passive or linear active copper",
		[0x04] = "active cable",
		[0x05] = "BASE-T",
	};
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];
	const char *text = "reserved";

	if (code >= 0x40 && code <= 0x8f)
		text = "custom";
	else if (code < RTE_DIM(name) && name[code] != NULL)
		text = name[code];
	snprintf(value, sizeof(value), "0x%02x (%s)", code, text);
	sff_output_field(d, "Media type", value);
}

static void
cmis_show_lane_count(char *buf, size_t size, unsigned int lanes)
{
	if (lanes == 0)
		strlcpy(buf, "ID", size);
	else
		snprintf(buf, size, "%u", lanes);
}

static void
cmis_show_apps(const uint8_t *data, struct sff_output *d)
{
	unsigned int i;

	for (i = 0; i < CMIS_APP_COUNT; i++) {
		const uint8_t *app = &data[CMIS_APP + i * CMIS_APP_LEN];
		char name[SFF_ITEM_VAL_COMPOSE_SIZE];
		char value[SFF_ITEM_VAL_COMPOSE_SIZE];
		char host_lanes[8];
		char media_lanes[8];

		/* FFh marks an unused descriptor, Table 8-22 */
		if (app[0] == 0xff)
			continue;

		cmis_show_lane_count(host_lanes, sizeof(host_lanes), app[2] >> 4);
		cmis_show_lane_count(media_lanes, sizeof(media_lanes), app[2] & 0xf);
		snprintf(name, sizeof(name), "Application %u", i + 1);
		snprintf(value, sizeof(value),
			"host 0x%02x, media 0x%02x, host lanes %s, media lanes %s",
			app[0], app[1], host_lanes, media_lanes);
		sff_output_field(d, name, value);
	}
}

static void
cmis_show_date(const uint8_t *data, struct sff_output *d)
{
	const uint8_t *date = &data[CMIS_DATE];
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];
	unsigned int i;

	for (i = 0; i < 6; i++) {
		if (date[i] < '0' || date[i] > '9') {
			sff_show_ascii(data, CMIS_DATE, CMIS_DATE + 7, "Date code", d);
			return;
		}
	}

	snprintf(value, sizeof(value), "20%c%c-%c%c-%c%c",
		date[0], date[1], date[2], date[3], date[4], date[5]);
	if (date[6] > ' ' && date[7] > ' ')
		snprintf(value + strlen(value), sizeof(value) - strlen(value),
			" %c%c", date[6], date[7]);
	sff_output_field(d, "Date code", value);
}

static void
cmis_show_power(const uint8_t *data, struct sff_output *d)
{
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];
	unsigned int power_class = (data[CMIS_POWER_CLASS] >> 5) + 1;

	snprintf(value, sizeof(value), "%u", power_class);
	sff_output_field(d, "Module power class", value);
	snprintf(value, sizeof(value), "%.2f W", data[CMIS_MAX_POWER] * 0.25);
	sff_output_field(d, "Maximum power", value);
}

static void
cmis_show_cable_length(uint8_t code, struct sff_output *d)
{
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];
	unsigned int multiplier = code >> 6;
	unsigned int base = code & 0x3f;
	static const unsigned int scale[] = { 1, 10, 100 };

	/* Base length 0 means the media can be disconnected, Table 8-33 */
	if (base == 0)
		return;
	if (code == 0xff) {
		sff_output_field(d, "Cable assembly length", "> 6300 m");
		return;
	}
	if (multiplier == 0)
		snprintf(value, sizeof(value), "%.1f m", base / 10.0);
	else
		snprintf(value, sizeof(value), "%u m", base * scale[multiplier - 1]);
	sff_output_field(d, "Cable assembly length", value);
}

static void
cmis_show_media_tech(uint8_t code, struct sff_output *d)
{
	static const char * const name[] = {
		[0x00] = "850 nm VCSEL",
		[0x01] = "1310 nm VCSEL",
		[0x02] = "1550 nm VCSEL",
		[0x03] = "1310 nm FP laser",
		[0x04] = "1310 nm DFB laser",
		[0x05] = "1550 nm DFB laser",
		[0x06] = "1310 nm EML",
		[0x07] = "1550 nm EML",
		[0x08] = "others",
		[0x09] = "1490 nm DFB laser",
		[0x0a] = "copper cable, passive, unequalized",
		[0x0b] = "copper cable, passive, equalized",
		[0x0c] = "copper cable with near and far end limiting active equalizers",
		[0x0d] = "copper cable with far end limiting active equalizers",
		[0x0e] = "copper cable with near end limiting active equalizers",
		[0x0f] = "copper cable with linear active equalizers",
		[0x10] = "C-band tunable laser",
		[0x11] = "L-band tunable laser",
		[0x12] = "copper cable with near and far end linear active equalizers",
		[0x13] = "copper cable with far end linear active equalizers",
		[0x14] = "copper cable with near end linear active equalizers",
	};
	char value[96];
	const char *text = "reserved";

	if (code < RTE_DIM(name) && name[code] != NULL)
		text = name[code];
	snprintf(value, sizeof(value), "0x%02x (%s)", code, text);
	sff_output_field(d, "Media interface technology", value);
}

static void
cmis_show_checksum(const uint8_t *data, struct sff_output *d)
{
	unsigned int sum = 0;
	unsigned int i;

	for (i = CMIS_CHKSUM_FIRST; i <= CMIS_CHKSUM_LAST; i++)
		sum += data[i];
	sff_output_field(d, "Page 00h checksum",
			((sum & 0xff) == data[CMIS_CHKSUM]) ? "OK" : "invalid");
}

void
cmis_show_all(const uint8_t *data, struct sff_output *d)
{
	char value[SFF_ITEM_VAL_COMPOSE_SIZE];

	sff_8024_show_identifier(data, CMIS_ID, d);
	snprintf(value, sizeof(value), "%u.%u",
		data[CMIS_REV] >> 4, data[CMIS_REV] & 0xf);
	sff_output_field(d, "CMIS revision", value);
	sff_output_field(d, "Memory model",
			(data[CMIS_MGMT] & CMIS_MEMORY_MODEL) ? "Flat" : "Paged");
	cmis_show_state(data[CMIS_STATE] >> CMIS_STATE_SHIFT, d);

	cmis_show_flag("Module state changed", data[CMIS_FLAGS], RTE_BIT32(0), d);
	cmis_show_flag("Module firmware error", data[CMIS_FLAGS], RTE_BIT32(1), d);
	cmis_show_flag("Data path firmware error", data[CMIS_FLAGS], RTE_BIT32(2), d);
	cmis_show_flag("Abnormal firmware indication", data[CMIS_FLAGS],
			RTE_BIT32(3), d);

	cmis_show_flag("Module temperature high alarm", data[CMIS_MON_FLAGS],
			RTE_BIT32(0), d);
	cmis_show_flag("Module temperature low alarm", data[CMIS_MON_FLAGS],
			RTE_BIT32(1), d);
	cmis_show_flag("Module temperature high warning", data[CMIS_MON_FLAGS],
			RTE_BIT32(2), d);
	cmis_show_flag("Module temperature low warning", data[CMIS_MON_FLAGS],
			RTE_BIT32(3), d);
	cmis_show_flag("Module voltage high alarm", data[CMIS_MON_FLAGS],
			RTE_BIT32(4), d);
	cmis_show_flag("Module voltage low alarm", data[CMIS_MON_FLAGS],
			RTE_BIT32(5), d);
	cmis_show_flag("Module voltage high warning", data[CMIS_MON_FLAGS],
			RTE_BIT32(6), d);
	cmis_show_flag("Module voltage low warning", data[CMIS_MON_FLAGS],
			RTE_BIT32(7), d);

	SFF_SPRINT_TEMP(value, (int16_t)cmis_be16(&data[CMIS_TEMP]));
	sff_output_field(d, "Module temperature", value);
	SFF_SPRINT_VCC(value, cmis_be16(&data[CMIS_VCC]));
	sff_output_field(d, "Module voltage", value);

	cmis_show_firmware(data, d);
	cmis_show_fault(data[CMIS_FAULT], d);
	cmis_show_media_type(data[CMIS_MEDIA_TYPE], d);
	cmis_show_apps(data, d);

	cmis_show_text(data, CMIS_VENDOR_NAME, CMIS_VENDOR_NAME + 15, "Vendor name", d);
	if (cmis_is_zero(data, CMIS_VENDOR_OUI, CMIS_VENDOR_OUI + 2))
		sff_output_field(d, "Vendor OUI", "unspecified");
	else
		sff_8024_show_oui(data, CMIS_VENDOR_OUI, d);
	cmis_show_text(data, CMIS_VENDOR_PN, CMIS_VENDOR_PN + 15, "Vendor PN", d);
	cmis_show_text(data, CMIS_VENDOR_REV, CMIS_VENDOR_REV + 1, "Vendor rev", d);
	cmis_show_text(data, CMIS_VENDOR_SN, CMIS_VENDOR_SN + 15, "Vendor SN", d);
	cmis_show_date(data, d);
	cmis_show_power(data, d);
	cmis_show_cable_length(data[CMIS_CABLE_LEN], d);
	sff_8024_show_connector(data, CMIS_CONNECTOR, d);
	cmis_show_media_tech(data[CMIS_MEDIA_TECH], d);
	cmis_show_checksum(data, d);
}
