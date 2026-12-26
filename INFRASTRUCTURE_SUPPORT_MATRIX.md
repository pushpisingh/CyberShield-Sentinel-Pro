# Infrastructure Support Matrix (v1.2.0)

| Vendor | Adapter ID | Priority | Formats | Running/Startup | Secret Redaction | Fixture Status | Live Device Status |
|---|---|---|---|---|---|---|---|
| MikroTik RouterOS | `mikrotik_routeros` | P0 | `.rsc`, text | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| OpenWrt | `openwrt` | P0 | UCI `.conf`, text | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| Cisco IOS / IOS-XE | `cisco_ios` | P1 | `.cfg`, text | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| Fortinet | `fortinet` | P2 | `.conf`, text, JSON | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| Ubiquiti | `ubiquiti` | P1 | JSON, `.cfg`, text | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| Generic | `generic` | P2 | JSON, XML, text, CSV | Yes | Yes | `FIXTURE_TESTED` | `VALIDATION_PENDING` |
| TP-Link | `tplink` | P0 | JSON, XML, text, CSV | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| D-Link | `dlink` | P0 | JSON, XML, text, CSV | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| Huawei ONT | `huawei_ont` | P1 | XML, JSON, text | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| ZTE ONT | `zte_ont` | P1 | XML, JSON, text | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| Syrotech ONT | `syrotech_ont` | P1 | XML, JSON, text | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| Netlink ONT | `netlink_ont` | P1 | XML, JSON, text | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| Sophos | `sophos` | P2 | XML, JSON, text | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |
| Aruba | `aruba` | P2 | `.cfg`, text, JSON | Yes | Yes | `DOCUMENTED_FORMAT_REQUIRED` | `VALIDATION_PENDING` |

All encrypted/binary proprietary backups are intentionally rejected. All XML inputs block `DOCTYPE`/`ENTITY` (XXE guard). All live read-only connectors (`snmpv3`, `netconf`, `restconf`, `vendor_api`) remain disabled by default.
