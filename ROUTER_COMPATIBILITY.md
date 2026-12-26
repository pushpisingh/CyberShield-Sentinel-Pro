# Router & Infrastructure Compatibility Matrix — v1.4.0-SECURITY-RC2

Exact audit of all **14 registered adapters** (`cybershield.infrastructure.adapters.list_adapter_capabilities()`). All operations remain **strictly read-only** using administrator-provided exports. Zero live physical router validations have been executed.

| Adapter ID | Manufacturer | Priority | Formats | Status | Parser Type | Live Device Validated |
|---|---|---|---|---|---|---|
| `openwrt` | OpenWrt | P0 | `uci`, `conf`, `text` | `IMPLEMENTED_FIXTURE_TESTED` | Vendor-specific UCI | No |
| `mikrotik_routeros` | MikroTik | P0 | `rsc`, `text` | `IMPLEMENTED_FIXTURE_TESTED` | Vendor-specific `/export` | No |
| `cisco_ios` | Cisco | P1 | `cfg`, `text` | `IMPLEMENTED_FIXTURE_TESTED` | Vendor-specific IOS (ACL order preserved) | No |
| `ubiquiti` | Ubiquiti | P1 | `json`, `text`, `cfg` | `IMPLEMENTED_FIXTURE_TESTED` | Vendor-specific UniFi/EdgeOS | No |
| `fortinet` | Fortinet | P2 | `conf`, `text`, `json` | `IMPLEMENTED_FIXTURE_TESTED` | Vendor-specific FortiOS CLI | No |
| `generic` | Generic / Unknown | P2 | `json`, `xml`, `text`, `csv` | `IMPLEMENTED_FIXTURE_TESTED` | Generic fallback | No |
| `tplink` | TP-Link | P0 | `json`, `xml`, `text`, `csv` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/documented plain-text (enc `.bin` rejected) | No |
| `dlink` | D-Link | P0 | `json`, `xml`, `text`, `csv` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/documented plain-text | No |
| `huawei_ont` | Huawei | P1 | `xml`, `json`, `text` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/XML (XXE blocked) | No |
| `zte_ont` | ZTE | P1 | `xml`, `json`, `text` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/XML | No |
| `syrotech_ont` | Syrotech | P1 | `xml`, `json`, `text` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/XML | No |
| `netlink_ont` | Netlink | P1 | `xml`, `json`, `text` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/XML | No |
| `sophos` | Sophos | P2 | `xml`, `json`, `text` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/XML (XXE blocked) | No |
| `aruba` | Aruba | P2 | `cfg`, `text`, `json` | `DOCUMENTED_FORMAT_REQUIRED` | Generic/text | No |
