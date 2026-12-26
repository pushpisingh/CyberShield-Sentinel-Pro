"""Priority 0/1/2 vendor-specific infrastructure configuration adapters (offline exports only)."""

from __future__ import annotations

import re
from typing import Any

from cybershield.infrastructure.adapters.base import (
    AdapterMetadata,
    BaseInfrastructureAdapter,
    GenericAdapter,
)


def _kv_or_generic(adapter: BaseInfrastructureAdapter, raw_text: str) -> dict[str, Any]:
    ok, msg = adapter.validate(raw_text)
    if not ok:
        raise ValueError(msg)
    safe = adapter.redact(raw_text)
    stripped = safe.strip()
    if stripped.startswith(("{", "<")):
        return GenericAdapter().parse(safe)
    return adapter.normalize(GenericAdapter().parse(safe))


class MikroTikRouterOSAdapter(BaseInfrastructureAdapter):
    """Parses documented MikroTik RouterOS `/export` compact text configurations."""

    metadata = AdapterMetadata(
        adapter_id="mikrotik_routeros",
        manufacturer="MikroTik",
        model_families=("RouterBOARD", "hEX", "CRS", "CCR", "hAP"),
        supported_formats=("rsc", "text"),
        priority=0,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Supports RouterOS /export text format. Binary .backup files are intentionally rejected.",
    )

    def detect(self, raw_text: str) -> bool:
        return bool(re.search(r"(?m)^/(?:ip\s+firewall|ip\s+dns|interface\s+wireless|system\s+identity|user\b)", raw_text))

    def parse(self, raw_text: str) -> dict[str, Any]:
        ok, msg = self.validate(raw_text)
        if not ok:
            raise ValueError(msg)
        safe = self.redact(raw_text)
        out: dict[str, Any] = {
            "identity": None,
            "dns_servers": [],
            "admin_accounts": [],
            "firewall_rules": [],
            "port_forwarding": [],
            "ssids": [],
            "vlans": [],
            "remote_admin": {},
            "logging": [],
            "ntp": [],
        }
        section = ""
        for raw_line in safe.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("/"):
                section = line.lower()
                continue
            if section.startswith("/system identity"):
                m = re.search(r'name="?([^"\s]+)"?', line)
                if m:
                    out["identity"] = m.group(1)
            elif section.startswith("/ip dns"):
                m = re.search(r"servers=([^\s]+)", line)
                if m:
                    out["dns_servers"].extend(m.group(1).split(","))
            elif section.startswith("/user"):
                m = re.search(r'name="?([^"\s]+)"?', line)
                if m:
                    out["admin_accounts"].append(m.group(1))
            elif section.startswith("/ip firewall filter"):
                out["firewall_rules"].append(line)
            elif section.startswith("/ip firewall nat"):
                out["port_forwarding"].append(line)
            elif section.startswith("/ip service"):
                m_name = re.search(r"name=([^\s]+)", line)
                if m_name:
                    out["remote_admin"][m_name.group(1)] = "disabled=yes" not in line
            elif section.startswith("/interface vlan"):
                out["vlans"].append(line)
            elif section.startswith("/interface wireless"):
                m = re.search(r'ssid="([^"]+)"', line)
                if m:
                    out["ssids"].append(m.group(1))
            elif section.startswith("/system logging"):
                out["logging"].append(line)
            elif section.startswith("/system ntp"):
                out["ntp"].append(line)
        return self.normalize({k: v for k, v in out.items() if v not in (None, [], {})})


class CiscoIOSAdapter(BaseInfrastructureAdapter):
    """Parses documented Cisco IOS/IOS-XE `show running-config` / `show startup-config` exports."""

    metadata = AdapterMetadata(
        adapter_id="cisco_ios",
        manufacturer="Cisco",
        model_families=("ISR", "Catalyst", "IOS", "IOS-XE"),
        supported_formats=("cfg", "text"),
        priority=1,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Preserves ACL and firewall rule ordering intentionally.",
    )

    def detect(self, raw_text: str) -> bool:
        return bool(re.search(r"(?m)^(?:version\s+\d+\.\d+|hostname\s+\S+|ip\s+access-list|interface\s+(?:GigabitEthernet|FastEthernet|Vlan))", raw_text))

    def parse(self, raw_text: str) -> dict[str, Any]:
        ok, msg = self.validate(raw_text)
        if not ok:
            raise ValueError(msg)
        safe = self.redact(raw_text)
        out: dict[str, Any] = {
            "identity": None,
            "firmware_version": None,
            "dns_servers": [],
            "admin_accounts": [],
            "firewall_rules": [],
            "port_forwarding": [],
            "vlans": [],
            "logging": [],
            "ntp": [],
            "interfaces": [],
            "remote_admin": {},
        }
        for raw_line in safe.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("!"):
                continue
            low = line.lower()
            if low.startswith("hostname "):
                out["identity"] = line.split(None, 1)[1]
            elif low.startswith("version "):
                out["firmware_version"] = line.split(None, 1)[1]
            elif low.startswith("ip name-server "):
                out["dns_servers"].extend(line.split()[2:])
            elif low.startswith("username "):
                parts = line.split()
                if len(parts) > 1:
                    out["admin_accounts"].append(parts[1])
            elif low.startswith(("access-list ", "ip access-list ", "permit ", "deny ")):
                out["firewall_rules"].append(line)
            elif low.startswith("ip nat inside source static"):
                out["port_forwarding"].append(line)
            elif low.startswith("vlan "):
                out["vlans"].append(line)
            elif low.startswith("logging "):
                out["logging"].append(line)
            elif low.startswith("ntp server "):
                out["ntp"].append(line)
            elif low.startswith("interface "):
                out["interfaces"].append(line.split(None, 1)[1])
            elif low.startswith("ip http server") and "no ip http server" not in low:
                out["remote_admin"]["http"] = True
            elif low.startswith("no ip http server"):
                out["remote_admin"]["http"] = False
            elif low.startswith("transport input"):
                out["remote_admin"]["vty_transport"] = line.split("transport input", 1)[1].strip()
        return self.normalize({k: v for k, v in out.items() if v not in (None, [], {})})


class OpenWrtAdapter(BaseInfrastructureAdapter):
    """Parses documented OpenWrt UCI configuration exports."""

    metadata = AdapterMetadata(
        adapter_id="openwrt",
        manufacturer="OpenWrt",
        model_families=("UCI", "OpenWrt 21.x-24.x", "LEDE"),
        supported_formats=("uci", "conf", "text"),
        priority=0,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Parses UCI `config` / `option` / `list` syntax with Wi-Fi key redaction.",
    )

    def detect(self, raw_text: str) -> bool:
        return bool(
            re.search(r"(?m)^(?:config\s+(?:wifi-iface|rule|redirect)|package\s+(?:network|wireless|firewall))", raw_text)
            or (re.search(r"(?m)^config\s+(?:system|interface)\b", raw_text) and re.search(r"(?m)^\s*(?:option|list)\s+", raw_text))
        )

    def parse(self, raw_text: str) -> dict[str, Any]:
        ok, msg = self.validate(raw_text)
        if not ok:
            raise ValueError(msg)
        safe = self.redact(raw_text)
        out: dict[str, Any] = {
            "dns_servers": [],
            "ssids": [],
            "wireless_security": [],
            "firewall_rules": [],
            "port_forwarding": [],
            "settings": {},
        }
        cur_section = ""
        for raw_line in safe.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("config "):
                cur_section = line.lower()
                continue
            m = re.match(r"^(?:option|list)\s+(\S+)\s+['\"]?([^'\"]*)['\"]?$", line)
            if not m:
                continue
            k, v = m.group(1), m.group(2)
            if k in ("key", "password", "secret", "psk"):
                v = "[REDACTED]"
            if k == "dns":
                out["dns_servers"].append(v)
            elif k == "ssid":
                out["ssids"].append(v)
            elif k == "encryption":
                out["wireless_security"].append(v)
            elif "redirect" in cur_section and k in ("name", "src_dport", "dest_ip", "dest_port"):
                out["port_forwarding"].append(f"{k}={v}")
            elif "rule" in cur_section and k in ("name", "target", "src", "dest_port"):
                out["firewall_rules"].append(f"{k}={v}")
            elif k in ("hostname", "ipaddr", "gateway", "remote_admin", "wps_pushbutton", "log_size"):
                out["settings"][k] = v
        return self.normalize({k: v for k, v in out.items() if v not in (None, [], {})})


class TPLinkAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="tplink",
        manufacturer="TP-Link",
        model_families=("Archer", "Omada", "TL-WR", "ER605"),
        supported_formats=("json", "xml", "text", "csv"),
        priority=0,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports sanitized JSON/XML/text exports; encrypted .bin backups are explicitly unsupported.",
    )

    def detect(self, raw_text: str) -> bool:
        return "tp-link" in raw_text.lower() or "tplink" in raw_text.lower() or "omada" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class DLinkAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="dlink",
        manufacturer="D-Link",
        model_families=("DIR", "DGS", "DSL"),
        supported_formats=("json", "xml", "text", "csv"),
        priority=0,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports authorized plain-text/JSON/XML/CSV exports. Proprietary encrypted backups rejected.",
    )

    def detect(self, raw_text: str) -> bool:
        return "d-link" in raw_text.lower() or "dlink" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class UbiquitiAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="ubiquiti",
        manufacturer="Ubiquiti",
        model_families=("UniFi", "EdgeRouter", "AirOS"),
        supported_formats=("json", "text", "cfg"),
        priority=1,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Supports sanitized UniFi JSON backups and EdgeOS/AirOS key-value text exports.",
    )

    def detect(self, raw_text: str) -> bool:
        low = raw_text.lower()
        return "ubnt" in low or "ubiquiti" in low or "unifi" in low

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class HuaweiONTAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="huawei_ont",
        manufacturer="Huawei",
        model_families=("HG8", "EG8", "EchoLife ONT"),
        supported_formats=("xml", "json", "text"),
        priority=1,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Handles authorized XML/text ONT exports with automatic XXE blocking and credential redaction.",
    )

    def detect(self, raw_text: str) -> bool:
        return "huawei" in raw_text.lower() or "echolife" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class ZTEONTAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="zte_ont",
        manufacturer="ZTE",
        model_families=("ZXHN F660", "F670", "F680"),
        supported_formats=("xml", "json", "text"),
        priority=1,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports sanitized XML/JSON/text exports. Proprietary encrypted cfg files rejected.",
    )

    def detect(self, raw_text: str) -> bool:
        return "zte" in raw_text.lower() or "zxhn" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class SyrotechONTAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="syrotech_ont",
        manufacturer="Syrotech",
        model_families=("SY-GPON", "SY-EPON"),
        supported_formats=("xml", "json", "text"),
        priority=1,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports authorized plain-text/XML/JSON exports. Encrypted vendor dumps require vendor export.",
    )

    def detect(self, raw_text: str) -> bool:
        return "syrotech" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class NetlinkONTAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="netlink_ont",
        manufacturer="Netlink",
        model_families=("HG323", "ONT GPON/EPON"),
        supported_formats=("xml", "json", "text"),
        priority=1,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports sanitized XML/JSON/text exports. Does not decode proprietary encrypted backups.",
    )

    def detect(self, raw_text: str) -> bool:
        return "netlink" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class FortinetAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="fortinet",
        manufacturer="Fortinet",
        model_families=("FortiGate", "FortiSwitch"),
        supported_formats=("conf", "text", "json"),
        priority=2,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Parses documented FortiOS CLI `config`/`edit`/`set` plain-text exports.",
    )

    def detect(self, raw_text: str) -> bool:
        return "config system global" in raw_text.lower() or "fortigate" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        ok, msg = self.validate(raw_text)
        if not ok:
            raise ValueError(msg)
        safe = self.redact(raw_text)
        out: dict[str, Any] = {"identity": None, "dns_servers": [], "admin_accounts": [], "firewall_rules": [], "settings": {}}
        section = ""
        for raw_line in safe.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if low.startswith("config "):
                section = low
            elif low.startswith("edit "):
                name = line[5:].strip().strip('"')
                if "system admin" in section:
                    out["admin_accounts"].append(name)
                elif "firewall policy" in section:
                    out["firewall_rules"].append(name)
            elif low.startswith("set "):
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    k, v = parts[1].lower(), parts[2].strip('"')
                    if k == "hostname":
                        out["identity"] = v
                    elif "dns" in section and k in ("primary", "secondary"):
                        out["dns_servers"].append(v)
                    elif k in ("password", "psksecret", "enc"):
                        out["settings"][k] = "[REDACTED]"
        return self.normalize({k: v for k, v in out.items() if v not in (None, [], {})})


class SophosAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="sophos",
        manufacturer="Sophos",
        model_families=("XG Firewall", "XGS", "SFOS"),
        supported_formats=("xml", "json", "text"),
        priority=2,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports sanitized XML/JSON/text exports with XXE guard enabled.",
    )

    def detect(self, raw_text: str) -> bool:
        return "sophos" in raw_text.lower() or "sfos" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


class ArubaAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="aruba",
        manufacturer="Aruba",
        model_families=("ArubaOS", "Instant AP", "CX Switch"),
        supported_formats=("cfg", "text", "json"),
        priority=2,
        support_status="DOCUMENTED_FORMAT_REQUIRED",
        notes="Supports authorized plain-text/JSON exports.",
    )

    def detect(self, raw_text: str) -> bool:
        return "aruba" in raw_text.lower()

    def parse(self, raw_text: str) -> dict[str, Any]:
        return _kv_or_generic(self, raw_text)


ALL_ADAPTERS: tuple[BaseInfrastructureAdapter, ...] = (
    TPLinkAdapter(),
    DLinkAdapter(),
    OpenWrtAdapter(),
    MikroTikRouterOSAdapter(),
    CiscoIOSAdapter(),
    UbiquitiAdapter(),
    HuaweiONTAdapter(),
    ZTEONTAdapter(),
    SyrotechONTAdapter(),
    NetlinkONTAdapter(),
    FortinetAdapter(),
    SophosAdapter(),
    ArubaAdapter(),
    GenericAdapter(),
)

ADAPTER_BY_ID: dict[str, BaseInfrastructureAdapter] = {a.metadata.adapter_id: a for a in ALL_ADAPTERS}


def get_adapter(adapter_id: str | None = None, raw_text: str | None = None) -> BaseInfrastructureAdapter:
    if adapter_id and adapter_id in ADAPTER_BY_ID:
        return ADAPTER_BY_ID[adapter_id]
    if raw_text:
        for adapter in ALL_ADAPTERS:
            if adapter.metadata.adapter_id != "generic" and adapter.detect(raw_text):
                return adapter
    return ADAPTER_BY_ID["generic"]


def list_adapter_capabilities() -> list[dict[str, Any]]:
    return [a.capabilities() for a in ALL_ADAPTERS]
