"""Passive network asset inventory reconciliation (neighbor tables, DHCP, infrastructure exports)."""

from __future__ import annotations

import json
import uuid
from typing import Optional

from cybershield.core.constants import NetworkAssetState
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.models.schemas import NetworkAssetRecord
from cybershield.network.vendor_lookup import VendorLookup


class NetworkInventoryEngine:
    def __init__(self, db: Database, vendor_lookup: Optional[VendorLookup] = None) -> None:
        self.db = db
        self.vendors = vendor_lookup or VendorLookup()

    def record_observations(self, neighbors: list[NetworkAssetRecord]) -> int:
        """Upsert passively observed network assets without assuming missing entries mean disconnection."""
        now = utc_now_iso()
        upserted = 0
        for n in neighbors:
            mac = n.mac_address.upper() if n.mac_address else None
            ip = n.ip_address
            if not mac and not ip:
                continue
            vendor = n.manufacturer or (self.vendors.lookup(mac) if mac else None)
            existing = None
            if mac:
                existing = self.db.fetch_one("SELECT * FROM network_assets WHERE mac_address = ? LIMIT 1", (mac,))
            if existing is None and ip:
                existing = self.db.fetch_one("SELECT * FROM network_assets WHERE ip_address = ? AND mac_address IS NULL LIMIT 1", (ip,))

            if existing is None:
                asset_uuid = str(uuid.uuid4())
                is_virtual = bool(vendor and any(v in vendor.lower() for v in ("vmware", "virtualbox", "hyper-v", "parallels")))
                self.db.execute(
                    """
                    INSERT INTO network_assets (
                        asset_uuid, ip_address, mac_address, hostname, manufacturer, category,
                        network_segment, vlan, switch_port, access_point, observation_source,
                        first_observed, last_observed, state, approval_status, identity_confidence,
                        integrity_status, is_randomized_mac, is_virtual, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unreviewed', ?, 'unverified', ?, ?, ?)
                    """,
                    (
                        asset_uuid, ip, mac, n.hostname, vendor, n.category,
                        n.network_segment, n.vlan, n.switch_port, n.access_point,
                        n.observation_source, n.first_observed or now, now,
                        NetworkAssetState.RECENTLY_OBSERVED.value,
                        0.4 if n.is_randomized_mac else (0.75 if mac else 0.35),
                        1 if n.is_randomized_mac else 0, 1 if is_virtual else 0,
                        json.dumps(n.metadata),
                    ),
                )
            else:
                asset_uuid = existing["asset_uuid"]
                self.db.execute(
                    """
                    UPDATE network_assets SET
                        ip_address = COALESCE(?, ip_address),
                        hostname = COALESCE(?, hostname),
                        manufacturer = COALESCE(?, manufacturer),
                        last_observed = ?,
                        state = ?,
                        observation_source = ?
                    WHERE asset_uuid = ?
                    """,
                    (ip, n.hostname, vendor, now, NetworkAssetState.RECENTLY_OBSERVED.value, n.observation_source, asset_uuid),
                )

            self.db.execute(
                """
                INSERT INTO network_observations
                    (asset_uuid, observed_at, ip_address, mac_address, state, source, raw_meta_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (asset_uuid, now, ip, mac, NetworkAssetState.RECENTLY_OBSERVED.value, n.observation_source, json.dumps(n.metadata)),
            )
            upserted += 1
        return upserted

    def list_assets(self, limit: int = 500) -> list[dict]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM network_assets ORDER BY last_observed DESC LIMIT ?", (limit,))]
