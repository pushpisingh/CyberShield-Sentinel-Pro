"""Infrastructure adapter registry."""
from cybershield.infrastructure.adapters.base import AdapterMetadata, BaseInfrastructureAdapter, GenericAdapter, safe_xml_guard
from cybershield.infrastructure.adapters.vendors import (
    ADAPTER_BY_ID,
    ALL_ADAPTERS,
    get_adapter,
    list_adapter_capabilities,
)

__all__ = [
    "AdapterMetadata",
    "BaseInfrastructureAdapter",
    "GenericAdapter",
    "ALL_ADAPTERS",
    "ADAPTER_BY_ID",
    "get_adapter",
    "list_adapter_capabilities",
    "safe_xml_guard",
]
