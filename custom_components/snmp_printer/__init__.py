"""The SNMP Printer integration."""

from __future__ import annotations

import asyncio
import copy
import logging
import socket
from datetime import datetime, timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_NAME_SOURCE,
    CONF_UPDATE_INTERVAL,
    DEFAULT_NAME_SOURCE,
    DEFAULT_UPDATE_INTERVAL,
    DOMAIN,
    NAME_SOURCE_DNS_FQDN,
    NAME_SOURCE_DNS_HOSTNAME,
)
from .snmp_client import SNMPClient

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.SENSOR]
STORAGE_VERSION = 1
STORAGE_KEY = "snmp_printer_cached_data"


def _has_valid_cache(cache: dict[str, Any]) -> bool:
    """Return True if cached data contains real printer information."""
    printer_data = cache.get("data")
    if not isinstance(printer_data, dict):
        return False
    info = printer_data.get("info") or {}
    return bool(
        printer_data.get("supplies")
        or info.get("description")
        or info.get("serial_number")
    )


async def async_resolve_device_name(
    hass: HomeAssistant, host: str, name_source: str
) -> str | None:
    """Resolve a device name from DNS (reverse lookup).

    Returns the short hostname or FQDN depending on ``name_source``. Returns
    ``None`` when DNS naming is not requested or the lookup fails, so callers
    can fall back to the SNMP-based name (issue #19).
    """
    if name_source not in (NAME_SOURCE_DNS_HOSTNAME, NAME_SOURCE_DNS_FQDN):
        return None

    try:
        result = await hass.async_add_executor_job(socket.gethostbyaddr, host)
        fqdn = result[0]
    except (socket.herror, socket.gaierror, OSError) as err:
        _LOGGER.debug("Reverse DNS lookup failed for %s: %s", host, err)
        return None

    if not fqdn:
        return None

    if name_source == NAME_SOURCE_DNS_HOSTNAME:
        return fqdn.split(".")[0]
    return fqdn


async def check_web_interface(host: str, hass: HomeAssistant) -> bool:
    """Check if the printer has a web interface available."""
    session = async_get_clientsession(hass)

    # Try HTTP first
    try:
        async with asyncio.timeout(3):
            async with session.get(f"http://{host}", allow_redirects=True) as response:
                if (
                    response.status < 500
                ):  # Any response below 500 means web interface exists
                    return True
    except Exception:
        pass

    # Try HTTPS
    try:
        async with asyncio.timeout(3):
            async with session.get(
                f"https://{host}", allow_redirects=True, ssl=False
            ) as response:
                if response.status < 500:
                    return True
    except Exception:
        pass

    return False


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up SNMP Printer from a config entry."""
    hass.data.setdefault(DOMAIN, {})

    # Create SNMP client
    snmp_client = SNMPClient(
        host=entry.data[CONF_HOST],
        port=entry.data.get("port", 161),
        snmp_version=entry.data.get("snmp_version", "2c"),
        community=entry.data.get("community", "public"),
        username=entry.data.get("username"),
        auth_protocol=entry.data.get("auth_protocol"),
        auth_key=entry.data.get("auth_key"),
        priv_protocol=entry.data.get("priv_protocol"),
        priv_key=entry.data.get("priv_key"),
    )

    # Get update interval from config or options
    update_interval = entry.options.get(
        CONF_UPDATE_INTERVAL,
        entry.data.get(CONF_UPDATE_INTERVAL, DEFAULT_UPDATE_INTERVAL),
    )

    # Create storage for cached data
    store = Store(hass, STORAGE_VERSION, f"{STORAGE_KEY}_{entry.entry_id}")

    # Load cached data
    cached_data = await store.async_load() or {}

    # Device naming preference (issue #19). Reverse DNS results are cached so we
    # don't perform a lookup on every poll.
    name_source = entry.options.get(
        CONF_NAME_SOURCE,
        entry.data.get(CONF_NAME_SOURCE, DEFAULT_NAME_SOURCE),
    )
    dns_name_cache: dict[str, str | None] = {}

    async def async_get_device_name() -> str | None:
        """Return the DNS-based device name, caching the lookup."""
        host = entry.data[CONF_HOST]
        cache_key = f"{host}:{name_source}"
        if cache_key not in dns_name_cache:
            dns_name_cache[cache_key] = await async_resolve_device_name(
                hass, host, name_source
            )
        return dns_name_cache[cache_key]

    # Create coordinator
    async def async_update_data():
        """Fetch data from SNMP printer."""
        nonlocal cached_data
        try:
            system_info = await snmp_client.get_system_info()
            device_info = await snmp_client.get_device_info()
            supplies = await snmp_client.get_supplies()
            input_trays = await snmp_client.get_input_trays()
            cover_state = await snmp_client.get_cover_status()
            display_text = await snmp_client.get_display_text()
            errors = await snmp_client.get_printer_errors()

            if not snmp_client.is_online:
                raise ConnectionError(
                    f"Lost SNMP connection to printer {entry.data[CONF_HOST]} during update"
                )

            data = {
                "info": {**system_info, **device_info},
                "status": device_info,
                "device_name": await async_get_device_name(),
                "cover_status": {"state": cover_state},
                "page_count": device_info.get(
                    "page_counts", {"total": device_info.get("page_count")}
                ),
                "supplies": supplies,
                "input_trays": input_trays,
                "display_text": display_text,
                "errors": errors,
                "web_interface_available": await check_web_interface(
                    entry.data[CONF_HOST], hass
                ),
            }

            # Preserve previously cached supplies/trays/identifiers if the printer
            # responded during boot or sleep transition before Printer-MIB was ready.
            if _has_valid_cache(cached_data):
                prev_data = cached_data["data"]
                if not data["supplies"] and prev_data.get("supplies"):
                    data["supplies"] = copy.deepcopy(prev_data["supplies"])
                if not data["input_trays"] and prev_data.get("input_trays"):
                    data["input_trays"] = copy.deepcopy(prev_data["input_trays"])
                if (
                    data["page_count"].get("total") is None
                    and prev_data.get("page_count", {}).get("total") is not None
                ):
                    data["page_count"] = copy.deepcopy(prev_data["page_count"])
                for key in ("serial_number", "description", "mac_address"):
                    if not data["info"].get(key) and prev_data.get("info", {}).get(key):
                        data["info"][key] = prev_data["info"][key]

            # Save valid data to cache with timestamp (before mutating runtime flags)
            if (
                data["supplies"]
                or data["info"].get("description")
                or data["info"].get("serial_number")
            ):
                cache_data = {
                    "data": copy.deepcopy(data),
                    "timestamp": datetime.now().isoformat(),
                    "host": entry.data[CONF_HOST],
                }
                cached_data = cache_data
                await store.async_save(cache_data)

            # Mark as online
            data["is_online"] = True

            return data
        except Exception as err:
            # Check if this is a connection-related error
            error_msg = str(err).lower()
            is_connection_error = isinstance(
                err, (ConnectionError, TimeoutError, OSError)
            ) or any(
                keyword in error_msg
                for keyword in [
                    "timeout",
                    "unreachable",
                    "no route",
                    "connection",
                    "network",
                    "host",
                    "refused",
                    "failed",
                    "no response",
                ]
            )

            # If we have valid cached data and this is a connection issue, return cached data
            if _has_valid_cache(cached_data) and is_connection_error:
                _LOGGER.debug(
                    "Printer %s is offline (%s), using cached data from %s",
                    entry.data[CONF_HOST],
                    err,
                    cached_data.get("timestamp", "unknown"),
                )

                cached_printer_data = copy.deepcopy(cached_data["data"])
                cached_printer_data["is_online"] = False
                cached_printer_data["offline_since"] = cached_data.get("timestamp")

                return cached_printer_data

            # For other errors or when we don't have cached data, re-raise the error
            raise UpdateFailed(f"Error fetching printer data: {err}") from err

    coordinator = DataUpdateCoordinator(
        hass,
        _LOGGER,
        name=f"snmp_printer_{entry.data[CONF_HOST]}",
        update_method=async_update_data,
        update_interval=timedelta(seconds=update_interval),
    )

    # Fetch initial data (non-blocking, allows offline printers to complete setup)
    # This prevents blocking Home Assistant boot when printer is unreachable
    await coordinator.async_refresh()

    # Store coordinator, client, and storage
    hass.data[DOMAIN][entry.entry_id] = {
        "coordinator": coordinator,
        "client": snmp_client,
        "store": store,
    }

    # Forward entry setup to platforms
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Register update listener for options
    entry.async_on_unload(entry.add_update_listener(async_reload_entry))

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    if unload_ok := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        hass.data[DOMAIN].pop(entry.entry_id)

    return unload_ok


async def async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload config entry."""
    await hass.config_entries.async_reload(entry.entry_id)
