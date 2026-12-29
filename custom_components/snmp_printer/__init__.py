"""The SNMP Printer integration."""

from __future__ import annotations

import asyncio
import logging
import socket
from datetime import datetime, timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST, Platform
from homeassistant.core import HomeAssistant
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
    # Also called when the setup fails (issue #43)
    entry.async_on_unload(snmp_client.close)

    # Get update interval from config or options
    update_interval = entry.options.get(
        CONF_UPDATE_INTERVAL,
        entry.data.get(CONF_UPDATE_INTERVAL, DEFAULT_UPDATE_INTERVAL),
    )

    # Create storage for cached data
    store = Store(hass, STORAGE_VERSION, f"{STORAGE_KEY}_{entry.entry_id}")

    # Load cached data
    cached_data = await store.async_load() or {}
    # Older versions also saved the empty values of a printer that was off
    old_data = cached_data.get("data", {})
    if not (old_data.get("supplies") or old_data.get("info", {}).get("description")):
        cached_data = {}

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
        try:
            system_info = await snmp_client.get_system_info()
            device_info = await snmp_client.get_device_info()
            data = {
                "info": {**system_info, **device_info},
                "status": device_info,
                "device_name": await async_get_device_name(),
                "cover_status": {"state": await snmp_client.get_cover_status()},
                "page_count": device_info.get(
                    "page_counts", {"total": device_info.get("page_count")}
                ),
                "supplies": await snmp_client.get_supplies(),
                "input_trays": await snmp_client.get_input_trays(),
                "display_text": await snmp_client.get_display_text(),
                "errors": await snmp_client.get_printer_errors(),
                "alerts": await snmp_client.get_alerts(),
            }
            # Do not keep incomplete data if the printer was switched off meanwhile.
            # Ask again, because some printers never answer certain requests.
            if not snmp_client.is_online:
                await snmp_client.get_description()
                if not snmp_client.is_online:
                    raise ConnectionError("Printer stopped responding")
            data["web_interface_available"] = await check_web_interface(
                entry.data[CONF_HOST], hass
            )

            # Save successful data to cache with timestamp
            cached_data.update(
                data=data,
                timestamp=datetime.now().isoformat(),
                host=entry.data[CONF_HOST],
            )
            await store.async_save(cached_data)

            # Mark as online
            data["is_online"] = True

            return data
        except Exception as err:
            # Without a connection, show the last known values
            if cached_data and isinstance(err, OSError):
                _LOGGER.debug(
                    "Printer %s is offline (%s), using cached data from %s",
                    entry.data[CONF_HOST],
                    err,
                    cached_data["timestamp"],
                )
                return {
                    **cached_data["data"],
                    "is_online": False,
                    "offline_since": cached_data["timestamp"],
                }

            # For other errors or when we don't have cached data, re-raise the error
            raise UpdateFailed(f"Error fetching printer data: {err}") from err

    coordinator = DataUpdateCoordinator(
        hass,
        _LOGGER,
        config_entry=entry,
        name=f"snmp_printer_{entry.data[CONF_HOST]}",
        update_method=async_update_data,
        update_interval=timedelta(seconds=update_interval),
    )

    # An offline printer is set up with its cached data. Without any, Home Assistant
    # tries again in the background, so it never delays the start (issue #42).
    # It also logs that, so the client does not repeat it with every retry.
    snmp_client.quiet = not cached_data
    await coordinator.async_config_entry_first_refresh()
    snmp_client.quiet = False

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
