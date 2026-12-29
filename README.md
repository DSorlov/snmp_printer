[![ha_version](https://img.shields.io/badge/home%20assistant-2025.2%2B-green.svg)](https://www.home-assistant.io)
[![CI](https://github.com/vgropp/snmp_printer/actions/workflows/ci.yaml/badge.svg)](https://github.com/vgropp/snmp_printer/actions/workflows/ci.yaml)
[![hassfest](https://github.com/vgropp/snmp_printer/actions/workflows/hassfest.yaml/badge.svg)](https://github.com/vgropp/snmp_printer/actions/workflows/hassfest.yaml)
[![HACS](https://github.com/vgropp/snmp_printer/actions/workflows/hacs.yaml/badge.svg)](https://github.com/vgropp/snmp_printer/actions/workflows/hacs.yaml)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

# SNMP Printer Integration for Home Assistant

Are you tired of different printers and different integrations? I was, this is a one-to-rule-them-all integration for getting status about your printers. This integration supports automatic discovery and manual configuration of printers, providing detailed status information, supply levels, and automation capabilities.

## About This Fork

This is a fork of [dsorlov/snmp_printer](https://github.com/dsorlov/snmp_printer) by
Daniel Sörlöv, who wrote the integration. It contains fixes that are not in the
original yet, see the [changelog](CHANGELOG.md). Fixes are offered to the original
project where possible.

## Features

- :mag: **Automatic Discovery**: Automatically discovers SNMP-enabled printers via Zeroconf/mDNS
- :printer: **Wide Printer Support**: Compatible with Brother, Canon, HP, Konica Minolta, Kyocera, Lexmark, OKI, Panasonic, Ricoh, Samsung, Sharp, and Xerox printers
- :warning: **Alerts**: Shows what the printer reports, for example an empty toner, an open cover or a paper jam
- :bar_chart: **Monitoring**: Track printer status, toner levels, paper trays, drums, and more
- :wrench: **SNMP Version Configuration**: Support for SNMP v1, v2c, and v3
- :floppy_disk: **Cached Values**: Remembers last known sensor values when printer is offline, so you can check toner levels without turning on the printer
- :robot: **Automation Ready**: Trigger automations based on printer events

## Supported Sensors

For each configured printer, the integration creates:

- **Status Sensor**: Current printer status (ready, jammed, etc.) with uptime, memory, page count, and other attributes
- **Cover Status Sensor**: Current cover/door status
- **Total Pages Sensor**: Total pages printed (with color and B&W breakdown)
- **Toner/Ink Sensors**: Individual sensors for each toner cartridge showing remaining level
- **Paper Tray Sensors**: Status and capacity for each paper tray
- **Waste Container Sensor**: Waste toner box fill level
- **Drum Unit Sensors**: Remaining life for drum units
- **Other Consumables**: Belt units, finishers, etc.

## Installation

Home Assistant 2025.2 or newer is required.

### Marketplace (Recommended)

Home Assistant 2026.11 and newer include HACS as the Marketplace:

1. Go to **Settings** → **Marketplace**
2. Select **Add from link** in the upper-right corner
3. Enter `https://github.com/vgropp/snmp_printer` and select **Add**
4. Open "SNMP Printer" in the list and install it
5. Restart Home Assistant

On older versions, add the same address in HACS under **Custom repositories** with
the type "Integration".

The original integration and this fork cannot be installed at the same time. The
Marketplace only uninstalls an integration after its setup has been deleted, which
also deletes its devices and entities. To keep them, replace the files manually.

### Manual Installation

1. Download the [current version](https://github.com/vgropp/snmp_printer/archive/refs/heads/main.zip)
2. Copy the `custom_components/snmp_printer` folder to your Home Assistant's
   `custom_components` directory and replace an existing one
3. Restart Home Assistant

## Configuration

### Via UI (Recommended)

1. Go to **Settings** → **Devices & Services**
2. Click **Add Integration**
3. Search for "SNMP Printer"
4. Follow the configuration steps:
   - **Automatic Discovery**: If Home Assistant discovered a printer, you'll see a notification - click Configure to set it up
   - **Manual Configuration**: Enter printer details manually if not discovered

#### Configuration Options

- **IP Address**: Printer's IP address
- **Port**: SNMP port (default: 161)
- **SNMP Version**: v1, v2c, or v3
- **Community String**: SNMP community name (default: public)
- **Update Interval**: How often to poll the printer (default: 60 seconds)

### SNMP v3 Configuration

For SNMP v3, additional security parameters are required:

- **Username**: SNMP v3 username
- **Auth Protocol**: Authentication protocol (MD5 or SHA)
- **Auth Key**: Authentication password
- **Privacy Protocol**: Privacy protocol (DES or AES)
- **Privacy Key**: Privacy password

## Usage

### Monitoring

Once configured, the integration will create a device for your printer with all available sensors. View the device page to see:

- Manufacturer and model information
- Serial number
- Hardware (MAC) address
- Link to printer's web interface (if available)
- All sensor readings

### Automations

Create automations based on printer events:

```yaml
automation:
  - alias: "Low Toner Alert"
    trigger:
      - platform: numeric_state
        entity_id: sensor.office_printer_black_toner
        below: 20
    action:
      - service: notify.mobile_app
        data:
          message: "Office printer black toner is low!"

  - alias: "Paper Jam Notification"
    trigger:
      - platform: template
        value_template: >
          {{ state_attr("sensor.office_printer_alerts", "alerts")
             | default([], true)
             | selectattr("code", "eq", 8) | list | count > 0 }}
    action:
      - service: notify.mobile_app
        data:
          message: "Office printer has a paper jam!"
```

The alerts sensor shows the most serious alert, or `none`. Its attribute `alerts` lists
all of them with `severity` (`critical`, `warning` or `other`), `code` and
`description`. The description comes from the printer, the code is standardized in
[RFC 3805](https://www.rfc-editor.org/rfc/rfc3805) (`PrtAlertCodeTC` in the
[IANA-PRINTER-MIB](https://www.iana.org/assignments/ianaprinter-mib/ianaprinter-mib)):
for example 3 for an open cover, 8 for a paper jam and 1101 for an empty toner.

If the sensor was added by an older version, its entity ID still ends with `_errors`.

## Troubleshooting

### Printer Not Discovered

If your printer is not discovered automatically:

1. Ensure the printer is powered on and connected to the network
2. Verify SNMP is enabled on the printer
3. Check that your printer advertises itself via mDNS/Zeroconf (most network printers do)
4. Try manual configuration instead with the printer's IP address

### No Data or Sensors Unavailable

- Verify the SNMP community string is correct
- Ensure SNMP version matches printer configuration
- Check printer supports standard Printer MIB (RFC 3805)
- Some printers may not support all sensors

### SNMP v3 Issues

- Verify username and passwords are correct
- Ensure auth and privacy protocols match printer configuration
- Some older printers may not fully support SNMP v3

## Localization

I have tried to use machine translation to create a few useable translations. Please correct me if there are any major wrongs or you are missing some languages:

- :uk: English (en.json) - English
- :sweden: Swedish (sv.json) - Svenska
- :denmark: Danish (da.json) - Dansk
- :norway: Norwegian (no.json) - Norsk
- :finland: Finnish (fi.json) - Suomi
- :de: German (de.json) - Deutsch
- :netherlands: Dutch (nl.json) - Nederlands
- :es: Spanish (es.json) - Español
- :fr: French (fr.json) - Français

## Supported Printers

This integration uses standard Printer MIB (RFC 3805) and should work with most network printers from:

- Brother
- Canon
- HP
- Konica Minolta
- Kyocera
- Lexmark
- OKI
- Panasonic
- Ricoh
- Samsung
- Sharp
- Xerox

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- :bug: [Report a Bug](https://github.com/vgropp/snmp_printer/issues)
- :bulb: [Request a Feature](https://github.com/vgropp/snmp_printer/issues)
- :book: [Documentation](https://github.com/vgropp/snmp_printer)

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history.
