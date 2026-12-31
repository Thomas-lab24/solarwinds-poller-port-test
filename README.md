@'
# SolarWinds Poller Port Test

PowerShell script that tests the ports required by a SolarWinds MPE, APE or AWS
(Additional Web Server), based on the SolarWinds Port Requirements documentation.
https://documentation.solarwinds.com/en/success_center/orionplatform/content/core-solarwinds-port-requirements.htm

## Usage

    .\Test-SolarWindsPollerPorts.ps1
    .\Test-SolarWindsPollerPorts.ps1 -Target ape01 -PollerType APE -SqlServer sql01 -MainPoller mpe01 -SnmpDevice 10.0.0.1

## Notes

- UDP ports are probed by default (use -SkipUdp to disable). A silent UDP port shows as Open|Filtered.
- Outbound tests (SQL, main poller, SNMP device) run from the machine you launch the script on.
- Local-only ports (17732, 17733) are listed but not tested.
'@ | Set-Content -Path .\README.md -Encoding UTF8
