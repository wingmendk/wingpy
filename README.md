# wingpy: REST API clients for network automation

wingpy provides dedicated Python clients for network and infrastructure APIs, with a consistent interface for common tasks like authentication, retries, pagination, and concurrent requests.

## Install

```bash
pip install wingpy
```

Or with [uv](https://docs.astral.sh/uv/):

```bash
uv add wingpy
```

## Quickstart

Set the FMC connection details using environment variables. See the [official configuration guide](https://wingpy.automation.wingmen.dk/faq/#environment-variables).

```python
import wingpy

with wingpy.CiscoFMC() as fmc:
    devices = fmc.get_all(
        "/api/fmc_config/v1/domain/{domainUUID}/devices/devicerecords"
    )
    for device in devices:
        print(device["name"])
```

The client reads `WINGPY_FMC_BASE_URL`, `WINGPY_FMC_USERNAME`, and `WINGPY_FMC_PASSWORD` when they are not passed as arguments. `get_all()` retrieves paginated results for supported endpoints. See the [FMC user guide](https://wingpy.automation.wingmen.dk/user-guide/fmc/) for more examples.

## Supported clients

wingpy provides dedicated clients for:

### Cisco

- [APIC](https://wingpy.automation.wingmen.dk/user-guide/apic/)
- [Catalyst Center](https://wingpy.automation.wingmen.dk/user-guide/catalyst-center/)
- [Cisco Modeling Labs](https://wingpy.automation.wingmen.dk/user-guide/cml/)
- [Cyber Vision](https://wingpy.automation.wingmen.dk/user-guide/cyber-vision/)
- [FMC](https://wingpy.automation.wingmen.dk/user-guide/fmc/)
- [Hyperfabric](https://wingpy.automation.wingmen.dk/user-guide/hyperfabric/)
- [ISE](https://wingpy.automation.wingmen.dk/user-guide/ise/)
- [Meraki Dashboard](https://wingpy.automation.wingmen.dk/user-guide/meraki-dashboard/)
- [Nexus Dashboard](https://wingpy.automation.wingmen.dk/user-guide/nexus-dashboard/)
- [Secure Network Analytics](https://wingpy.automation.wingmen.dk/user-guide/secure-network-analytics/)
- [SD-WAN vManage](https://wingpy.automation.wingmen.dk/user-guide/vmanage/)

### Other platforms

- [Nautobot](https://wingpy.automation.wingmen.dk/user-guide/nautobot/)
- [NetBox](https://wingpy.automation.wingmen.dk/user-guide/netbox/)
- [Splunk Enterprise](https://wingpy.automation.wingmen.dk/user-guide/splunk/)

Each client has its own supported methods and authentication behavior. See the [User Guide](https://wingpy.automation.wingmen.dk/user-guide/) for platform-specific setup and examples.

## Documentation

- [User Guide](https://wingpy.automation.wingmen.dk/user-guide/): setup and platform examples
- [API Reference](https://wingpy.automation.wingmen.dk/api/): classes, methods, and parameters
- [FAQ](https://wingpy.automation.wingmen.dk/faq/): authentication, sessions, pagination, and more
- [Changelog](https://wingpy.automation.wingmen.dk/changelog/): release notes

Wingpy is developed by [Wingmen Solutions](https://www.wingmen.dk/). To report a bug or request a feature, [open an issue](https://github.com/wingmendk/wingpy/issues).

## Project details

- **Python:** `>=3.11, <3.16`
- **License:** [GNU General Public License v3 or later](./LICENSE)

The [NOTICE](./NOTICE) includes additional license information, including distribution and attribution requirements. Review it before distributing software that uses wingpy. For commercial licensing, contact [wingpy@wingmen.dk](mailto:wingpy@wingmen.dk).

