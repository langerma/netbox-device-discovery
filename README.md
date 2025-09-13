# NetBox Device Discovery

Automated NetBox device discovery tool that performs network scanning with nmap and creates comprehensive NetBox objects with proper dependency validation.

## Features

- **Comprehensive Network Discovery**: Uses nmap to discover devices with OS detection, service scanning, and port analysis
- **Intelligent Dependency Management**: Automatically creates NetBox objects in proper order (Manufacturers → Platforms → Device Roles → Sites → Device Types → Devices)
- **Flexible Scanning Options**: Scan specific network ranges or existing NetBox IP addresses
- **Duplicate Prevention**: Checks for existing devices before creation
- **Detailed Logging**: Configurable logging with file output support
- **Dry Run Mode**: Preview discoveries without making changes
- **Error Handling**: Comprehensive error handling and validation
- **Scan Result Caching**: Automatic caching of scan results to avoid redundant scans (24-hour expiry)

## Installation

### Using Docker (Recommended)

The easiest way to run NetBox Device Discovery is using the pre-built Docker image:

```bash
# Pull the latest image
docker pull ghcr.io/your-github-username/netbox-device-discovery:latest

# Run with environment variables
docker run --rm \
  -e NETBOX_URL="https://your-netbox-instance.com" \
  -e NETBOX_TOKEN="your-netbox-api-token" \
  ghcr.io/your-github-username/netbox-device-discovery:latest --scan-netbox-prefixes

# Run with command line arguments
docker run --rm \
  ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com \
  --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24"

# For networks requiring privileged access, use --cap-add
docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -e NETBOX_URL="https://your-netbox-instance.com" \
  -e NETBOX_TOKEN="your-netbox-api-token" \
  ghcr.io/your-github-username/netbox-device-discovery:latest --scan-netbox-prefixes
```

### Using Docker Compose (Local Development)

For easier local development and testing, you can use the provided `docker-compose.yml`:

```bash
# Set environment variables
export NETBOX_URL="https://your-netbox-instance.com"
export NETBOX_TOKEN="your-netbox-api-token"

# Build and run with help
docker-compose run --rm netbox-discovery --help

# Scan NetBox prefixes
docker-compose run --rm scan-prefixes

# Scan specific ranges (override command)
docker-compose run --rm netbox-discovery --ranges "192.168.1.0/24" --dry-run

# Build the image locally
docker-compose build
```

### Using Poetry (Development)

1. Install Poetry if you haven't already:
```bash
curl -sSL https://install.python-poetry.org | python3 -
```

2. Install project dependencies:
```bash
poetry install
```

3. Ensure nmap is installed on your system:
```bash
# Ubuntu/Debian
sudo apt install nmap

# macOS
brew install nmap

# RHEL/CentOS
sudo yum install nmap
```

### Using pip (Alternative)

1. Create a virtual environment:
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Configuration

### Environment Variables

Set these environment variables for easier usage:

```bash
export NETBOX_URL="https://your-netbox-instance.com"
export NETBOX_TOKEN="your-netbox-api-token"
export NETBOX_VERIFY_SSL="true"
export SCAN_PORTS="22,23,80,443,161,162,3389,5985"
export DEFAULT_SITE="Discovered Devices"
export LOG_LEVEL="INFO"
export CACHE_FILE="~/.netbox-discovery/cache.pkl"
```

### Command Line Usage

#### Basic Examples

**Using Docker:**
```bash
# Scan specific network ranges
docker run --rm ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com \
  --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" "10.0.0.0/16"

# Scan only IP addresses already in NetBox
docker run --rm \
  -e NETBOX_URL="https://netbox.example.com" \
  -e NETBOX_TOKEN="your-token-here" \
  ghcr.io/your-github-username/netbox-device-discovery:latest --scan-netbox-ips

# Automatically scan all network prefixes defined in NetBox
docker run --rm \
  -e NETBOX_URL="https://netbox.example.com" \
  -e NETBOX_TOKEN="your-token-here" \
  ghcr.io/your-github-username/netbox-device-discovery:latest --scan-netbox-prefixes

# Dry run to preview discoveries
docker run --rm ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com \
  --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --dry-run
```

**Using Poetry:**
```bash
# Scan specific network ranges
poetry run netbox-discovery --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN --ranges "192.168.1.0/24" "10.0.0.0/16"

# Scan only IP addresses already in NetBox
poetry run netbox-discovery --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN --scan-netbox-ips

# Automatically scan all network prefixes defined in NetBox
poetry run netbox-discovery --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN --scan-netbox-prefixes

# Dry run to preview discoveries
poetry run netbox-discovery --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN --ranges "192.168.1.0/24" --dry-run

# Use environment variables for connection
export NETBOX_URL="https://netbox.example.com"
export NETBOX_TOKEN="your-token-here"
poetry run netbox-discovery --ranges "192.168.1.0/24"
```

**Using Python directly:**
```bash
# Scan specific network ranges
python netbox_discovery.py --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN --ranges "192.168.1.0/24" "10.0.0.0/16"

# Use environment variables for connection
export NETBOX_URL="https://netbox.example.com"
export NETBOX_TOKEN="your-token-here"
python netbox_discovery.py --ranges "192.168.1.0/24"
```

#### Advanced Options

**Using Docker:**
```bash
# Custom port scanning
docker run --rm ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --ports "22,80,443,3389"

# Custom site name
docker run --rm ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --site "Data Center 1"

# Debug logging with file output (mount volume for log file)
docker run --rm -v $(pwd)/logs:/app/logs ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --log-level DEBUG --log-file /app/logs/discovery.log

# JSON output format
docker run --rm ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --output-format json

# Use privileged scanning with network capabilities
docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24"

# Use custom cache file location (mount volume for persistence)
docker run --rm -v $(pwd)/cache:/app/cache ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" --cache-file /app/cache/discovery.pkl
```

**Using Poetry:**
```bash
# Custom port scanning
poetry run netbox-discovery --ranges "192.168.1.0/24" --ports "22,80,443,3389"

# Custom site name
poetry run netbox-discovery --ranges "192.168.1.0/24" --site "Data Center 1"

# Debug logging with file output
poetry run netbox-discovery --ranges "192.168.1.0/24" --log-level DEBUG --log-file discovery.log

# JSON output format
poetry run netbox-discovery --ranges "192.168.1.0/24" --output-format json

# Use root privileges for comprehensive scanning (SYN scans, OS detection)
poetry run netbox-discovery --ranges "192.168.1.0/24" --use-sudo

# Use custom cache file location
poetry run netbox-discovery --ranges "192.168.1.0/24" --cache-file ./my-cache.pkl
```

## Cache Management

The tool automatically caches scan results to improve performance and reduce network scanning overhead:

### How It Works
- **Automatic Caching**: Scan results are automatically saved after each successful scan
- **Cache Key**: Based on target range, ports, scan type, and sudo usage
- **Expiration**: Cache entries expire after 24 hours for fresh data
- **Default Location**: `~/.netbox-discovery/cache.pkl`
- **Custom Location**: Use `--cache-file` or `CACHE_FILE` environment variable

### Cache Benefits
- **Faster Development**: Avoid re-scanning during testing and development
- **Reduced Network Impact**: Minimize repeated scans of the same networks
- **Consistent Results**: Use cached data for reproducible NetBox device creation

### Cache Management Commands
```bash
# View cache help
poetry run netbox-discovery --help | grep cache

# Use custom cache location
poetry run netbox-discovery --ranges "192.168.1.0/24" --cache-file ./my-scan-cache.pkl

# Disable caching (use /dev/null on Unix systems)
poetry run netbox-discovery --ranges "192.168.1.0/24" --cache-file /dev/null

# Clear cache
poetry run netbox-discovery --clear-cache

# Clear cache with custom location
poetry run netbox-discovery --clear-cache --cache-file ./my-cache.pkl

# Docker with persistent cache volume
docker run --rm -v netbox-cache:/app/.cache \
  ghcr.io/your-github-username/netbox-device-discovery:latest \
  --cache-file /app/.cache/discovery.pkl \
  --ranges "192.168.1.0/24"
```

## Architecture

The script is organized into several key components:

### Core Classes

1. **NetBoxDependencyManager**: Handles NetBox API connections and ensures proper object creation order
2. **NetworkDiscovery**: Manages nmap scanning and result processing
3. **NetBoxDeviceCreator**: Creates NetBox device objects with full dependency validation
4. **NetBoxDiscoveryConfig**: Configuration management with environment variable and CLI argument support

### Dependency Creation Order

The script follows strict dependency ordering to ensure successful NetBox object creation:

1. **Manufacturers** - Device vendors (Cisco, Juniper, etc.)
2. **Platforms** - Operating systems and software platforms
3. **Device Roles** - Functional roles (server, network, router, etc.)
4. **Sites** - Physical locations for devices
5. **Device Types** - Specific device models linked to manufacturers
6. **Devices** - Final device objects with all dependencies

### Device Role Inference

The script intelligently infers device roles based on discovered services:

- **Server**: HTTP/HTTPS services, RDP, WinRM
- **Network**: SNMP, Telnet, management interfaces
- **Unknown**: Devices that don't match common patterns

## Security Considerations

- **Docker Privileges**: Use `--cap-add=NET_RAW --cap-add=NET_ADMIN` for comprehensive scanning instead of full privileged mode
- **Host vs Container**: Docker provides isolation from the host system while still allowing network scanning
- **Permissions**: Use `--use-sudo` flag for comprehensive scanning with SYN scans and OS detection (requires sudo access in non-Docker environments)
- **Network Impact**: Scanning can be detected by network monitoring systems
- **API Tokens**: Store NetBox tokens securely, avoid hardcoding in scripts - use environment variables
- **SSL Verification**: Default behavior verifies SSL certificates (use `--no-verify-ssl` only for testing)

## Troubleshooting

### Common Issues

1. **Import Errors**: Ensure all dependencies are installed with `pip install -r requirements.txt` (Poetry/pip) or use Docker image
2. **Permission Denied**: Run with appropriate privileges for nmap scanning, or use Docker with `--cap-add=NET_RAW --cap-add=NET_ADMIN`
3. **NetBox Connection**: Verify URL and token, check network connectivity
4. **No Devices Discovered**: Check network ranges, firewall settings, and port specifications
5. **Docker Network Issues**: Use `--cap-add=NET_RAW --cap-add=NET_ADMIN` instead of `--privileged` for security
6. **macOS Interface Errors**: Docker containerization resolves "Failed to open device" errors common on macOS

### Debugging

Enable debug logging for detailed information:

**Using Docker:**
```bash
# Debug with volume mount for log files
docker run --rm -v $(pwd)/logs:/app/logs \
  --cap-add=NET_RAW --cap-add=NET_ADMIN \
  ghcr.io/your-github-username/netbox-device-discovery:latest \
  --netbox-url https://netbox.example.com \
  --netbox-token YOUR_TOKEN \
  --ranges "192.168.1.0/24" \
  --log-level DEBUG --log-file /app/logs/debug.log
```

**Using Poetry:**
```bash
poetry run netbox-discovery --ranges "192.168.1.0/24" --log-level DEBUG --log-file debug.log
```

### Development Commands

**Code Formatting:**
```bash
# Format code with black
poetry run black netbox_discovery.py

# Sort imports with isort
poetry run isort netbox_discovery.py

# Lint with flake8
poetry run flake8 netbox_discovery.py

# Type checking with mypy
poetry run mypy netbox_discovery.py
```

**Testing:**
```bash
# Run tests (when implemented)
poetry run pytest

# Run tests with coverage
poetry run pytest --cov=netbox_discovery
```

## Output Examples

### Text Output
```
================================================================================
NETBOX DEVICE DISCOVERY SUMMARY
================================================================================
Total devices processed: 15
Successfully created: 12
Failed to create: 2
Skipped devices: 1

Dependency Objects Created:
  Manufacturers: 3
  Platforms: 2
  Device Roles: 4
  Sites: 1
  Device Types: 8

Successfully Created Devices:
  - server-01 (192.168.1.10) - NetBox ID: 123
  - router-main (192.168.1.1) - NetBox ID: 124
  ...
```

### JSON Output
```json
{
  "total_devices": 15,
  "successful_creations": 12,
  "failed_creations": 2,
  "created_devices": [
    {
      "ip": "192.168.1.10",
      "hostname": "server-01",
      "netbox_id": 123,
      "name": "server-01"
    }
  ],
  "dependency_creation_results": {
    "manufacturers": {...},
    "device_roles": {...}
  }
}
```