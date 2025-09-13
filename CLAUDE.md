# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

NetBox Device Discovery is a Python-based automated tool that performs comprehensive network scanning using nmap and creates NetBox objects with proper dependency management. The tool handles the complete workflow from device discovery to NetBox object creation.

## Development Setup

### Using Poetry (Recommended)

1. Install Poetry:
```bash
curl -sSL https://install.python-poetry.org | python3 -
```

2. Install project dependencies:
```bash
poetry install
```

3. Install nmap system dependency:
```bash
# Ubuntu/Debian: sudo apt install nmap
# macOS: brew install nmap
# RHEL/CentOS: sudo yum install nmap
```

4. Set up environment variables:
```bash
export NETBOX_URL="https://your-netbox-instance.com"
export NETBOX_TOKEN="your-netbox-api-token"
```

### Development Tools

Poetry includes development dependencies for code quality:
- **black**: Code formatting
- **isort**: Import sorting  
- **flake8**: Linting
- **mypy**: Type checking
- **pytest**: Testing framework

## Architecture

The codebase is organized into a single comprehensive Python script (`netbox_discovery.py`) with the following key components:

### Core Classes

- **NetBoxDependencyManager**: Handles NetBox API connections and dependency validation
- **NetworkDiscovery**: Manages nmap scanning and device information extraction
- **NetBoxDeviceCreator**: Creates NetBox devices with proper dependency chains
- **NetBoxDiscoveryConfig**: Configuration management for CLI and environment variables

### Dependency Management

The tool follows strict NetBox object creation order:
1. Manufacturers → 2. Platforms → 3. Device Roles → 4. Sites → 5. Device Types → 6. Devices

This ensures all required dependencies exist before device creation.

## Commands

### Running Discovery

**Using Poetry (Recommended):**
```bash
# Basic network range scan
poetry run netbox-discovery --ranges "192.168.1.0/24"

# Scan existing NetBox IPs
poetry run netbox-discovery --scan-netbox-ips

# Automatically scan all NetBox prefixes
poetry run netbox-discovery --scan-netbox-prefixes

# Dry run mode
poetry run netbox-discovery --ranges "192.168.1.0/24" --dry-run

# With full configuration
poetry run netbox-discovery --netbox-url https://netbox.example.com --netbox-token TOKEN --ranges "192.168.1.0/24" --log-level DEBUG
```

**Using Python directly:**
```bash
# Basic network range scan
python netbox_discovery.py --ranges "192.168.1.0/24"

# Dry run mode
python netbox_discovery.py --ranges "192.168.1.0/24" --dry-run
```

### Development Commands

```bash
# Code formatting
poetry run black netbox_discovery.py
poetry run isort netbox_discovery.py

# Code quality
poetry run flake8 netbox_discovery.py
poetry run mypy netbox_discovery.py

# Testing (when implemented)
poetry run pytest
```

### Testing
No formal test suite exists yet. Use dry-run mode for validation:
```bash
poetry run netbox-discovery --ranges "192.168.1.0/24" --dry-run
```

## Key Implementation Details

- Uses nmap for comprehensive device discovery (OS detection, service scanning, port analysis)
- Implements intelligent device role inference based on discovered services
- Provides extensive error handling and logging
- Supports both CLI arguments and environment variable configuration
- Includes duplicate device detection to prevent conflicts