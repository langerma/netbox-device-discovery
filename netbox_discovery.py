#!/usr/bin/env python3
"""
NetBox Device Discovery Script

Automated discovery tool that scans network ranges, discovers devices via nmap,
and creates comprehensive NetBox objects with proper dependency validation.

Author: Claude Code
Version: 1.0.0
"""

import argparse
import ipaddress
import json
import logging
import os
import pickle
import subprocess
import sys
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import nmap
    import pynetbox
except ImportError as e:
    print(f"Missing required dependency: {e}")
    print("Please install required packages: pip install pynetbox python-nmap requests")
    sys.exit(1)


@dataclass
class DiscoveredDevice:
    """Data class for discovered device information"""

    ip_address: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    os_type: Optional[str] = None
    open_ports: List[int] = None
    device_type: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None

    def __post_init__(self):
        if self.open_ports is None:
            self.open_ports = []


class NetBoxDependencyManager:
    """
    Manages NetBox object dependencies and ensures proper creation order.

    Dependency order: Manufacturers → Platforms → Device Roles → Sites → Device Types → Devices
    """

    def __init__(self, netbox_url: str, token: str, verify_ssl: bool = True):
        """
        Initialize NetBox connection and dependency manager.

        Args:
            netbox_url: NetBox instance URL
            token: NetBox API token
            verify_ssl: Whether to verify SSL certificates
        """
        self.netbox_url = netbox_url.rstrip("/")
        self.token = token
        self.verify_ssl = verify_ssl

        # Initialize NetBox API connection
        try:
            self.nb = pynetbox.api(netbox_url, token=token)
            self.nb.http_session.verify = verify_ssl

            # Test connection
            _ = self.nb.dcim.manufacturers.count()
            logging.info(f"Successfully connected to NetBox at {netbox_url}")

        except Exception as e:
            logging.error(f"Failed to connect to NetBox: {e}")
            raise

        # Cache for created objects to avoid duplicate API calls
        self._cache = {"manufacturers": {}, "platforms": {}, "device_roles": {}, "sites": {}, "device_types": {}}

        # Default color mappings for device roles
        self.role_colors = {
            "server": "aa1409",
            "network": "2196f3",
            "router": "4caf50",
            "switch": "ff9800",
            "firewall": "f44336",
            "load-balancer": "9c27b0",
            "access-point": "795548",
            "storage": "607d8b",
            "hypervisor": "3f51b5",
            "unknown": "9e9e9e",
        }

    def validate_and_create_manufacturer(self, vendor_name: str) -> Optional[Any]:
        """
        Check if manufacturer exists in NetBox, create if missing.

        Args:
            vendor_name: Name of the manufacturer/vendor

        Returns:
            Manufacturer object or None if creation fails
        """
        if not vendor_name or vendor_name.lower() == "unknown":
            vendor_name = "Unknown"

        # Check cache first
        if vendor_name in self._cache["manufacturers"]:
            return self._cache["manufacturers"][vendor_name]

        try:
            # Check if manufacturer already exists
            existing = self.nb.dcim.manufacturers.get(name=vendor_name)
            if existing:
                self._cache["manufacturers"][vendor_name] = existing
                logging.debug(f"Found existing manufacturer: {vendor_name}")
                return existing

            # Create new manufacturer
            new_manufacturer = self.nb.dcim.manufacturers.create(
                {"name": vendor_name, "slug": vendor_name.lower().replace(" ", "-").replace("_", "-")}
            )

            self._cache["manufacturers"][vendor_name] = new_manufacturer
            logging.info(f"Created new manufacturer: {vendor_name}")
            return new_manufacturer

        except Exception as e:
            logging.error(f"Failed to create manufacturer '{vendor_name}': {e}")
            return None

    def validate_and_create_platform(self, platform_name: str, manufacturer: Optional[Any] = None) -> Optional[Any]:
        """
        Check if platform exists in NetBox, create if missing.

        Args:
            platform_name: Name of the platform
            manufacturer: Manufacturer object to link to

        Returns:
            Platform object or None if creation fails
        """
        if not platform_name:
            platform_name = "Unknown"

        # Check cache first
        cache_key = f"{platform_name}_{manufacturer.id if manufacturer else 'no_mfg'}"
        if cache_key in self._cache["platforms"]:
            return self._cache["platforms"][cache_key]

        try:
            # Check if platform already exists
            existing = self.nb.dcim.platforms.get(name=platform_name)
            if existing:
                self._cache["platforms"][cache_key] = existing
                logging.debug(f"Found existing platform: {platform_name}")
                return existing

            # Create new platform
            platform_data = {"name": platform_name, "slug": platform_name.lower().replace(" ", "-").replace("_", "-")}

            if manufacturer:
                platform_data["manufacturer"] = manufacturer.id

            new_platform = self.nb.dcim.platforms.create(platform_data)

            self._cache["platforms"][cache_key] = new_platform
            logging.info(f"Created new platform: {platform_name}")
            return new_platform

        except Exception as e:
            logging.error(f"Failed to create platform '{platform_name}': {e}")
            return None

    def validate_and_create_device_role(self, role_name: str, color: Optional[str] = None) -> Optional[Any]:
        """
        Check if device role exists in NetBox, create if missing.

        Args:
            role_name: Name of the device role
            color: Hex color code (without #)

        Returns:
            Device role object or None if creation fails
        """
        if not role_name:
            role_name = "unknown"

        # Check cache first
        if role_name in self._cache["device_roles"]:
            return self._cache["device_roles"][role_name]

        try:
            # Check if device role already exists
            existing = self.nb.dcim.device_roles.get(name=role_name)
            if existing:
                self._cache["device_roles"][role_name] = existing
                logging.debug(f"Found existing device role: {role_name}")
                return existing

            # Also check by slug in case the name doesn't match exactly
            slug = role_name.lower().replace(" ", "-").replace("_", "-")
            existing_by_slug = self.nb.dcim.device_roles.get(slug=slug)
            if existing_by_slug:
                self._cache["device_roles"][role_name] = existing_by_slug
                logging.debug(f"Found existing device role by slug: {role_name} -> {existing_by_slug.name}")
                return existing_by_slug

            # Auto-assign color based on role name if not provided
            if not color:
                color = self.role_colors.get(role_name.lower(), self.role_colors["unknown"])

            # Create new device role
            new_role = self.nb.dcim.device_roles.create(
                {
                    "name": role_name,
                    "slug": role_name.lower().replace(" ", "-").replace("_", "-"),
                    "color": color,
                    "vm_role": False,  # Assuming physical devices
                }
            )

            self._cache["device_roles"][role_name] = new_role
            logging.info(f"Created new device role: {role_name}")
            return new_role

        except Exception as e:
            logging.error(f"Failed to create device role '{role_name}': {e}")
            return None

    def validate_and_create_site(self, site_name: str, **kwargs) -> Optional[Any]:
        """
        Check if site exists in NetBox, create if missing.

        Args:
            site_name: Name of the site
            **kwargs: Additional site attributes (region, facility, etc.)

        Returns:
            Site object or None if creation fails
        """
        if not site_name:
            site_name = "Default Site"

        # Check cache first
        if site_name in self._cache["sites"]:
            return self._cache["sites"][site_name]

        try:
            # Check if site already exists
            existing = self.nb.dcim.sites.get(name=site_name)
            if existing:
                self._cache["sites"][site_name] = existing
                logging.debug(f"Found existing site: {site_name}")
                return existing

            # Create new site
            site_data = {"name": site_name, "slug": site_name.lower().replace(" ", "-").replace("_", "-")}

            # Add optional fields
            for key, value in kwargs.items():
                if value:
                    site_data[key] = value

            new_site = self.nb.dcim.sites.create(site_data)

            self._cache["sites"][site_name] = new_site
            logging.info(f"Created new site: {site_name}")
            return new_site

        except Exception as e:
            logging.error(f"Failed to create site '{site_name}': {e}")
            return None

    def validate_and_create_device_type(self, manufacturer_obj: Any, model: str, **specs) -> Optional[Any]:
        """
        Check if device type exists in NetBox, create if missing.

        Args:
            manufacturer_obj: Manufacturer object
            model: Device model name
            **specs: Device specifications (u_height, power, interfaces, etc.)

        Returns:
            Device type object or None if creation fails
        """
        if not model or not manufacturer_obj:
            return None

        # Check cache first
        cache_key = f"{manufacturer_obj.name}_{model}"
        if cache_key in self._cache["device_types"]:
            return self._cache["device_types"][cache_key]

        try:
            # Check if device type already exists
            existing = self.nb.dcim.device_types.get(manufacturer_id=manufacturer_obj.id, model=model)
            if existing:
                self._cache["device_types"][cache_key] = existing
                logging.debug(f"Found existing device type: {manufacturer_obj.name} {model}")
                return existing

            # Create new device type
            device_type_data = {
                "manufacturer": manufacturer_obj.id,
                "model": model,
                "slug": f"{manufacturer_obj.name.lower()}-{model}".replace(" ", "-").replace("_", "-"),
                "u_height": specs.get("u_height", 1),
                "is_full_depth": specs.get("is_full_depth", True),
            }

            # Add optional specifications
            for key, value in specs.items():
                if key not in ["u_height", "is_full_depth"] and value is not None:
                    device_type_data[key] = value

            new_device_type = self.nb.dcim.device_types.create(device_type_data)

            self._cache["device_types"][cache_key] = new_device_type
            logging.info(f"Created new device type: {manufacturer_obj.name} {model}")
            return new_device_type

        except Exception as e:
            logging.error(f"Failed to create device type '{manufacturer_obj.name} {model}': {e}")
            return None

    def validate_device_dependencies(self, discovery_data: List[DiscoveredDevice]) -> Dict[str, Any]:
        """
        Pre-flight check for all required dependencies.

        Args:
            discovery_data: List of discovered devices

        Returns:
            Validation report with missing objects and recommendations
        """
        report = {
            "total_devices": len(discovery_data),
            "missing_manufacturers": set(),
            "missing_platforms": set(),
            "missing_device_roles": set(),
            "missing_sites": set(),
            "missing_device_types": set(),
            "validation_errors": [],
            "recommendations": [],
        }

        try:
            for device in discovery_data:
                # Check manufacturers
                if device.manufacturer and device.manufacturer != "Unknown":
                    if not self.nb.dcim.manufacturers.get(name=device.manufacturer):
                        report["missing_manufacturers"].add(device.manufacturer)

                # Check device roles (infer from device type or ports)
                inferred_role = self._infer_device_role(device)
                if not self.nb.dcim.device_roles.get(name=inferred_role):
                    report["missing_device_roles"].add(inferred_role)

                # Check sites (default to 'Discovered Devices' if not specified)
                default_site = "Discovered Devices"
                if not self.nb.dcim.sites.get(name=default_site):
                    report["missing_sites"].add(default_site)

                # Check device types
                if device.manufacturer and device.model:
                    manufacturer = self.nb.dcim.manufacturers.get(name=device.manufacturer)
                    if manufacturer:
                        device_type = self.nb.dcim.device_types.get(manufacturer=manufacturer.id, model=device.model)
                        if not device_type:
                            report["missing_device_types"].add(f"{device.manufacturer} {device.model}")

            # Generate recommendations
            if report["missing_manufacturers"]:
                report["recommendations"].append(
                    f"Will create {len(report['missing_manufacturers'])} new manufacturers"
                )
            if report["missing_device_roles"]:
                report["recommendations"].append(f"Will create {len(report['missing_device_roles'])} new device roles")
            if report["missing_sites"]:
                report["recommendations"].append(f"Will create {len(report['missing_sites'])} new sites")
            if report["missing_device_types"]:
                report["recommendations"].append(f"Will create {len(report['missing_device_types'])} new device types")

        except Exception as e:
            report["validation_errors"].append(f"Validation error: {e}")

        return report

    def create_all_dependencies(self, discovery_data: List[DiscoveredDevice]) -> Dict[str, Any]:
        """
        Create all missing dependencies in proper order.

        Args:
            discovery_data: List of discovered devices

        Returns:
            Dict of created objects or error status
        """
        results = {
            "manufacturers": {},
            "platforms": {},
            "device_roles": {},
            "sites": {},
            "device_types": {},
            "errors": [],
        }

        try:
            # Step 1: Create manufacturers
            manufacturers_needed = set()
            for device in discovery_data:
                if device.manufacturer and device.manufacturer != "Unknown":
                    manufacturers_needed.add(device.manufacturer)

            for manufacturer_name in manufacturers_needed:
                manufacturer = self.validate_and_create_manufacturer(manufacturer_name)
                if manufacturer:
                    results["manufacturers"][manufacturer_name] = manufacturer
                else:
                    results["errors"].append(f"Failed to create manufacturer: {manufacturer_name}")

            # Step 2: Create platforms
            platforms_needed = set()
            for device in discovery_data:
                if device.os_type:
                    platforms_needed.add(device.os_type)

            for platform_name in platforms_needed:
                platform = self.validate_and_create_platform(platform_name)
                if platform:
                    results["platforms"][platform_name] = platform
                else:
                    results["errors"].append(f"Failed to create platform: {platform_name}")

            # Step 3: Create device roles
            roles_needed = set()
            for device in discovery_data:
                role = self._infer_device_role(device)
                roles_needed.add(role)

            for role_name in roles_needed:
                role = self.validate_and_create_device_role(role_name)
                if role:
                    results["device_roles"][role_name] = role
                else:
                    results["errors"].append(f"Failed to create device role: {role_name}")

            # Step 4: Create sites
            default_site = self.validate_and_create_site("Discovered Devices")
            if default_site:
                results["sites"]["Discovered Devices"] = default_site
            else:
                results["errors"].append("Failed to create default site")

            # Step 5: Create device types
            device_types_needed = set()
            for device in discovery_data:
                if device.manufacturer and device.model:
                    device_types_needed.add((device.manufacturer, device.model))

            for manufacturer_name, model in device_types_needed:
                manufacturer = results["manufacturers"].get(manufacturer_name)
                if manufacturer:
                    device_type = self.validate_and_create_device_type(
                        manufacturer, model, u_height=1, is_full_depth=True  # Default values
                    )
                    if device_type:
                        results["device_types"][f"{manufacturer_name} {model}"] = device_type
                    else:
                        results["errors"].append(f"Failed to create device type: {manufacturer_name} {model}")

        except Exception as e:
            results["errors"].append(f"Dependency creation error: {e}")

        return results

    def _infer_device_role(self, device: DiscoveredDevice) -> str:
        """
        Infer device role based on open ports and other characteristics.

        Args:
            device: Discovered device object

        Returns:
            Inferred device role name
        """
        if not device.open_ports:
            return "unknown"

        # Common port mappings to device roles
        if 80 in device.open_ports or 443 in device.open_ports:
            if 3389 in device.open_ports or 5985 in device.open_ports:
                return "server"  # Web server
            return "server"

        if 22 in device.open_ports and len(device.open_ports) == 1:
            return "server"  # SSH-only, likely server

        if any(port in device.open_ports for port in [161, 162]):  # SNMP
            if any(port in device.open_ports for port in [23, 80, 443]):
                return "network"  # Network device with SNMP and management

        if 23 in device.open_ports:  # Telnet, often network devices
            return "network"

        # Check for common network device ports
        network_ports = [22, 23, 80, 443, 161, 162, 830, 179]  # SSH, Telnet, HTTP, HTTPS, SNMP, NETCONF, BGP
        if any(port in device.open_ports for port in network_ports):
            return "network"

        return "unknown"


class NetworkDiscovery:
    """
    Handles network discovery using nmap and NetBox IP address queries.
    """

    def __init__(self, dependency_manager: NetBoxDependencyManager, use_sudo: bool = False, cache_file: Optional[str] = None):
        """
        Initialize network discovery.

        Args:
            dependency_manager: NetBox dependency manager instance
            use_sudo: Whether to use sudo for privileged scans
            cache_file: Path to cache file for saving/loading scan results
        """
        self.dependency_manager = dependency_manager
        self.use_sudo = use_sudo
        self.cache_file = cache_file
        self.nm = nmap.PortScanner()

    def get_active_ip_ranges_from_netbox(self) -> List[str]:
        """
        Query NetBox for all active IP addresses and derive scan ranges.

        Returns:
            List of IP addresses/ranges to scan
        """
        ip_addresses = []

        try:
            # Get all IP addresses from NetBox
            netbox_ips = self.dependency_manager.nb.ipam.ip_addresses.all()

            for ip in netbox_ips:
                if ip.status and ip.status.value == "active":
                    ip_addresses.append(str(ip.address).split("/")[0])

            logging.info(f"Found {len(ip_addresses)} active IP addresses in NetBox")

        except Exception as e:
            logging.error(f"Failed to query NetBox IP addresses: {e}")

        return ip_addresses

    def get_network_prefixes_from_netbox(self) -> List[str]:
        """
        Query NetBox for all network prefixes/subnets to scan.

        Returns:
            List of network prefixes (e.g., ['192.168.1.0/24', '10.0.0.0/16'])
        """
        prefixes = []

        try:
            # Get all prefixes from NetBox IPAM
            netbox_prefixes = self.dependency_manager.nb.ipam.prefixes.all()

            for prefix in netbox_prefixes:
                # Only include active prefixes and exclude container prefixes if desired
                if hasattr(prefix, "status") and prefix.status:
                    if prefix.status.value == "active":
                        prefixes.append(str(prefix.prefix))
                        logging.debug(f"Found active prefix: {prefix.prefix}")
                else:
                    # If no status field, include the prefix
                    prefixes.append(str(prefix.prefix))
                    logging.debug(f"Found prefix: {prefix.prefix}")

            logging.info(f"Found {len(prefixes)} network prefixes in NetBox")

            # Sort prefixes by network size (smaller subnets first for more targeted scanning)
            prefixes.sort(key=lambda x: ipaddress.ip_network(x, strict=False).prefixlen, reverse=True)

        except Exception as e:
            logging.error(f"Failed to query NetBox prefixes: {e}")

        return prefixes

    def _generate_cache_key(self, target: str, port_range: str, scan_type: str) -> str:
        """
        Generate cache key for scan results.
        
        Args:
            target: Target range or IP list
            port_range: Port range being scanned
            scan_type: Type of scan (sudo/privileged/tcp)
            
        Returns:
            Cache key string
        """
        import hashlib
        key_data = f"{target}:{port_range}:{scan_type}:{self.use_sudo}"
        return hashlib.md5(key_data.encode()).hexdigest()

    def _load_cache(self, cache_key: str) -> Optional[List[DiscoveredDevice]]:
        """
        Load scan results from cache file.
        
        Args:
            cache_key: Cache key to load
            
        Returns:
            List of cached discovered devices or None
        """
        if not self.cache_file or not os.path.exists(self.cache_file):
            return None
            
        try:
            with open(self.cache_file, 'rb') as f:
                cache_data = pickle.load(f)
                
            if cache_key in cache_data:
                cached_entry = cache_data[cache_key]
                # Check if cache is not too old (24 hours)
                cache_age = datetime.now() - cached_entry['timestamp']
                if cache_age.total_seconds() < 86400:  # 24 hours
                    logging.info(f"Using cached scan results for {cache_key}")
                    # Convert back to DiscoveredDevice objects
                    devices = []
                    for device_dict in cached_entry['devices']:
                        device = DiscoveredDevice(**device_dict)
                        devices.append(device)
                    return devices
                else:
                    logging.info(f"Cache expired for {cache_key}, performing fresh scan")
                    
        except Exception as e:
            logging.warning(f"Failed to load cache: {e}")
            
        return None

    def _save_cache(self, cache_key: str, devices: List[DiscoveredDevice]) -> None:
        """
        Save scan results to cache file.
        
        Args:
            cache_key: Cache key to save under
            devices: List of discovered devices to cache
        """
        if not self.cache_file:
            return
            
        try:
            # Load existing cache or create new
            cache_data = {}
            if os.path.exists(self.cache_file):
                try:
                    with open(self.cache_file, 'rb') as f:
                        cache_data = pickle.load(f)
                except Exception as e:
                    logging.warning(f"Failed to load existing cache, creating new: {e}")
                    
            # Convert devices to serializable format
            device_dicts = []
            for device in devices:
                device_dicts.append(asdict(device))
                
            # Save with timestamp
            cache_data[cache_key] = {
                'timestamp': datetime.now(),
                'devices': device_dicts
            }
            
            # Write cache file
            os.makedirs(os.path.dirname(os.path.abspath(self.cache_file)), exist_ok=True)
            with open(self.cache_file, 'wb') as f:
                pickle.dump(cache_data, f)
                
            logging.info(f"Saved {len(devices)} devices to cache with key {cache_key}")
            
        except Exception as e:
            logging.warning(f"Failed to save cache: {e}")

    def clear_cache(self, cache_key: Optional[str] = None) -> None:
        """
        Clear cache entries.
        
        Args:
            cache_key: Specific cache key to clear, or None to clear all
        """
        if not self.cache_file or not os.path.exists(self.cache_file):
            logging.info("No cache file to clear")
            return
            
        try:
            if cache_key is None:
                # Clear entire cache
                os.remove(self.cache_file)
                logging.info("Cleared entire cache file")
            else:
                # Clear specific entry
                with open(self.cache_file, 'rb') as f:
                    cache_data = pickle.load(f)
                    
                if cache_key in cache_data:
                    del cache_data[cache_key]
                    
                    with open(self.cache_file, 'wb') as f:
                        pickle.dump(cache_data, f)
                        
                    logging.info(f"Cleared cache entry: {cache_key}")
                else:
                    logging.info(f"Cache key not found: {cache_key}")
                    
        except Exception as e:
            logging.error(f"Failed to clear cache: {e}")

    def scan_network_range(
        self, target_range: str, port_range: str = "22,23,80,443,161,162,3389,5985"
    ) -> List[DiscoveredDevice]:
        """
        Perform comprehensive nmap scan of network range.

        Args:
            target_range: IP range to scan (e.g., "192.168.1.0/24")
            port_range: Comma-separated port list or range

        Returns:
            List of discovered devices
        """
        # Check cache first
        cache_key = self._generate_cache_key(target_range, port_range, "network_range")
        cached_devices = self._load_cache(cache_key)
        if cached_devices:
            return cached_devices
            
        discovered_devices = []

        try:
            logging.info(f"Starting nmap scan of {target_range} on ports {port_range}")

            # Determine scan type based on privileges and user preference
            sudo_success = False
            
            if self.use_sudo:
                # Use sudo for privileged scans with XML output
                scan_args = f"sudo nmap -sS -O -sV -A --host-timeout 300s -oX - -p {port_range} {target_range}"
                logging.info("Using sudo for privileged SYN scan with OS detection")

                # Execute with subprocess for sudo
                try:
                    result = subprocess.run(scan_args.split(), capture_output=True, text=True, timeout=1800)
                    if result.returncode == 0:
                        # Parse the nmap XML output
                        self.nm = nmap.PortScanner()
                        self.nm.analyse_nmap_xml_scan(result.stdout)
                        sudo_success = True
                    else:
                        logging.error(f"Sudo nmap failed with return code {result.returncode}: {result.stderr}")
                        logging.info("Falling back to non-privileged scan")
                except subprocess.TimeoutExpired:
                    logging.error(f"Sudo nmap scan timed out for {target_range}")
                    logging.info("Falling back to non-privileged scan")
                except Exception as e:
                    logging.error(f"Sudo nmap execution failed: {e}")
                    logging.info("Falling back to non-privileged scan")
            
            # If sudo wasn't requested or failed, use regular nmap
            if not self.use_sudo or not sudo_success:
                # Auto-detect privileges or use TCP connect scan
                try:
                    # Try SYN scan first (requires root)
                    scan_args = f"-sS -O -sV -A --host-timeout 300s -p {port_range}"
                    test_scan = nmap.PortScanner()
                    test_scan.scan(hosts="127.0.0.1", arguments="-sS -p 22")
                    logging.debug("Using privileged SYN scan")
                except Exception as e:
                    # Fall back to TCP connect scan (no root required)
                    scan_args = f"-sT -sV --host-timeout 300s -p {port_range}"
                    logging.info("Root privileges not available, using TCP connect scan (less stealthy but functional)")

                # Execute normal scan
                self.nm.scan(hosts=target_range, arguments=scan_args)

            for host in self.nm.all_hosts():
                if self.nm[host].state() == "up":
                    device = self._process_scan_result(host)
                    if device:
                        discovered_devices.append(device)

            logging.info(f"Discovered {len(discovered_devices)} active devices in {target_range}")
            
            # Save results to cache
            if discovered_devices:
                self._save_cache(cache_key, discovered_devices)

        except Exception as e:
            logging.error(f"Failed to scan {target_range}: {e}")

        return discovered_devices

    def scan_specific_hosts(
        self, ip_addresses: List[str], port_range: str = "22,23,80,443,161,162,3389,5985"
    ) -> List[DiscoveredDevice]:
        """
        Scan specific IP addresses from NetBox.

        Args:
            ip_addresses: List of specific IP addresses to scan
            port_range: Comma-separated port list or range

        Returns:
            List of discovered devices
        """
        if not ip_addresses:
            logging.warning("No IP addresses provided for scanning")
            return []

        # Check cache first
        target_list = " ".join(ip_addresses)
        cache_key = self._generate_cache_key(target_list, port_range, "specific_hosts")
        cached_devices = self._load_cache(cache_key)
        if cached_devices:
            return cached_devices
            
        discovered_devices = []

        try:
            # Scan all IPs at once for efficiency
            logging.info(f"Starting nmap scan of {len(ip_addresses)} specific hosts")

            # Use same logic as scan_network_range
            sudo_success = False
            
            if self.use_sudo:
                # Use sudo for privileged scans with XML output
                scan_args = f"sudo nmap -sS -O -sV -A --host-timeout 300s -oX - -p {port_range} {target_list}"
                logging.info("Using sudo for privileged SYN scan with OS detection")

                try:
                    result = subprocess.run(scan_args.split(), capture_output=True, text=True, timeout=1800)
                    if result.returncode == 0:
                        # Parse the nmap XML output
                        self.nm = nmap.PortScanner()
                        self.nm.analyse_nmap_xml_scan(result.stdout)
                        sudo_success = True
                    else:
                        logging.error(f"Sudo nmap failed with return code {result.returncode}: {result.stderr}")
                        logging.info("Falling back to non-privileged scan")
                except subprocess.TimeoutExpired:
                    logging.error(f"Sudo nmap scan timed out for specific hosts")
                    logging.info("Falling back to non-privileged scan")
                except Exception as e:
                    logging.error(f"Sudo nmap execution failed: {e}")
                    logging.info("Falling back to non-privileged scan")
            
            # If sudo wasn't requested or failed, use regular nmap
            if not self.use_sudo or not sudo_success:
                # Auto-detect privileges or use TCP connect scan
                try:
                    # Try SYN scan first (requires root)
                    scan_args = f"-sS -O -sV -A --host-timeout 300s -p {port_range}"
                    test_scan = nmap.PortScanner()
                    test_scan.scan(hosts="127.0.0.1", arguments="-sS -p 22")
                    logging.debug("Using privileged SYN scan")
                except Exception as e:
                    # Fall back to TCP connect scan (no root required)
                    scan_args = f"-sT -sV --host-timeout 300s -p {port_range}"
                    logging.info("Root privileges not available, using TCP connect scan (less stealthy but functional)")

                self.nm.scan(hosts=target_list, arguments=scan_args)

            for host in self.nm.all_hosts():
                if self.nm[host].state() == "up":
                    device = self._process_scan_result(host)
                    if device:
                        discovered_devices.append(device)

            logging.info(f"Discovered {len(discovered_devices)} responsive devices from NetBox IPs")
            
            # Save results to cache
            if discovered_devices:
                self._save_cache(cache_key, discovered_devices)

        except Exception as e:
            logging.error(f"Failed to scan specific hosts: {e}")

        return discovered_devices

    def _process_scan_result(self, host: str) -> Optional[DiscoveredDevice]:
        """
        Process nmap scan result for a single host.

        Args:
            host: IP address of scanned host

        Returns:
            DiscoveredDevice object or None if processing fails
        """
        try:
            host_info = self.nm[host]

            # Extract basic information
            device = DiscoveredDevice(ip_address=host)

            # Get hostname
            if "hostnames" in host_info and host_info["hostnames"]:
                device.hostname = host_info["hostnames"][0]["name"]

            # Get MAC address and vendor
            if "addresses" in host_info:
                if "mac" in host_info["addresses"]:
                    device.mac_address = host_info["addresses"]["mac"]
                    device.vendor = self._extract_vendor_from_mac(device.mac_address)

            # Get OS information
            if "osmatch" in host_info:
                os_matches = host_info["osmatch"]
                if os_matches:
                    device.os_type = os_matches[0]["name"]
                    # Try to extract manufacturer from OS
                    if not device.manufacturer:
                        device.manufacturer = self._extract_manufacturer_from_os(device.os_type)

            # Get open ports
            device.open_ports = []
            if "tcp" in host_info:
                for port in host_info["tcp"]:
                    if host_info["tcp"][port]["state"] == "open":
                        device.open_ports.append(port)

            # Try to determine device model from service banners
            device.model = self._extract_model_from_services(host_info)

            # If we still don't have a manufacturer, try to get it from MAC vendor
            if not device.manufacturer and device.vendor:
                device.manufacturer = device.vendor

            # Set default manufacturer if still unknown
            if not device.manufacturer:
                device.manufacturer = "Unknown"

            logging.debug(
                f"Processed device {host}: {device.hostname}, Manufacturer: {device.manufacturer}, Ports: {device.open_ports}"
            )

            return device

        except Exception as e:
            logging.error(f"Failed to process scan result for {host}: {e}")
            return None

    def _extract_vendor_from_mac(self, mac_address: str) -> Optional[str]:
        """
        Extract vendor information from MAC address OUI.

        Args:
            mac_address: MAC address

        Returns:
            Vendor name or None
        """
        try:
            # This is a simplified vendor extraction
            # In production, you might use a MAC OUI database
            oui_prefixes = {
                "00:0c:29": "VMware",
                "00:50:56": "VMware",
                "08:00:27": "Oracle VirtualBox",
                "00:15:5d": "Microsoft Hyper-V",
                "00:1c:42": "Parallels",
                "52:54:00": "QEMU/KVM",
            }

            mac_prefix = mac_address[:8].lower()
            return oui_prefixes.get(mac_prefix)

        except Exception:
            return None

    def _extract_manufacturer_from_os(self, os_string: str) -> Optional[str]:
        """
        Extract manufacturer information from OS detection string.

        Args:
            os_string: OS detection string from nmap

        Returns:
            Manufacturer name or None
        """
        os_lower = os_string.lower()

        # Common OS to manufacturer mappings
        if "cisco" in os_lower:
            return "Cisco"
        elif "juniper" in os_lower or "junos" in os_lower:
            return "Juniper"
        elif "palo alto" in os_lower:
            return "Palo Alto Networks"
        elif "fortinet" in os_lower or "fortigate" in os_lower:
            return "Fortinet"
        elif "hp" in os_lower or "hewlett" in os_lower:
            return "HP"
        elif "dell" in os_lower:
            return "Dell"
        elif "vmware" in os_lower:
            return "VMware"
        elif "microsoft" in os_lower or "windows" in os_lower:
            return "Microsoft"
        elif "linux" in os_lower:
            return "Generic Linux"

        return None

    def _extract_model_from_services(self, host_info: Dict) -> Optional[str]:
        """
        Try to extract device model from service banners.

        Args:
            host_info: Nmap host information dictionary

        Returns:
            Device model or None
        """
        model = None

        try:
            if "tcp" in host_info:
                for port, info in host_info["tcp"].items():
                    if "product" in info and info["product"]:
                        product = info["product"]
                        # Look for common device identifiers in service banners
                        if any(term in product.lower() for term in ["router", "switch", "firewall", "access point"]):
                            if "version" in info and info["version"]:
                                model = f"{product} {info['version']}"
                            else:
                                model = product
                            break

        except Exception:
            pass

        return model


class NetBoxDeviceCreator:
    """
    Handles creation of NetBox device objects with proper dependency management.
    """

    def __init__(self, dependency_manager: NetBoxDependencyManager):
        """
        Initialize device creator.

        Args:
            dependency_manager: NetBox dependency manager instance
        """
        self.dependency_manager = dependency_manager

    def create_devices_from_discovery(
        self, discovered_devices: List[DiscoveredDevice], default_site_name: str = "Discovered Devices"
    ) -> Dict[str, Any]:
        """
        Create NetBox devices from discovery results with full dependency management.

        Args:
            discovered_devices: List of discovered devices
            default_site_name: Default site name for created devices

        Returns:
            Creation results with success/failure counts and details
        """
        results = {
            "total_devices": len(discovered_devices),
            "successful_creations": 0,
            "failed_creations": 0,
            "skipped_devices": 0,
            "created_devices": [],
            "failed_devices": [],
            "skipped_reasons": {},
            "dependency_creation_results": {},
        }

        if not discovered_devices:
            logging.warning("No devices provided for creation")
            return results

        try:
            # Step 1: Validate dependencies and create missing ones
            logging.info("Validating and creating dependencies...")
            validation_report = self.dependency_manager.validate_device_dependencies(discovered_devices)
            logging.info(f"Validation report: {validation_report}")

            dependency_results = self.dependency_manager.create_all_dependencies(discovered_devices)
            results["dependency_creation_results"] = dependency_results

            if dependency_results["errors"]:
                logging.warning(f"Dependency creation errors: {dependency_results['errors']}")

            # Step 2: Create devices
            default_site = self.dependency_manager.validate_and_create_site(default_site_name)
            if not default_site:
                logging.error(f"Failed to create/get default site: {default_site_name}")
                results["failed_creations"] = len(discovered_devices)
                return results

            for device in discovered_devices:
                try:
                    created_device = self._create_single_device(device, default_site, dependency_results)

                    if created_device:
                        results["successful_creations"] += 1
                        results["created_devices"].append(
                            {
                                "ip": device.ip_address,
                                "hostname": device.hostname,
                                "netbox_id": created_device.id,
                                "name": created_device.name,
                            }
                        )
                        logging.info(f"Successfully created device: {created_device.name}")
                    else:
                        results["failed_creations"] += 1
                        results["failed_devices"].append(
                            {"ip": device.ip_address, "hostname": device.hostname, "reason": "Device creation failed"}
                        )

                except Exception as e:
                    results["failed_creations"] += 1
                    results["failed_devices"].append(
                        {"ip": device.ip_address, "hostname": device.hostname, "reason": str(e)}
                    )
                    logging.error(f"Failed to create device {device.ip_address}: {e}")

        except Exception as e:
            logging.error(f"Device creation process failed: {e}")
            results["failed_creations"] = len(discovered_devices)

        logging.info(
            f"Device creation completed: {results['successful_creations']} successful, {results['failed_creations']} failed"
        )
        return results

    def _create_single_device(
        self, device: DiscoveredDevice, site: Any, dependency_results: Dict[str, Any]
    ) -> Optional[Any]:
        """
        Create a single NetBox device with all dependencies.

        Args:
            device: Discovered device information
            site: NetBox site object
            dependency_results: Results from dependency creation

        Returns:
            Created NetBox device object or None if creation fails
        """
        try:
            # Check if device already exists
            existing_device = None

            # Try to find by primary IP
            if device.ip_address:
                try:
                    ip_obj = self.dependency_manager.nb.ipam.ip_addresses.get(address=f"{device.ip_address}/32")
                    if ip_obj and hasattr(ip_obj, "assigned_object") and ip_obj.assigned_object:
                        existing_device = ip_obj.assigned_object
                        logging.info(f"Device with IP {device.ip_address} already exists in NetBox")
                        return existing_device
                except:
                    pass

            # Try to find by hostname
            if device.hostname:
                existing_device = self.dependency_manager.nb.dcim.devices.get(name=device.hostname)
                if existing_device:
                    logging.info(f"Device with hostname {device.hostname} already exists in NetBox")
                    return existing_device

            # Get required objects for device creation
            manufacturer = dependency_results["manufacturers"].get(device.manufacturer)
            if not manufacturer:
                manufacturer = self.dependency_manager.validate_and_create_manufacturer(
                    device.manufacturer or "Unknown"
                )

            device_role = None
            inferred_role = self.dependency_manager._infer_device_role(device)
            device_role = dependency_results["device_roles"].get(inferred_role)
            if not device_role:
                device_role = self.dependency_manager.validate_and_create_device_role(inferred_role)

            device_type = None
            if device.model and manufacturer:
                device_type_key = f"{device.manufacturer} {device.model}"
                device_type = dependency_results["device_types"].get(device_type_key)
                if not device_type:
                    device_type = self.dependency_manager.validate_and_create_device_type(
                        manufacturer, device.model or "Unknown Model"
                    )

            # If we don't have a device type, create a generic one
            if not device_type and manufacturer:
                device_type = self.dependency_manager.validate_and_create_device_type(manufacturer, "Unknown Model")

            if not all([manufacturer, device_role, device_type, site]):
                logging.error(f"Missing required objects for device {device.ip_address}")
                return None

            # Generate device name
            device_name = device.hostname or f"device-{device.ip_address.replace('.', '-')}"

            # Prepare device data
            device_data = {
                "name": device_name,
                "device_type": device_type.id,
                "role": device_role.id,
                "site": site.id,
                "status": "active",
                "comments": f"Auto-discovered device\nDiscovery Date: {datetime.now().isoformat()}\nOpen Ports: {device.open_ports}",
            }

            # Add platform if available
            if device.os_type:
                platform = dependency_results["platforms"].get(device.os_type)
                if platform:
                    device_data["platform"] = platform.id

            # Create the device
            new_device = self.dependency_manager.nb.dcim.devices.create(device_data)

            # Assign primary IP if available
            if device.ip_address and new_device:
                self._assign_primary_ip(new_device, device.ip_address)

            return new_device

        except Exception as e:
            logging.error(f"Failed to create device for {device.ip_address}: {e}")
            return None

    def _assign_primary_ip(self, device: Any, ip_address: str) -> bool:
        """
        Create and assign primary IP address to device.

        Args:
            device: NetBox device object
            ip_address: IP address string

        Returns:
            True if successful, False otherwise
        """
        try:
            # Check if IP address already exists
            ip_obj = self.dependency_manager.nb.ipam.ip_addresses.get(address=f"{ip_address}/32")

            if not ip_obj:
                # Create new IP address
                ip_obj = self.dependency_manager.nb.ipam.ip_addresses.create(
                    {
                        "address": f"{ip_address}/32",
                        "status": "active",
                        "assigned_object_type": "dcim.device",
                        "assigned_object_id": device.id,
                        "description": f"Primary IP for {device.name}",
                    }
                )

            if ip_obj:
                # Update device with primary IP
                device.primary_ip4 = ip_obj.id
                device.save()
                logging.debug(f"Assigned primary IP {ip_address} to device {device.name}")
                return True

        except Exception as e:
            logging.error(f"Failed to assign IP {ip_address} to device {device.name}: {e}")

        return False


def setup_logging(log_level: str = "INFO", log_file: Optional[str] = None) -> None:
    """
    Setup logging configuration.

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Optional log file path
    """
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    # Configure root logger
    logging.basicConfig(level=getattr(logging, log_level.upper()), format=log_format, handlers=[])

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(getattr(logging, log_level.upper()))
    console_formatter = logging.Formatter(log_format)
    console_handler.setFormatter(console_formatter)
    logging.getLogger().addHandler(console_handler)

    # File handler if specified
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(getattr(logging, log_level.upper()))
        file_formatter = logging.Formatter(log_format)
        file_handler.setFormatter(file_formatter)
        logging.getLogger().addHandler(file_handler)


class NetBoxDiscoveryConfig:
    """
    Configuration management for NetBox discovery.
    """

    def __init__(self):
        """Initialize configuration with defaults."""
        self.netbox_url = None
        self.netbox_token = None
        self.verify_ssl = True
        self.scan_ranges = []
        self.scan_ports = "22,23,80,443,161,162,3389,5985"
        self.default_site = "Discovered Devices"
        self.log_level = "INFO"
        self.log_file = None
        self.dry_run = False
        self.max_concurrent_scans = 10
        self.cache_file = None
        self.clear_cache = False

    @classmethod
    def from_env(cls) -> "NetBoxDiscoveryConfig":
        """
        Create configuration from environment variables.

        Returns:
            NetBoxDiscoveryConfig instance
        """
        config = cls()

        # Required settings
        config.netbox_url = os.getenv("NETBOX_URL")
        config.netbox_token = os.getenv("NETBOX_TOKEN")

        # Optional settings
        config.verify_ssl = os.getenv("NETBOX_VERIFY_SSL", "true").lower() == "true"
        config.scan_ports = os.getenv("SCAN_PORTS", config.scan_ports)
        config.default_site = os.getenv("DEFAULT_SITE", config.default_site)
        config.log_level = os.getenv("LOG_LEVEL", config.log_level)
        config.log_file = os.getenv("LOG_FILE")
        config.dry_run = os.getenv("DRY_RUN", "false").lower() == "true"
        config.cache_file = os.getenv("CACHE_FILE")

        # Parse scan ranges from environment
        scan_ranges_env = os.getenv("SCAN_RANGES", "")
        if scan_ranges_env:
            config.scan_ranges = [r.strip() for r in scan_ranges_env.split(",") if r.strip()]

        return config

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "NetBoxDiscoveryConfig":
        """
        Create configuration from command line arguments.

        Args:
            args: Parsed command line arguments

        Returns:
            NetBoxDiscoveryConfig instance
        """
        config = cls()

        # Map arguments to config
        config.netbox_url = args.netbox_url
        config.netbox_token = args.netbox_token
        config.verify_ssl = not args.no_verify_ssl
        config.scan_ranges = args.ranges or []
        config.scan_ports = args.ports
        config.default_site = args.site
        config.log_level = args.log_level
        config.log_file = args.log_file
        config.dry_run = args.dry_run
        config.cache_file = args.cache_file
        config.clear_cache = args.clear_cache

        return config

    def validate(self) -> List[str]:
        """
        Validate configuration.

        Returns:
            List of validation errors (empty if valid)
        """
        errors = []

        if not self.netbox_url:
            errors.append("NetBox URL is required (set NETBOX_URL or use --netbox-url)")

        if not self.netbox_token:
            errors.append("NetBox API token is required (set NETBOX_TOKEN or use --netbox-token)")

        if self.netbox_url and not self.netbox_url.startswith(("http://", "https://")):
            errors.append("NetBox URL must start with http:// or https://")

        try:
            getattr(logging, self.log_level.upper())
        except AttributeError:
            errors.append(f"Invalid log level: {self.log_level}")

        return errors


def create_argument_parser() -> argparse.ArgumentParser:
    """
    Create and configure argument parser.

    Returns:
        Configured ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        description="NetBox Device Discovery Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan specific network ranges
  %(prog)s --netbox-url https://netbox.example.com --netbox-token <token> --ranges "192.168.1.0/24,10.0.0.0/16"
  
  # Scan NetBox IP addresses only
  %(prog)s --netbox-url https://netbox.example.com --netbox-token <token> --scan-netbox-ips
  
  # Automatically scan all network prefixes from NetBox
  %(prog)s --netbox-url https://netbox.example.com --netbox-token <token> --scan-netbox-prefixes
  
  # Dry run to see what would be discovered
  %(prog)s --netbox-url https://netbox.example.com --netbox-token <token> --ranges "192.168.1.0/24" --dry-run
  
Environment Variables:
  NETBOX_URL         NetBox instance URL
  NETBOX_TOKEN       NetBox API token
  NETBOX_VERIFY_SSL  Verify SSL certificates (default: true)
  SCAN_RANGES        Comma-separated list of IP ranges to scan
  SCAN_PORTS         Comma-separated list of ports to scan
  DEFAULT_SITE       Default site name for discovered devices
  LOG_LEVEL          Logging level (DEBUG, INFO, WARNING, ERROR)
  LOG_FILE           Path to log file
  DRY_RUN            Enable dry-run mode (default: false)
        """,
    )

    # NetBox connection
    parser.add_argument("--netbox-url", help="NetBox instance URL (can use NETBOX_URL env var)")

    parser.add_argument("--netbox-token", help="NetBox API token (can use NETBOX_TOKEN env var)")

    parser.add_argument("--no-verify-ssl", action="store_true", help="Disable SSL certificate verification")

    # Scanning options
    scan_group = parser.add_mutually_exclusive_group()

    scan_group.add_argument("--ranges", nargs="+", help='IP ranges to scan (e.g., "192.168.1.0/24" "10.0.0.0/16")')

    scan_group.add_argument("--scan-netbox-ips", action="store_true", help="Scan only IP addresses already in NetBox")

    scan_group.add_argument(
        "--scan-netbox-prefixes", action="store_true", help="Automatically scan all network prefixes defined in NetBox"
    )

    parser.add_argument(
        "--ports",
        default="22,23,80,443,161,162,3389,5985",
        help="Comma-separated list of ports to scan (default: %(default)s)",
    )

    parser.add_argument(
        "--site", default="Discovered Devices", help="Default site name for discovered devices (default: %(default)s)"
    )

    # Output options
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Logging level (default: %(default)s)",
    )

    parser.add_argument("--log-file", help="Path to log file (default: console only)")

    parser.add_argument(
        "--dry-run", action="store_true", help="Show what would be discovered without creating NetBox objects"
    )

    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for results (default: %(default)s)",
    )

    parser.add_argument(
        "--use-sudo", action="store_true", help="Use sudo for privileged nmap scans (enables SYN scan and OS detection)"
    )

    parser.add_argument(
        "--cache-file", 
        help="Path to cache file for saving/loading scan results (default: ~/.netbox-discovery/cache.pkl)"
    )

    parser.add_argument(
        "--clear-cache", 
        action="store_true",
        help="Clear the scan results cache and exit"
    )

    return parser


def print_discovery_summary(results: Dict[str, Any], output_format: str = "text") -> None:
    """
    Print discovery results summary.

    Args:
        results: Discovery results dictionary
        output_format: Output format ('text' or 'json')
    """
    if output_format == "json":
        print(json.dumps(results, indent=2, default=str))
        return

    print("\n" + "=" * 80)
    print("NETBOX DEVICE DISCOVERY SUMMARY")
    print("=" * 80)

    print(f"Total devices processed: {results.get('total_devices', 0)}")
    print(f"Successfully created: {results.get('successful_creations', 0)}")
    print(f"Failed to create: {results.get('failed_creations', 0)}")
    print(f"Skipped devices: {results.get('skipped_devices', 0)}")

    # Dependency creation summary
    if "dependency_creation_results" in results:
        dep_results = results["dependency_creation_results"]
        print(f"\nDependency Objects Created:")
        print(f"  Manufacturers: {len(dep_results.get('manufacturers', {}))}")
        print(f"  Platforms: {len(dep_results.get('platforms', {}))}")
        print(f"  Device Roles: {len(dep_results.get('device_roles', {}))}")
        print(f"  Sites: {len(dep_results.get('sites', {}))}")
        print(f"  Device Types: {len(dep_results.get('device_types', {}))}")

        if dep_results.get("errors"):
            print(f"\nDependency Errors: {len(dep_results['errors'])}")
            for error in dep_results["errors"][:5]:  # Show first 5 errors
                print(f"  - {error}")
            if len(dep_results["errors"]) > 5:
                print(f"  ... and {len(dep_results['errors']) - 5} more errors")

    # Created devices
    if results.get("created_devices"):
        print(f"\nSuccessfully Created Devices:")
        for device in results["created_devices"][:10]:  # Show first 10
            print(f"  - {device['name']} ({device['ip']}) - NetBox ID: {device['netbox_id']}")
        if len(results["created_devices"]) > 10:
            print(f"  ... and {len(results['created_devices']) - 10} more devices")

    # Failed devices
    if results.get("failed_devices"):
        print(f"\nFailed Device Creations:")
        for device in results["failed_devices"][:5]:  # Show first 5
            hostname = device.get("hostname", "N/A")
            print(f"  - {hostname} ({device['ip']}): {device['reason']}")
        if len(results["failed_devices"]) > 5:
            print(f"  ... and {len(results['failed_devices']) - 5} more failures")

    print("=" * 80)


def main():
    """Main entry point for the NetBox discovery tool."""
    parser = create_argument_parser()
    args = parser.parse_args()

    # Create configuration
    if args.netbox_url or args.netbox_token:
        config = NetBoxDiscoveryConfig.from_args(args)
    else:
        config = NetBoxDiscoveryConfig.from_env()
        # Override with any provided args
        if hasattr(args, "ranges") and args.ranges:
            config.scan_ranges = args.ranges
        if hasattr(args, "scan_netbox_ips") and args.scan_netbox_ips:
            config.scan_ranges = []  # Will scan NetBox IPs instead
        if hasattr(args, "scan_netbox_prefixes") and args.scan_netbox_prefixes:
            config.scan_ranges = []  # Will scan NetBox prefixes instead

    # Handle cache clearing early (doesn't need NetBox credentials)
    if args.clear_cache:
        cache_file = args.cache_file or config.cache_file
        if cache_file is None:
            cache_file = os.path.expanduser("~/.netbox-discovery/cache.pkl")
        
        # Simple cache clearing without full initialization
        try:
            if os.path.exists(cache_file):
                os.remove(cache_file)
                print(f"Cache cleared: {cache_file}")
            else:
                print(f"No cache file found at: {cache_file}")
        except Exception as e:
            print(f"Failed to clear cache: {e}", file=sys.stderr)
            sys.exit(1)
        return

    # Validate configuration for normal operations
    config_errors = config.validate()
    if config_errors:
        print("Configuration errors:", file=sys.stderr)
        for error in config_errors:
            print(f"  - {error}", file=sys.stderr)
        sys.exit(1)

    # Setup logging
    setup_logging(config.log_level, config.log_file)
    logger = logging.getLogger(__name__)

    try:
        logger.info("Starting NetBox device discovery")
        logger.info(f"NetBox URL: {config.netbox_url}")
        logger.info(f"Dry run mode: {config.dry_run}")

        # Initialize NetBox dependency manager
        dependency_manager = NetBoxDependencyManager(config.netbox_url, config.netbox_token, config.verify_ssl)

        # Set default cache file if not specified
        cache_file = config.cache_file
        if cache_file is None:
            cache_file = os.path.expanduser("~/.netbox-discovery/cache.pkl")

        # Initialize network discovery
        network_discovery = NetworkDiscovery(dependency_manager, args.use_sudo, cache_file)

        # Perform discovery
        discovered_devices = []

        if args.scan_netbox_ips:
            logger.info("Scanning IP addresses from NetBox")
            ip_addresses = network_discovery.get_active_ip_ranges_from_netbox()
            if ip_addresses:
                discovered_devices = network_discovery.scan_specific_hosts(ip_addresses, config.scan_ports)
            else:
                logger.warning("No active IP addresses found in NetBox")

        elif args.scan_netbox_prefixes:
            logger.info("Scanning network prefixes from NetBox")
            netbox_prefixes = network_discovery.get_network_prefixes_from_netbox()
            if netbox_prefixes:
                logger.info(f"Found {len(netbox_prefixes)} prefixes in NetBox: {netbox_prefixes}")
                for prefix in netbox_prefixes:
                    logger.info(f"Scanning NetBox prefix: {prefix}")
                    devices_in_range = network_discovery.scan_network_range(prefix, config.scan_ports)
                    discovered_devices.extend(devices_in_range)
            else:
                logger.warning("No network prefixes found in NetBox")

        elif config.scan_ranges:
            logger.info(f"Scanning network ranges: {config.scan_ranges}")
            for range_spec in config.scan_ranges:
                logger.info(f"Scanning range: {range_spec}")
                devices_in_range = network_discovery.scan_network_range(range_spec, config.scan_ports)
                discovered_devices.extend(devices_in_range)

        else:
            logger.error("No scan targets specified. Use --ranges, --scan-netbox-ips, or --scan-netbox-prefixes")
            sys.exit(1)

        logger.info(f"Discovery completed. Found {len(discovered_devices)} devices")

        if not discovered_devices:
            logger.warning("No devices discovered")
            return

        # Create devices in NetBox (unless dry run)
        if config.dry_run:
            logger.info("Dry run mode - would create the following devices:")
            for device in discovered_devices:
                print(
                    f"  - {device.hostname or 'N/A'} ({device.ip_address}) - "
                    f"Manufacturer: {device.manufacturer}, Ports: {device.open_ports}"
                )

            # Show dependency validation report
            device_creator = NetBoxDeviceCreator(dependency_manager)
            validation_report = dependency_manager.validate_device_dependencies(discovered_devices)
            print(f"\nDependency Validation Report:")
            print(f"  Missing manufacturers: {len(validation_report['missing_manufacturers'])}")
            print(f"  Missing device roles: {len(validation_report['missing_device_roles'])}")
            print(f"  Missing sites: {len(validation_report['missing_sites'])}")
            print(f"  Missing device types: {len(validation_report['missing_device_types'])}")

        else:
            # Create devices in NetBox
            logger.info("Creating devices in NetBox")
            device_creator = NetBoxDeviceCreator(dependency_manager)
            creation_results = device_creator.create_devices_from_discovery(discovered_devices, config.default_site)

            # Print summary
            print_discovery_summary(creation_results, args.output_format)

            # Exit with error code if there were failures
            if creation_results["failed_creations"] > 0:
                sys.exit(1)

    except KeyboardInterrupt:
        logger.info("Discovery interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Discovery failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
