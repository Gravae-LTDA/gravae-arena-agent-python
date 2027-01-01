#!/usr/bin/env python3
"""
Gravae Arena Agent v4.4.1
Runs on Raspberry Pi to provide system monitoring, Shinobi setup,
Cloudflare tunnel control, terminal access, and self-update capabilities.
"""

import os
import sys
import json
import socket
import subprocess
import time
import re
import pty
import select
import signal
import fcntl
import struct
import termios
import uuid
import threading
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
import observation_mode  # Ultra Watch (modo observação)
try:
    import hands_up_module
except Exception as _e:  # modulo ausente numa atualizacao parcial
    hands_up_module = None
    _HANDS_UP_ERRO = f"{type(_e).__name__}: {_e}"
from urllib.parse import urlparse, parse_qs
import urllib.request

PORT = 8888
VERSION = "4.4.4"

# PM2: sempre usar o home canonico do root. Rodar pm2 sem PM2_HOME (ou via `sudo pm2`
# com HOME diferente) spawna God daemon duplicado (Bug6). Pinar root + este home.
_PM2_HOME = "/root/.pm2"
def _pm2_env():
    return {**os.environ, "PM2_HOME": _PM2_HOME, "HOME": "/root"}

# Centralized logging
try:
    from gravae_logging import get_logger, get_recent_logs, get_log_file_entries, get_log_stats
    log = get_logger('agent')
except ImportError:
    # Fallback if logging module not deployed yet
    import logging
    log = logging.getLogger('agent')
    log.addHandler(logging.StreamHandler())
    log.setLevel(logging.INFO)
    get_recent_logs = lambda **kw: []
    get_log_file_entries = lambda **kw: []
    get_log_stats = lambda: {}

# Coaching Review module (optional - loaded if files present)
_coaching_module = None
try:
    from coaching_module import CoachingReviewModule
    _coaching_module = CoachingReviewModule()
    log.info("Coaching module loaded")
except ImportError:
    pass  # Coaching files not deployed yet
except Exception as e:
    log.error(f"Failed to load coaching module: {e}")
CORS_ORIGIN = "*"
CONFIG_PATH = "/etc/gravae/device.json"
AGENT_PATH = os.path.dirname(os.path.abspath(__file__)) or "/opt/gravae-agent"
GITHUB_REPO = "Gravae-LTDA/gravae-arena-agent-python"
GITHUB_RAW_URL = "https://raw.githubusercontent.com/Gravae-LTDA/gravae-arena-agent-python/main"

# Terminal session storage
terminal_sessions = {}
SESSION_TIMEOUT = 30 * 60  # 30 minutes

def load_config():
    try:
        with open(CONFIG_PATH, 'r') as f:
            return json.load(f)
    except:
        return {}

def save_config():
    """Save CONFIG to file"""
    try:
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        with open(CONFIG_PATH, 'w') as f:
            json.dump(CONFIG, f, indent=2)
        return True
    except Exception as e:
        print(f"[Config] Failed to save config: {e}")
        return False

CONFIG = load_config()

def _get_button_daemon_path():
    user = CONFIG.get('arenaUser', 'gravae')
    arena_type = CONFIG.get('arenaType', 'gravae')
    type_name = 'Replayme' if arena_type == 'replayme' else 'Gravae'
    base = f'/home/{user}/Documents/{type_name}'
    # Python daemon takes priority (new standard)
    py_path = f'{base}/button-daemon.py'
    if os.path.exists(py_path):
        return py_path
    return f'{base}/button-daemon.js'

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def get_gateway():
    try:
        result = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
        parts = result.stdout.split()
        if "via" in parts:
            return parts[parts.index("via") + 1]
    except:
        pass
    return None

def get_hostname():
    return socket.gethostname()

def get_device_serial():
    try:
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if line.startswith("Serial"):
                    return line.split(":")[1].strip()
    except:
        pass
    return None

def get_device_model():
    try:
        with open("/proc/device-tree/model", "r") as f:
            return f.read().strip().replace('\\x00', '')
    except:
        pass
    return "Unknown"

def get_os_info():
    info = {"name": "Unknown", "version": "Unknown", "version_codename": "unknown"}
    try:
        with open('/etc/os-release', 'r') as f:
            for line in f:
                if '=' in line:
                    key, value = line.strip().split('=', 1)
                    value = value.strip('"')
                    if key == 'NAME': info['name'] = value
                    elif key == 'VERSION': info['version'] = value
                    elif key == 'VERSION_CODENAME': info['version_codename'] = value
    except:
        pass
    return info

def get_gpio_info():
    model = get_device_model().lower()
    os_info = get_os_info()
    codename = os_info.get('version_codename', '').lower()

    is_pi5 = 'pi 5' in model
    is_bookworm = codename == 'bookworm'
    is_trixie = codename == 'trixie'

    if is_pi5:
        # Pi 5: onoff npm module works with character device
        recommended = "onoff"
        pigpio_works = False
    elif is_trixie or is_bookworm:
        # Trixie/Bookworm: sysfs GPIO deprecated, npm modules broken
        # Use gpiomon bash script with libgpiod
        recommended = "gpiomon"
        pigpio_works = False
    else:
        # Bullseye and older: pigpio works reliably
        recommended = "pigpio"
        pigpio_works = True

    return {
        "model": get_device_model(),
        "is_pi5": is_pi5,
        "is_bookworm": is_bookworm,
        "is_trixie": is_trixie,
        "os_codename": codename,
        "recommended_lib": recommended,
        "pigpio_compatible": pigpio_works
    }

def get_memory_info():
    try:
        with open("/proc/meminfo", "r") as f:
            meminfo = {}
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1])
            total = meminfo.get("MemTotal", 0)
            free = meminfo.get("MemFree", 0) + meminfo.get("Buffers", 0) + meminfo.get("Cached", 0)
            used = total - free
            return {"total_mb": round(total/1024), "used_mb": round(used/1024), "free_mb": round(free/1024), "percent": round((used/total)*100, 1) if total else 0}
    except Exception as e:
        return {"error": str(e)}

def get_cpu_info():
    try:
        with open("/proc/stat", "r") as f:
            line = f.readline()
        vals1 = [int(x) for x in line.split()[1:5]]
        time.sleep(0.1)
        with open("/proc/stat", "r") as f:
            line = f.readline()
        vals2 = [int(x) for x in line.split()[1:5]]
        diff = [vals2[i] - vals1[i] for i in range(4)]
        total = sum(diff)
        idle = diff[3]
        percent = round(((total - idle) / total) * 100, 1) if total else 0

        temp = None
        try:
            with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
                temp = round(int(f.read().strip()) / 1000, 1)
        except:
            pass
        return {"percent": percent, "cores": os.cpu_count() or 1, "temperature": temp}
    except Exception as e:
        return {"error": str(e)}

def get_disk_info():
    try:
        st = os.statvfs("/")
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        used = total - free
        return {"total_gb": round(total/(1024**3), 1), "used_gb": round(used/(1024**3), 1), "free_gb": round(free/(1024**3), 1), "percent": round((used/total)*100, 1) if total else 0}
    except Exception as e:
        return {"error": str(e)}

def get_uptime():
    try:
        with open("/proc/uptime", "r") as f:
            secs = float(f.read().split()[0])
        d, h, m = int(secs//86400), int((secs%86400)//3600), int((secs%3600)//60)
        return {"seconds": int(secs), "formatted": f"{d}d {h}h {m}m"}
    except Exception as e:
        return {"error": str(e)}

def get_button_presses(limit=60):
    """Últimos apertos de botão, lidos do journal do gravae-buttons.

    Serve pra tela de mapeamento do OPS mostrar os apertos ao vivo — o operador
    aperta a botoeira na quadra e vê qual GPIO respondeu, que é o jeito prático
    de descobrir o mapa certo antes de gravar.

    Lê do journalctl (e não do arquivo de contagem) porque as DUAS gerações de
    button-daemon.py imprimem `[PRESS]`, com formatos de linha diferentes:
      antigo: [PRESS] GPIO13 -> quadra01_camera01 (Quadra 1) HTTP 200
      novo:   [PRESS] 2026-08-07 18:16:18 - GPIO6 - quadra01_camera01 [1 monitors]
    Por isso o parse extrai só GPIO e monitor, tolerando o resto.
    """
    import re as _re
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        limit = 60

    try:
        out = subprocess.run(
            ['journalctl', '-u', 'gravae-buttons', '-n', str(limit * 4),
             '--no-pager', '-o', 'short-iso'],
            capture_output=True, text=True, timeout=10
        ).stdout
    except Exception as e:
        return {"presses": [], "error": str(e)}

    presses = []
    for line in out.splitlines():
        if '[PRESS]' not in line:
            continue
        gpio = _re.search(r'GPIO\s*(\d+)', line)
        # monitor = primeiro token com "_camera" (vale nos dois formatos)
        monitor = _re.search(r'([A-Za-z0-9_]*_camera\d+)', line)
        ts = _re.match(r'(\S+)', line)
        presses.append({
            "at": ts.group(1) if ts else None,
            "gpio": int(gpio.group(1)) if gpio else None,
            "monitor": monitor.group(1) if monitor else None,
            "raw": line.strip()[-160:],
        })

    return {"presses": presses[-limit:], "count": len(presses)}


def get_button_daemon_status():
    try:
        result = subprocess.run(['systemctl', 'is-active', 'gravae-buttons'], capture_output=True, text=True)
        return {"running": result.stdout.strip() == 'active', "service": "gravae-buttons"}
    except:
        return {"running": False}

def get_button_mapping():
    """Parse BTN_TRIGGERS from button-daemon.py to return GPIO->monitor mapping."""
    daemon_path = _get_button_daemon_path()
    if not os.path.exists(daemon_path):
        return None
    try:
        with open(daemon_path, 'r') as f:
            content = f.read()
        # Extract BTN_TRIGGERS dict using regex
        import re
        match = re.search(r'BTN_TRIGGERS\s*=\s*\{(.+?)\n\}', content, re.DOTALL)
        if not match:
            return None
        triggers_block = match.group(1)
        mapping = []

        # --- Formato ATUAL (gerado pelo OPS): gpio: [('url', 'monitor'), ...] ---
        # A lista permite mais de um monitor por GPIO.
        gpio_pattern = re.findall(r'(\d+)\s*:\s*\[(.*?)\]', triggers_block, re.DOTALL)
        for gpio_str, urls_block in gpio_pattern:
            gpio = int(gpio_str)
            # Extract monitor IDs from URLs: /motion/GROUP_KEY/MONITOR_ID?
            monitors = re.findall(r'/motion/[^/]+/([^?]+)\?', urls_block)
            # Extract labels
            labels = re.findall(r"',\s*'([^']+)'\)", urls_block)
            label = labels[0] if labels else (monitors[0] if monitors else f'GPIO{gpio}')
            mapping.append({
                "gpio": gpio,
                "label": label,
                "monitors": monitors,
            })

        # --- Formato LEGADO: gpio: ("monitor_id", "Rótulo") ---
        # Instalações antigas guardam a tupla direta, sem lista e sem URL (a URL
        # é montada em runtime por trigger_url()). O regex de lista acima não
        # casa com isso e o mapa voltava VAZIO — a tela do OPS mostrava
        # "daemon rodando / 0 GPIOs", sem explicar nada.
        if not mapping:
            legacy = re.findall(
                r'(\d+)\s*:\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]*)[\'"]\s*\)',
                triggers_block,
            )
            for gpio_str, monitor_id, label in legacy:
                mapping.append({
                    "gpio": int(gpio_str),
                    "label": label or monitor_id,
                    "monitors": [monitor_id],
                })

        # Bloco existe mas nada foi extraído = formato desconhecido, NÃO "sem
        # botões". Devolver None deixa o OPS dizer "não consegui parsear" em vez
        # de afirmar que a arena tem zero GPIO configurado.
        if not mapping and triggers_block.strip():
            log.warning("BTN_TRIGGERS encontrado mas nenhum GPIO reconhecido (formato novo?)")
            return None

        return mapping
    except Exception as e:
        log.error(f"Failed to parse button mapping: {e}")
        return None

def get_full_system_info():
    return {
        "timestamp": datetime.now().isoformat(),
        "deviceId": CONFIG.get("deviceId") or get_device_serial(),
        "deviceSerial": get_device_serial(),
        "deviceModel": get_device_model(),
        "localIp": get_local_ip(),
        "gateway": get_gateway(),
        "hostname": get_hostname(),
        "os": get_os_info(),
        "gpio": get_gpio_info(),
        "uptime": get_uptime(),
        "memory": get_memory_info(),
        "cpu": get_cpu_info(),
        "disk": get_disk_info(),
        "buttonDaemon": get_button_daemon_status(),
        "version": VERSION
    }

# === Network Management ===
def get_network_manager_type():
    """Detect which network manager is being used.
    - Bullseye: dhcpcd
    - Bookworm/Trixie: NetworkManager
    """
    os_info = get_os_info()
    codename = os_info.get('version_codename', '').lower()

    # Check if NetworkManager is active (Bookworm/Trixie default)
    try:
        result = subprocess.run(['systemctl', 'is-active', 'NetworkManager'],
                                capture_output=True, text=True, timeout=5)
        if result.stdout.strip() == 'active':
            return {'type': 'networkmanager', 'codename': codename, 'service': 'NetworkManager'}
    except:
        pass

    # Check if dhcpcd is active (Bullseye default)
    try:
        result = subprocess.run(['systemctl', 'is-active', 'dhcpcd'],
                                capture_output=True, text=True, timeout=5)
        if result.stdout.strip() == 'active':
            return {'type': 'dhcpcd', 'codename': codename, 'service': 'dhcpcd'}
    except:
        pass

    # Fallback: guess based on codename
    if codename in ['bookworm', 'trixie']:
        return {'type': 'networkmanager', 'codename': codename, 'service': 'NetworkManager'}
    return {'type': 'dhcpcd', 'codename': codename, 'service': 'dhcpcd'}

def networkmanager_ipv4_method(interface):
    """Read the active profile without creating or changing a connection."""
    try:
        result = subprocess.run(['nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', interface],
                                capture_output=True, text=True, timeout=5)
        uuid = result.stdout.strip()
        if result.returncode or not re.fullmatch(r'[0-9a-fA-F-]{36}', uuid):
            return None
        result = subprocess.run(['nmcli', '-g', 'ipv4.method', 'connection', 'show', 'uuid', uuid],
                                capture_output=True, text=True, timeout=5)
        method = result.stdout.strip()
        return method if result.returncode == 0 and method in ('auto', 'manual', 'disabled', 'link-local', 'shared') else None
    except (OSError, subprocess.TimeoutExpired):
        return None

def get_network_interfaces():
    """Get all network interfaces with their configuration."""
    interfaces = []

    try:
        # Get all interfaces
        result = subprocess.run(['ip', '-j', 'addr'], capture_output=True, text=True, timeout=10)
        ip_data = json.loads(result.stdout) if result.stdout else []

        for iface in ip_data:
            ifname = iface.get('ifname', '')
            if ifname == 'lo':  # Skip loopback
                continue

            info = {
                'name': ifname,
                'mac': iface.get('address', ''),
                'state': iface.get('operstate', 'unknown'),
                'addresses': [],
                'is_dhcp': False
            }

            # Get IPv4 addresses
            for addr_info in iface.get('addr_info', []):
                if addr_info.get('family') == 'inet':
                    info['addresses'].append({
                        'ip': addr_info.get('local', ''),
                        'prefix': addr_info.get('prefixlen', 24),
                        'label': addr_info.get('label', ifname)
                    })

            interfaces.append(info)

        # Get default gateway
        gateway_result = subprocess.run(['ip', '-j', 'route', 'show', 'default'],
                                         capture_output=True, text=True, timeout=5)
        gateway_data = json.loads(gateway_result.stdout) if gateway_result.stdout else []

        default_gateway = None
        default_dev = None
        if gateway_data:
            default_gateway = gateway_data[0].get('gateway')
            default_dev = gateway_data[0].get('dev')

        # Get DNS servers
        dns_servers = []
        try:
            with open('/etc/resolv.conf', 'r') as f:
                for line in f:
                    if line.startswith('nameserver'):
                        dns_servers.append(line.split()[1])
        except:
            pass

        # Check DHCP status for interfaces
        net_manager = get_network_manager_type()

        if net_manager['type'] == 'networkmanager':
            # IP4.METHOD is not a device field; read the active profile instead.
            for iface in interfaces:
                method = networkmanager_ipv4_method(iface['name'])
                iface['ipv4_method'] = method
                iface['is_dhcp'] = method == 'auto' if method is not None else None
        else:
            # Check dhcpcd.conf for static config
            try:
                with open('/etc/dhcpcd.conf', 'r') as f:
                    content = f.read()
                    for iface in interfaces:
                        if f'interface {iface["name"]}' in content and 'static ip_address' in content:
                            iface['is_dhcp'] = False
                        else:
                            iface['is_dhcp'] = True
            except:
                pass

        return {
            'interfaces': interfaces,
            'default_gateway': default_gateway,
            'default_device': default_dev,
            'dns_servers': dns_servers,
            'network_manager': net_manager
        }
    except Exception as e:
        return {'error': str(e), 'interfaces': [], 'network_manager': get_network_manager_type()}

def _get_nm_connection_name(interface):
    """Get the NetworkManager connection name for an interface.
    nmcli connection modify requires the connection name, NOT the interface name.
    E.g., interface 'eth0' might have connection name 'Wired connection 1'.

    On Trixie/Bookworm, connection names vary: 'Wired connection 1', 'preconfigured', etc.
    Uses rsplit to handle connection names containing colons.
    """
    # Step 1: Search active connections
    try:
        result = subprocess.run(
            ['nmcli', '-t', '-f', 'NAME,DEVICE', 'connection', 'show', '--active'],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split('\n'):
            if ':' in line:
                name, dev = line.rsplit(':', 1)
                if dev.strip() == interface:
                    log.info(f"[network] Found active connection '{name.strip()}' for interface '{interface}'")
                    return name.strip()
    except Exception as e:
        log.debug(f"[network] Failed to list active connections: {e}")

    # Step 2: Search ALL connections (including inactive)
    try:
        result = subprocess.run(
            ['nmcli', '-t', '-f', 'NAME,DEVICE', 'connection', 'show'],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split('\n'):
            if ':' in line:
                name, dev = line.rsplit(':', 1)
                if dev.strip() == interface:
                    log.info(f"[network] Found inactive connection '{name.strip()}' for interface '{interface}'")
                    return name.strip()
    except Exception as e:
        log.debug(f"[network] Failed to list all connections: {e}")

    # Step 3: No profile exists — create one
    try:
        conn_name = f"static-{interface}"
        log.info(f"[network] No connection profile found for '{interface}', creating '{conn_name}'")
        result = subprocess.run(
            ['sudo', 'nmcli', 'connection', 'add', 'type', 'ethernet',
             'con-name', conn_name, 'ifname', interface],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            log.info(f"[network] Created connection profile '{conn_name}' for '{interface}'")
            return conn_name
        else:
            log.warning(f"[network] Failed to create connection profile: {result.stderr}")
    except Exception as e:
        log.warning(f"[network] Failed to create connection profile: {e}")

    # Final fallback: try interface name directly
    log.warning(f"[network] Using interface name '{interface}' as connection name (last resort)")
    return interface


def check_ip_conflict(interface, ip):
    """Check if an IP address is already in use on the network.
    Uses arping (DAD mode) if available, falls back to ping.

    Returns: {available: bool, method: str, details: str}
    """
    # Try arping first (more reliable — uses ARP, works even if ICMP is blocked)
    try:
        result = subprocess.run(
            ['which', 'arping'], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            # DAD mode (-D): exit 0 = IP free, exit 1 = IP in use
            result = subprocess.run(
                ['sudo', 'arping', '-D', '-c', '2', '-w', '3', '-I', interface, ip],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                return {
                    'available': True,
                    'method': 'arping',
                    'details': f'IP {ip} is available (no ARP response on {interface})'
                }
            else:
                return {
                    'available': False,
                    'method': 'arping',
                    'details': f'IP {ip} is already in use (ARP response received on {interface})'
                }
    except Exception as e:
        log.debug(f"[network] arping failed: {e}")

    # Fallback: use ping (less reliable — host may block ICMP)
    try:
        result = subprocess.run(
            ['ping', '-c', '2', '-W', '2', ip],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return {
                'available': False,
                'method': 'ping',
                'details': f'IP {ip} responded to ping (likely in use)'
            }
        else:
            return {
                'available': True,
                'method': 'ping',
                'details': f'IP {ip} did not respond to ping (likely available, but host may block ICMP)'
            }
    except Exception as e:
        return {
            'available': True,
            'method': 'none',
            'details': f'Could not check IP availability: {e}'
        }


def configure_network_static(interface, ip, prefix, gateway, dns=None):
    """Configure static IP on an interface.
    Works with both NetworkManager (Bookworm+) and dhcpcd (Bullseye).
    """
    net_manager = get_network_manager_type()

    try:
        if net_manager['type'] == 'networkmanager':
            # Find the actual connection name for this interface
            conn_name = _get_nm_connection_name(interface)
            print(f"[network] Interface '{interface}' -> connection '{conn_name}'")

            # Use nmcli for NetworkManager
            commands = [
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.method', 'manual'],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.addresses', f'{ip}/{prefix}'],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.gateway', gateway],
            ]

            if dns:
                dns_str = ','.join(dns) if isinstance(dns, list) else dns
                commands.append(['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.dns', dns_str])

            for cmd in commands:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if result.returncode != 0:
                    return {'success': False, 'error': f'nmcli error: {result.stderr}'}

            # Apply changes — use connection name, not interface name
            subprocess.run(['sudo', 'nmcli', 'connection', 'down', conn_name],
                          capture_output=True, text=True, timeout=10)
            subprocess.run(['sudo', 'nmcli', 'connection', 'up', conn_name],
                          capture_output=True, text=True, timeout=10)

            return {'success': True, 'method': 'networkmanager', 'message': f'Static IP configured (connection: {conn_name})'}

        else:
            # Use dhcpcd.conf for older systems (Bullseye)
            config_path = '/etc/dhcpcd.conf'

            # Read current config
            try:
                with open(config_path, 'r') as f:
                    lines = f.readlines()
            except:
                lines = []

            # Remove existing config for this interface
            new_lines = []
            skip_until_next_interface = False
            for line in lines:
                if line.strip().startswith('interface '):
                    skip_until_next_interface = interface in line
                    if not skip_until_next_interface:
                        new_lines.append(line)
                elif skip_until_next_interface and line.strip().startswith('interface '):
                    skip_until_next_interface = False
                    new_lines.append(line)
                elif not skip_until_next_interface:
                    new_lines.append(line)

            # Add new static config
            new_lines.append(f'\ninterface {interface}\n')
            new_lines.append(f'static ip_address={ip}/{prefix}\n')
            new_lines.append(f'static routers={gateway}\n')
            if dns:
                dns_str = ' '.join(dns) if isinstance(dns, list) else dns
                new_lines.append(f'static domain_name_servers={dns_str}\n')

            # Write config
            with open('/tmp/dhcpcd.conf.new', 'w') as f:
                f.writelines(new_lines)

            subprocess.run(['sudo', 'mv', '/tmp/dhcpcd.conf.new', config_path], check=True, timeout=5)
            subprocess.run(['sudo', 'systemctl', 'restart', 'dhcpcd'], capture_output=True, timeout=30)

            return {'success': True, 'method': 'dhcpcd', 'message': 'Static IP configured, dhcpcd restarted'}

    except Exception as e:
        return {'success': False, 'error': str(e)}

def configure_network_dhcp(interface):
    """Configure interface to use DHCP."""
    net_manager = get_network_manager_type()

    try:
        if net_manager['type'] == 'networkmanager':
            # Find the actual connection name for this interface
            conn_name = _get_nm_connection_name(interface)
            print(f"[network] DHCP: Interface '{interface}' -> connection '{conn_name}'")

            # Use nmcli for NetworkManager
            commands = [
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.method', 'auto'],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.addresses', ''],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.gateway', ''],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.dns', ''],
            ]

            for cmd in commands:
                subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            # Apply changes — use connection name
            subprocess.run(['sudo', 'nmcli', 'connection', 'down', conn_name],
                          capture_output=True, text=True, timeout=10)
            subprocess.run(['sudo', 'nmcli', 'connection', 'up', conn_name],
                          capture_output=True, text=True, timeout=10)

            return {'success': True, 'method': 'networkmanager', 'message': 'DHCP enabled'}

        else:
            # Remove static config from dhcpcd.conf
            config_path = '/etc/dhcpcd.conf'

            try:
                with open(config_path, 'r') as f:
                    lines = f.readlines()
            except:
                return {'success': True, 'method': 'dhcpcd', 'message': 'No config to remove'}

            # Remove config for this interface
            new_lines = []
            skip_until_next_interface = False
            for line in lines:
                if line.strip().startswith('interface '):
                    skip_until_next_interface = interface in line
                    if not skip_until_next_interface:
                        new_lines.append(line)
                elif skip_until_next_interface and line.strip().startswith('interface '):
                    skip_until_next_interface = False
                    new_lines.append(line)
                elif not skip_until_next_interface:
                    new_lines.append(line)

            with open('/tmp/dhcpcd.conf.new', 'w') as f:
                f.writelines(new_lines)

            subprocess.run(['sudo', 'mv', '/tmp/dhcpcd.conf.new', config_path], check=True, timeout=5)
            subprocess.run(['sudo', 'systemctl', 'restart', 'dhcpcd'], capture_output=True, timeout=30)

            return {'success': True, 'method': 'dhcpcd', 'message': 'DHCP enabled, dhcpcd restarted'}

    except Exception as e:
        return {'success': False, 'error': str(e)}

def add_network_alias(interface, ip, prefix, label=None):
    """Add an IP alias to an interface (like eth0:1).
    This adds a secondary IP address to access another subnet.
    Example: sudo ip addr add 192.168.0.1/24 dev eth0 label eth0:1
    """
    try:
        # Determine label
        if not label:
            # Find next available label (eth0:1, eth0:2, etc.)
            result = subprocess.run(['ip', '-j', 'addr', 'show', interface],
                                   capture_output=True, text=True, timeout=5)
            addr_data = json.loads(result.stdout) if result.stdout else []

            existing_labels = []
            for iface in addr_data:
                for addr in iface.get('addr_info', []):
                    if addr.get('label'):
                        existing_labels.append(addr['label'])

            # Find next available number
            num = 1
            while f'{interface}:{num}' in existing_labels:
                num += 1
            label = f'{interface}:{num}'

        # Add the IP alias
        cmd = ['sudo', 'ip', 'addr', 'add', f'{ip}/{prefix}', 'dev', interface, 'label', label]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            if 'RTNETLINK answers: File exists' in result.stderr:
                return {'success': False, 'error': 'This IP address is already configured'}
            return {'success': False, 'error': result.stderr}

        # Make it persistent based on network manager type
        net_manager = get_network_manager_type()
        persistent_note = ""

        if net_manager['type'] == 'networkmanager':
            # For NetworkManager, we could add a secondary IP, but manual ip addr is simpler
            persistent_note = "Note: This alias is temporary. To make it permanent, add it via nmcli or /etc/network/interfaces.d/"
        else:
            # For dhcpcd, add to config
            config_path = '/etc/dhcpcd.conf'
            try:
                with open(config_path, 'a') as f:
                    f.write(f'\n# IP alias for {label}\n')
                    f.write(f'interface {interface}\n')
                    f.write(f'static ip_address={ip}/{prefix}\n')
                persistent_note = "Alias added to dhcpcd.conf for persistence"
            except:
                persistent_note = "Note: Could not make alias persistent in dhcpcd.conf"

        return {
            'success': True,
            'label': label,
            'ip': ip,
            'prefix': prefix,
            'message': f'IP alias {label} added with address {ip}/{prefix}',
            'persistent_note': persistent_note
        }

    except Exception as e:
        return {'success': False, 'error': str(e)}

def remove_network_alias(interface, ip, prefix):
    """Remove an IP alias from an interface."""
    try:
        cmd = ['sudo', 'ip', 'addr', 'del', f'{ip}/{prefix}', 'dev', interface]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            return {'success': False, 'error': result.stderr}

        return {'success': True, 'message': f'IP alias {ip}/{prefix} removed from {interface}'}

    except Exception as e:
        return {'success': False, 'error': str(e)}

# === Terminal Management ===
class TerminalSession:
    def __init__(self, session_id):
        self.session_id = session_id
        self.master_fd = None
        self.slave_fd = None
        self.pid = None
        self.output_buffer = []
        self.created_at = time.time()
        self.last_activity = time.time()
        self.lock = threading.Lock()
        self.running = False

    def start(self):
        self.pid, self.master_fd = pty.fork()
        if self.pid == 0:
            os.environ['TERM'] = 'xterm-256color'
            os.environ['HOME'] = os.path.expanduser('~')
            shell = os.environ.get('SHELL', '/bin/bash')
            os.execvp(shell, [shell])
        else:
            self.running = True
            flags = fcntl.fcntl(self.master_fd, fcntl.F_GETFL)
            fcntl.fcntl(self.master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            self.reader_thread = threading.Thread(target=self._read_output, daemon=True)
            self.reader_thread.start()

    def _read_output(self):
        while self.running:
            try:
                if self.pid:
                    try:
                        pid, status = os.waitpid(self.pid, os.WNOHANG)
                        if pid != 0:
                            print(f"[Terminal] Shell exited with status {status}")
                            self.running = False
                            break
                    except ChildProcessError:
                        self.running = False
                        break

                r, _, _ = select.select([self.master_fd], [], [], 0.1)
                if r:
                    data = os.read(self.master_fd, 4096)
                    if data:
                        with self.lock:
                            self.output_buffer.append(data.decode('utf-8', errors='replace'))
                            self.last_activity = time.time()
                            if len(self.output_buffer) > 100:
                                self.output_buffer = self.output_buffer[-50:]
                    else:
                        print("[Terminal] EOF, shell closed")
                        self.running = False
                        break
            except OSError as e:
                print(f"[Terminal] OSError: {e}")
                self.running = False
                break
            except Exception as e:
                print(f"[Terminal] Error: {e}")
                self.running = False
                break

    def write(self, data):
        if self.master_fd and self.running:
            try:
                os.write(self.master_fd, data.encode('utf-8'))
                self.last_activity = time.time()
                return True
            except:
                pass
        return False

    def resize(self, cols, rows):
        if self.master_fd and self.running:
            try:
                winsize = struct.pack('HHHH', rows, cols, 0, 0)
                fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)
                self.last_activity = time.time()
                return True
            except:
                pass
        return False

    def get_output(self):
        with self.lock:
            output = ''.join(self.output_buffer)
            self.output_buffer = []
            self.last_activity = time.time()
            return output

    def close(self):
        self.running = False
        if self.master_fd:
            try:
                os.close(self.master_fd)
            except:
                pass
        if self.pid:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except:
                pass

def create_terminal_session():
    session_id = f"term_{uuid.uuid4().hex[:8]}"
    session = TerminalSession(session_id)
    session.start()
    terminal_sessions[session_id] = session
    return session_id

def get_terminal_session(session_id):
    session = terminal_sessions.get(session_id)
    if session and time.time() - session.last_activity > SESSION_TIMEOUT:
        session.close()
        del terminal_sessions[session_id]
        return None
    return session

def close_terminal_session(session_id):
    session = terminal_sessions.get(session_id)
    if session:
        session.close()
        del terminal_sessions[session_id]
        return True
    return False

def cleanup_old_sessions():
    now = time.time()
    to_delete = []
    for sid, session in terminal_sessions.items():
        if now - session.last_activity > SESSION_TIMEOUT:
            to_delete.append(sid)
    for sid in to_delete:
        close_terminal_session(sid)

# === Update Management ===
update_status = {"status": "idle", "progress": 0, "message": "", "error": None}

def get_current_version():
    return VERSION

def check_for_updates():
    current = VERSION
    return {"currentVersion": current, "latestVersion": current, "updateAvailable": False}

UPDATE_FLAG_FILE = "/tmp/gravae-update-timestamp"
BACKUP_SUFFIX = ".pre-update"

def _backup_before_update():
    """Backup current agent files before updating. Returns True if backup succeeded."""
    files_to_backup = ["gravae_agent.py", "phoenix_daemon.py"]
    backed_up = []
    for filename in files_to_backup:
        src = os.path.join(AGENT_PATH, filename)
        dst = src + BACKUP_SUFFIX
        if os.path.exists(src):
            try:
                subprocess.run(['sudo', 'cp', src, dst], check=True)
                backed_up.append(filename)
            except Exception as e:
                print(f"[SafeUpdate] Failed to backup {filename}: {e}")
    # Write update timestamp
    try:
        with open(UPDATE_FLAG_FILE, 'w') as f:
            f.write(str(int(time.time())))
        print(f"[SafeUpdate] Backed up {len(backed_up)} files: {backed_up}")
    except Exception as e:
        print(f"[SafeUpdate] Failed to write update flag: {e}")
    return len(backed_up) > 0

def _clear_update_backup():
    """Remove backup files and update flag - called when update is verified healthy."""
    for filename in ["gravae_agent.py", "phoenix_daemon.py"]:
        backup = os.path.join(AGENT_PATH, filename + BACKUP_SUFFIX)
        if os.path.exists(backup):
            try:
                os.unlink(backup)
            except:
                subprocess.run(['sudo', 'rm', '-f', backup], capture_output=True)
    try:
        if os.path.exists(UPDATE_FLAG_FILE):
            os.unlink(UPDATE_FLAG_FILE)
    except:
        pass
    print("[SafeUpdate] Update verified healthy - backups cleared")

def _restore_from_backup():
    """Restore agent files from backup. Called by recovery service."""
    restored = []
    for filename in ["gravae_agent.py", "phoenix_daemon.py"]:
        backup = os.path.join(AGENT_PATH, filename + BACKUP_SUFFIX)
        target = os.path.join(AGENT_PATH, filename)
        if os.path.exists(backup):
            try:
                subprocess.run(['sudo', 'cp', backup, target], check=True)
                subprocess.run(['sudo', 'rm', '-f', backup], check=True)
                restored.append(filename)
            except Exception as e:
                print(f"[SafeUpdate] Failed to restore {filename}: {e}")
    try:
        if os.path.exists(UPDATE_FLAG_FILE):
            os.unlink(UPDATE_FLAG_FILE)
    except:
        pass
    if restored:
        print(f"[SafeUpdate] ROLLED BACK {len(restored)} files: {restored}")
    return restored

def _install_recovery_service():
    """Install systemd recovery timer that auto-rollbacks failed updates."""
    recovery_script = f"""#!/bin/bash
# Gravae Agent Update Recovery
# Checks if agent is in crash loop after update and rolls back
AGENT_PATH="{AGENT_PATH}"
FLAG_FILE="{UPDATE_FLAG_FILE}"
LOG="/var/log/gravae-agent-recovery.log"

if systemctl is-active --quiet gravae-agent; then
    exit 0  # Agent is running fine
fi

if [ ! -f "$FLAG_FILE" ]; then
    exit 0  # No recent update, nothing to rollback
fi

UPDATE_TIME=$(cat "$FLAG_FILE" 2>/dev/null)
CURRENT_TIME=$(date +%s)
DIFF=$((CURRENT_TIME - UPDATE_TIME))

if [ $DIFF -lt 120 ]; then
    exit 0  # Less than 2 minutes since update, give it time
fi

# Agent is down + update flag exists + >2 min since update = rollback
RESTORED=0
for FILE in gravae_agent.py phoenix_daemon.py; do
    BACKUP="${{AGENT_PATH}}/${{FILE}}.pre-update"
    if [ -f "$BACKUP" ]; then
        cp "$BACKUP" "${{AGENT_PATH}}/${{FILE}}"
        rm -f "$BACKUP"
        RESTORED=$((RESTORED + 1))
        echo "$(date): Restored $FILE from backup" >> "$LOG"
    fi
done

rm -f "$FLAG_FILE"

if [ $RESTORED -gt 0 ]; then
    echo "$(date): ROLLBACK complete ($RESTORED files). Restarting agent..." >> "$LOG"
    systemctl restart gravae-agent
else
    echo "$(date): Agent down but no backups found" >> "$LOG"
fi
"""
    timer_content = """[Unit]
Description=Gravae Agent Update Recovery Timer

[Timer]
OnBootSec=120
OnUnitActiveSec=30

[Install]
WantedBy=timers.target
"""
    service_content = """[Unit]
Description=Gravae Agent Update Recovery

[Service]
Type=oneshot
ExecStart=/opt/gravae-agent/recovery.sh
"""
    try:
        # Write recovery script
        script_path = os.path.join(AGENT_PATH, 'recovery.sh')
        with open('/tmp/gravae-recovery.sh', 'w') as f:
            f.write(recovery_script)
        subprocess.run(['sudo', 'mv', '/tmp/gravae-recovery.sh', script_path], check=True)
        subprocess.run(['sudo', 'chmod', '+x', script_path], check=True)

        # Write timer
        with open('/tmp/gravae-agent-recovery.timer', 'w') as f:
            f.write(timer_content)
        subprocess.run(['sudo', 'mv', '/tmp/gravae-agent-recovery.timer',
                       '/etc/systemd/system/gravae-agent-recovery.timer'], check=True)

        # Write service
        with open('/tmp/gravae-agent-recovery.service', 'w') as f:
            f.write(service_content)
        subprocess.run(['sudo', 'mv', '/tmp/gravae-agent-recovery.service',
                       '/etc/systemd/system/gravae-agent-recovery.service'], check=True)

        # Enable and start timer
        subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
        subprocess.run(['sudo', 'systemctl', 'enable', 'gravae-agent-recovery.timer'], capture_output=True)
        subprocess.run(['sudo', 'systemctl', 'start', 'gravae-agent-recovery.timer'], capture_output=True)

        print("[SafeUpdate] Recovery timer installed and started")
    except Exception as e:
        print(f"[SafeUpdate] Failed to install recovery service: {e}")

def _startup_health_check():
    """Background thread: if we're running after an update, wait 60s then mark as healthy."""
    if not os.path.exists(UPDATE_FLAG_FILE):
        return
    print(f"[SafeUpdate] Post-update health check started (60s countdown)")
    time.sleep(60)
    # If we got here, the agent has been running for 60s = healthy
    _clear_update_backup()

def perform_update():
    """Perform update - tries git pull first, falls back to direct download from GitHub"""
    global update_status
    log.info("Starting agent update")
    try:
        # SAFE UPDATE: backup current files before doing anything
        update_status = {"status": "downloading", "progress": 5, "message": "Fazendo backup...", "error": None}
        _backup_before_update()

        update_status = {"status": "downloading", "progress": 10, "message": "Verificando repositorio...", "error": None}
        # Fix git "dubious ownership" error (git 2.35.2+)
        subprocess.run(['git', 'config', '--global', '--add', 'safe.directory', AGENT_PATH], capture_output=True, timeout=5)
        if os.path.exists(os.path.join(AGENT_PATH, '.git')):
            update_status = {"status": "downloading", "progress": 20, "message": "Git pull...", "error": None}
            subprocess.run(['git', 'reset', '--hard', 'HEAD'], cwd=AGENT_PATH, capture_output=True, timeout=10)
            subprocess.run(['git', 'clean', '-fd'], cwd=AGENT_PATH, capture_output=True, timeout=10)
            fetch_result = subprocess.run(['git', 'fetch', 'origin'], cwd=AGENT_PATH, capture_output=True, text=True, timeout=30)
            pull_result = subprocess.run(['git', 'pull', 'origin', 'main'], cwd=AGENT_PATH, capture_output=True, text=True, timeout=30)
            print(f"[Update] git fetch rc={fetch_result.returncode} git pull rc={pull_result.returncode}")
            print(f"[Update] pull stdout: {pull_result.stdout.strip()}")
            if pull_result.stderr.strip():
                print(f"[Update] pull stderr: {pull_result.stderr.strip()}")
            if pull_result.returncode == 0:
                return _restart_services()
            else:
                print(f"[Update] Git pull failed, falling back to direct download")
                update_status = {"status": "downloading", "progress": 25, "message": "Git falhou, baixando direto...", "error": None}
                return _perform_update_direct()
        else:
            return _perform_update_direct()
    except Exception as e:
        print(f"[Update] Error: {e}, falling back to direct download")
        try:
            return _perform_update_direct()
        except Exception as e2:
            update_status = {"status": "error", "progress": 0, "message": "Erro", "error": str(e2)}

def _validate_update_content(filename, content):
    """Validate Python without executing it; docstrings/BOM are valid headers."""
    import ast
    try:
        tree = compile(content, filename, 'exec', flags=ast.PyCF_ONLY_AST)
        if not any(isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef)) for node in tree.body):
            raise ValueError('No Python module definitions')
    except (SyntaxError, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid Python content for {filename}") from exc

def _perform_update_direct():
    """Download files directly from GitHub raw"""
    global update_status
    try:
        import tempfile

        files_to_update = [
            ("gravae_agent.py", f"{GITHUB_RAW_URL}/gravae_agent.py"),
            ("phoenix_daemon.py", f"{GITHUB_RAW_URL}/phoenix_daemon.py"),
            # Ponte do detector de bracos levantados. Precisa estar aqui: sem
            # isto, uma Pi que caia no fallback (git pull falho) fica com o
            # agente novo e o modulo velho/ausente.
            ("hands_up_module.py", f"{GITHUB_RAW_URL}/hands_up_module.py"),
            # CropMode (4.3.0+): so o codigo; instalar/ligar e decisao do OPS.
            ("crop_mode.py", f"{GITHUB_RAW_URL}/crop_mode.py"),
            # Qualidade da câmera (4.4.0+): OPS escolhe o perfil, agente aplica.
            ("camera_quality.py", f"{GITHUB_RAW_URL}/camera_quality.py"),
        ]

        update_status = {"status": "downloading", "progress": 20, "message": "Baixando do GitHub...", "error": None}

        for i, (filename, url) in enumerate(files_to_update):
            progress = 20 + (i + 1) * 25
            update_status = {"status": "downloading", "progress": progress, "message": f"Baixando {filename}...", "error": None}

            try:
                target_path = os.path.join(AGENT_PATH, filename)

                req = urllib.request.Request(url)
                req.add_header('User-Agent', 'Gravae-Agent-Updater')
                response = urllib.request.urlopen(req, timeout=30)
                content = response.read()

                _validate_update_content(filename, content)

                with tempfile.NamedTemporaryFile(mode='wb', suffix=f'_{filename}', delete=False) as f:
                    temp_path = f.name
                    f.write(content)

                subprocess.run(['sudo', 'cp', temp_path, target_path], check=True)
                subprocess.run(['sudo', 'chmod', '+x', target_path], check=True)

                try:
                    os.unlink(temp_path)
                except:
                    pass

                print(f"[Update] Downloaded and installed {filename}")

            except Exception as e:
                update_status = {"status": "error", "progress": 0, "message": f"Falha ao baixar {filename}", "error": str(e)}
                return

        return _restart_services()

    except Exception as e:
        update_status = {"status": "error", "progress": 0, "message": "Erro no download", "error": str(e)}

# Modulos DIRECT deployados junto do agent. Espelham exatamente a lista copiada
# pelo direct_installer.install(); mante-los em sync com a fonte do agent evita o
# Pi ficar com agent novo e modulos velhos (ex.: agent 4.0.12 mas device-client
# 4.0.6 sem o User-Agent -> Cloudflare 1010 no config sync/upload).
DIRECT_MODULE_TARGETS = (
    ('/opt/gravae-device-client', (
        'device_gateway_client.py', 'device_readiness.py', 'device_event_outbox.py',
        'direct_publisher.py', 'arena_config_sync.py', 'media_mode.py', 'VERSION',
        'direct_installer.py',
    )),
    ('/opt/gravae-direct-queue', (
        'direct_upload_queue.py', 'adaptive_upload.py', 'video_completion_webhook.py',
        'confirmed_video_cleanup.py', 'media_mode.py',
    )),
)


def _sync_direct_modules():
    """Re-deploya os modulos DIRECT a partir da fonte do agent (AGENT_PATH) e
    reinicia os servicos DIRECT so quando algum arquivo mudou.

    O update do agent (git pull) atualiza apenas /opt/gravae-agent; os modulos em
    /opt/gravae-device-client e /opt/gravae-direct-queue so eram copiados no
    install() do enrollment. Sem este sync, um agent atualizado convive com modulos
    velhos (a causa do Cloudflare 1010 na Leal Butanta: agent 4.0.11, modulos 4.0.6).
    Idempotente (compara conteudo) e no-op em arena nao-DIRECT (pasta ausente)."""
    try:
        if not os.path.isdir(DIRECT_MODULE_TARGETS[0][0]):
            return  # arena nao-DIRECT: nada a fazer
        import tempfile
        changed = False
        for folder, names in DIRECT_MODULE_TARGETS:
            if not os.path.isdir(folder):
                continue
            for name in names:
                source = os.path.join(AGENT_PATH, name)
                if not os.path.exists(source):
                    continue
                with open(source, 'rb') as fh:
                    content = fh.read()
                target = os.path.join(folder, name)
                try:
                    with open(target, 'rb') as fh:
                        if fh.read() == content:
                            continue  # ja identico
                except OSError:
                    pass  # target ausente/ilegivel -> (re)escreve
                with tempfile.NamedTemporaryFile(mode='wb', suffix='_' + name, delete=False) as tf:
                    temp_path = tf.name
                    tf.write(content)
                subprocess.run(['sudo', 'cp', temp_path, target], check=True)
                subprocess.run(['sudo', 'chmod', '600', target], capture_output=True)
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
                changed = True
        if changed:
            log.info("DIRECT modules re-synced from agent source; restarting DIRECT services")
            for svc in ('gravae-device-client', 'gravae-direct-queue'):
                subprocess.run(['sudo', 'systemctl', 'restart', svc], capture_output=True)
    except Exception as e:
        log.warning("DIRECT module sync failed (non-fatal)", extra={"error": str(e)})


def _restart_services():
    """Restart phoenix first, then agent (agent restart kills this process)"""
    global update_status

    # DIRECT modules ride the same update as the agent (senao ficam na versao velha
    # do ultimo enrollment). Idempotente e no-op em arena nao-DIRECT.
    update_status = {"status": "installing", "progress": 52, "message": "Sincronizando modulos DIRECT...", "error": None}
    _sync_direct_modules()

    # Install recovery service BEFORE restarting (safety net for crash loops)
    update_status = {"status": "installing", "progress": 55, "message": "Instalando recovery service...", "error": None}
    _install_recovery_service()

    # Fix dangerous settings before restarting anything
    update_status = {"status": "installing", "progress": 58, "message": "Corrigindo configuracoes perigosas...", "error": None}
    _fix_dangerous_settings()

    # Restart Phoenix FIRST (before agent, because agent restart kills this process)
    update_status = {"status": "installing", "progress": 60, "message": "Configurando Phoenix service...", "error": None}
    _ensure_phoenix_service()
    subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
    subprocess.run(['sudo', 'systemctl', 'enable', 'gravae-phoenix'], capture_output=True)
    subprocess.run(['sudo', 'systemctl', 'restart', 'gravae-phoenix'], capture_output=True)

    # Restart Agent LAST (this kills our process, so it must be the final step)
    update_status = {"status": "installing", "progress": 90, "message": "Reiniciando Agent...", "error": None}
    _ensure_agent_service()
    subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
    subprocess.run(['sudo', 'systemctl', 'enable', 'gravae-agent'], capture_output=True)
    subprocess.run(['sudo', 'systemctl', 'restart', 'gravae-agent'], capture_output=True)

    update_status = {"status": "completed", "progress": 100, "message": "Concluido!", "error": None}

def _ensure_agent_service():
    """Create agent systemd service if it doesn't exist"""
    service_path = '/etc/systemd/system/gravae-agent.service'
    if os.path.exists(service_path):
        return

    service_content = """[Unit]
Description=Gravae Arena Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/gravae-agent
ExecStart=/usr/bin/python3 /opt/gravae-agent/gravae_agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""
    try:
        with open('/tmp/gravae-agent.service', 'w') as f:
            f.write(service_content)
        subprocess.run(['sudo', 'mv', '/tmp/gravae-agent.service', service_path], check=True)
        print("[Update] Created gravae-agent.service")
    except Exception as e:
        print(f"[Update] Failed to create agent service: {e}")

def _ensure_phoenix_service():
    """Create/update phoenix systemd service (Type=simple, no hardware watchdog)"""
    service_path = '/etc/systemd/system/gravae-phoenix.service'

    service_content = """[Unit]
Description=Gravae Phoenix Daemon
After=network.target gravae-agent.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/gravae-agent
ExecStart=/usr/bin/python3 /opt/gravae-agent/phoenix_daemon.py
Restart=always
RestartSec=10
MemoryMax=80M
StartLimitBurst=5
StartLimitIntervalSec=600
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
"""
    needs_update = True
    if os.path.exists(service_path):
        try:
            with open(service_path, 'r') as f:
                existing = f.read()
            # Force update if dangerous Type=notify or WatchdogSec are present
            if 'Type=notify' in existing or 'WatchdogSec' in existing:
                needs_update = True
            elif 'Type=simple' in existing and 'RestartSec=10' in existing:
                needs_update = False
        except:
            pass

    if not needs_update:
        return

    try:
        with open('/tmp/gravae-phoenix.service', 'w') as f:
            f.write(service_content)
        subprocess.run(['sudo', 'mv', '/tmp/gravae-phoenix.service', service_path], check=True)
        subprocess.run(['sudo', 'systemctl', 'daemon-reload'], check=True)
        print("[Update] Updated gravae-phoenix.service (Type=simple, no watchdog)")
    except Exception as e:
        print(f"[Update] Failed to update phoenix service: {e}")

def restart_agent():
    try:
        subprocess.Popen(['systemctl', 'restart', 'gravae-agent'], start_new_session=True)
        return True
    except:
        return False

# === Shinobi Setup ===
def get_shinobi_super_key():
    for path in ['/home/Shinobi/super.json', '/opt/shinobi/super.json']:
        try:
            with open(path, 'r') as f:
                data = json.load(f)
                if data:
                    if isinstance(data, list) and len(data) > 0:
                        tokens = data[0].get('tokens', [])
                        if tokens:
                            return tokens[0]
                    elif isinstance(data, dict):
                        return list(data.keys())[0]
        except Exception as e:
            print(f"Error reading super.json from {path}: {e}")
            continue
    return None

def get_shinobi_config():
    """Get full Shinobi config from conf.json"""
    for path in ['/home/Shinobi/conf.json', '/opt/shinobi/conf.json']:
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except:
            continue
    return None

def get_shinobi_db_config():
    """Get Shinobi database config from conf.json"""
    conf = get_shinobi_config()
    if conf:
        return conf.get('db', {})
    return None

def hash_shinobi_password(password):
    """Hash password using Shinobi's configured algorithm (md5, sha256, or sha512)"""
    import hashlib

    conf = get_shinobi_config()
    if not conf:
        return hashlib.md5(password.encode()).hexdigest()

    password_type = conf.get('passwordType', 'md5').lower()
    password_salt = conf.get('passwordSalt', '')

    print(f"[Shinobi] Using password hash type: {password_type}")

    if password_type == 'sha512':
        salted = password + password_salt
        return hashlib.sha512(salted.encode()).hexdigest()
    elif password_type == 'sha256':
        return hashlib.sha256(password.encode()).hexdigest()
    else:
        return hashlib.md5(password.encode()).hexdigest()

def create_api_key_in_db(group_key, user_id):
    """DEPRECATED: Create API key directly in Shinobi database.
    SQL-inserted keys don't work properly for motion/monitor endpoints.
    Use Shinobi API instead: POST /{session_token}/api/{group_key}/add
    Kept only for legacy/emergency use."""
    import string
    import random

    db_config = get_shinobi_db_config()
    if not db_config:
        return None

    api_key = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(30))

    try:
        # Include treatAsSub, permissionSet, monitorsRestricted, monitorPermissions
        # in the details JSON (not as separate columns - they may not exist in all versions)
        details = json.dumps({
            "treatAsSub": "0", "permissionSet": "", "monitorsRestricted": "0",
            "monitorPermissions": {},
            "auth_socket": "1", "create_api_keys": "1", "edit_user": "1",
            "edit_permissions": "1", "get_monitors": "1", "edit_monitors": "1",
            "control_monitors": "1", "monitor_create": "1", "monitor_edit": "1",
            "monitor_delete": "1", "get_logs": "1", "log_view": "1",
            "watch_stream": "1", "watch_snapshot": "1", "watch_videos": "1",
            "delete_videos": "1", "video_delete": "1", "view_events": "1",
            "edit_events": "1", "delete_events": "1", "event_delete": "1",
            "get_alarms": "1", "edit_alarms": "1"
        })

        # Only use columns that exist in all Shinobi versions: ke, uid, ip, code, details
        sql = f"INSERT INTO API (ke, uid, ip, code, details) VALUES ('{group_key}', '{user_id}', '0.0.0.0', '{api_key}', '{details}') ON DUPLICATE KEY UPDATE code='{api_key}', details='{details}';"

        env = dict(os.environ)
        env['MYSQL_PWD'] = db_config.get('password') or ''
        result = subprocess.run([
            'mysql',
            '-u', db_config.get('user', 'majesticflame'),
            '-h', db_config.get('host', 'localhost'),
            db_config.get('database', 'ccio'),
            '-e', sql
        ], env=env, capture_output=True, text=True, timeout=10)

        if result.returncode == 0:
            return api_key
        else:
            print(f"DB API key creation failed: {result.stderr[:200]}")
    except Exception as e:
        print(f"DB API key creation failed: {e}")

    return None

def get_shinobi_monitors():
    """Get all Shinobi monitors for the configured account."""
    api_key = CONFIG.get('shinobiApiKey')
    group_key = CONFIG.get('shinobiGroupKey')
    if not api_key or not group_key:
        return {"groupKey": group_key, "monitors": [], "error": "No Shinobi credentials"}
    try:
        url = f"http://127.0.0.1:8080/{api_key}/monitor/{group_key}"
        req = urllib.request.Request(url, headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        monitors = data if isinstance(data, list) else []
        return {"groupKey": group_key, "monitors": monitors}
    except Exception as e:
        return {"groupKey": group_key, "monitors": [], "error": str(e)}


def _cleanup_existing_coaching_account(email):
    """Remove existing coaching account from Shinobi DB if it exists.
    Uses direct MySQL (no Shinobi password needed).
    """
    db_config = get_shinobi_db_config()
    if not db_config:
        print(f"[Coaching Cleanup] Cannot read DB config, skipping cleanup")
        return

    mysql_cmd_base = [
        'mysql',
        '-u', db_config.get('user', 'majesticflame'),
        f"-p{db_config.get('password', '')}",
        '-h', db_config.get('host', 'localhost'),
        db_config.get('database', 'ccio'),
    ]

    # Find the group key for this email
    try:
        sql = f"SELECT ke FROM Users WHERE mail = '{email}' LIMIT 1;"
        result = subprocess.run(mysql_cmd_base + ['-N', '-e', sql],
                                capture_output=True, text=True, timeout=10)
        group_key = result.stdout.strip()
        if not group_key:
            print(f"[Coaching Cleanup] No existing account found for {email}")
            return
    except Exception as e:
        print(f"[Coaching Cleanup] Error looking up user: {e}")
        return

    print(f"[Coaching Cleanup] Found existing coaching account {email} (gk={group_key}), removing...")

    for table, where in [
        ('Monitors', f"ke = '{group_key}'"),
        ('API', f"ke = '{group_key}'"),
        ('Users', f"ke = '{group_key}' AND mail = '{email}'"),
    ]:
        try:
            sql = f"DELETE FROM {table} WHERE {where};"
            subprocess.run(mysql_cmd_base + ['-e', sql],
                           capture_output=True, text=True, timeout=10)
            print(f"[Coaching Cleanup] Deleted from {table}")
        except Exception as e:
            print(f"[Coaching Cleanup] Error deleting from {table}: {e}")

    print(f"[Coaching Cleanup] Cleanup complete for {email}")


def setup_coaching_shinobi(arena_name, password=None):
    """Create a separate Shinobi account for Coaching Review and clone all OPS monitors.

    Flow:
    1. Get OPS monitors from existing account
    2. Create new Shinobi account with "Coaching - {arenaName}" prefix
    3. Clone all OPS monitors to the new coaching account
    4. Return new credentials (apiKey, groupKey)
    """
    _coaching_password_override = password
    import string
    import random

    print(f"[Coaching Shinobi] Setting up coaching account for arena: {arena_name}")

    # Step 1: Get OPS monitors
    ops_api_key = CONFIG.get('shinobiApiKey')
    ops_group_key = CONFIG.get('shinobiGroupKey')
    if not ops_api_key or not ops_group_key:
        return {"success": False, "error": "OPS Shinobi credentials not configured"}

    try:
        url = f"http://127.0.0.1:8080/{ops_api_key}/monitor/{ops_group_key}"
        req = urllib.request.Request(url, headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            ops_monitors = json.loads(resp.read().decode())
        if not isinstance(ops_monitors, list):
            ops_monitors = []
    except Exception as e:
        return {"success": False, "error": f"Failed to list OPS monitors: {e}"}

    if not ops_monitors:
        return {"success": False, "error": "No monitors found in OPS Shinobi account"}

    print(f"[Coaching Shinobi] Found {len(ops_monitors)} OPS monitors to clone")

    # Step 2: Create coaching Shinobi account
    safe_name = arena_name.lower().replace(' ', '-')[:30]
    coaching_group_key = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(12))
    coaching_email = f"coaching-{safe_name}@gravae.local"
    coaching_password = _coaching_password_override or ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(16))

    result = setup_shinobi_account(coaching_group_key, coaching_email, coaching_password)
    if not result.get('success'):
        return {"success": False, "error": f"Failed to create coaching account: {result.get('error')}"}

    coaching_api_key = result['apiKey']
    coaching_gk = result['groupKey']
    print(f"[Coaching Shinobi] Coaching account created: gk={coaching_gk[:8]}..., api={coaching_api_key[:8]}...")

    # Step 3: Clone OPS monitors to coaching account via INSERT...SELECT
    # (configureMonitor API has permission issues, so we use direct MySQL copy)
    cloned = []
    failed = []

    db_config = get_shinobi_db_config()
    if not db_config:
        return {"success": False, "error": "Cannot read Shinobi DB config for monitor cloning"}

    # Use MYSQL_PWD env var to avoid all -p quoting issues
    mysql_env = dict(os.environ)
    mysql_env['MYSQL_PWD'] = db_config.get('password') or ''
    mysql_cmd_base = [
        'mysql',
        '-u', db_config.get('user', 'majesticflame'),
        '-h', db_config.get('host', 'localhost'),
        db_config.get('database', 'ccio'),
    ]

    def run_sql(sql, timeout=10):
        return subprocess.run(
            mysql_cmd_base + ['-N', '-e', sql],
            env=mysql_env, capture_output=True, text=True, timeout=timeout
        )

    try:
        # Test DB connection first
        test_result = run_sql("SELECT COUNT(*) FROM Monitors")
        print(f"[Coaching Shinobi] DB test: rc={test_result.returncode} out={test_result.stdout.strip()} err={test_result.stderr[:100]}")
        if test_result.returncode != 0:
            return {"success": False, "error": f"Cannot connect to Shinobi DB: {test_result.stderr[:200]}"}

        # Delete existing coaching monitors
        run_sql(f"DELETE FROM Monitors WHERE ke='{coaching_gk}'")

        # Clone monitors via INSERT...SELECT (preserves all fields including details JSON)
        # Note: shto/shfr columns may not exist in all Shinobi versions, so we exclude them
        clone_sql = (
            f"INSERT INTO Monitors (ke, mid, name, type, ext, protocol, host, path, port, fps, mode, width, height, details) "
            f"SELECT '{coaching_gk}', mid, CONCAT('Coaching - ', name), type, ext, protocol, host, path, port, fps, 'stop', width, height, details "
            f"FROM Monitors WHERE ke='{ops_group_key}'"
        )
        clone_result = run_sql(clone_sql, timeout=15)

        if clone_result.returncode != 0:
            full_err = clone_result.stderr
            # Extract actual MySQL error (skip the SQL echo lines)
            err_lines = [l for l in full_err.split('\n') if l.strip() and not l.startswith('-') and 'INSERT INTO' not in l and 'SELECT' not in l and 'CONCAT' not in l]
            err_msg = '; '.join(err_lines)[:500] if err_lines else full_err[-500:]
            print(f"[Coaching Shinobi] MySQL clone failed: {err_msg}")
            return {"success": False, "error": f"MySQL clone failed: {err_msg}"}

        # Verify cloned monitors
        verify_sql = f"SELECT mid, host, protocol FROM Monitors WHERE ke='{coaching_gk}';"
        verify_result = subprocess.run(
            mysql_cmd_base + ['-N', '-B', '-e', verify_sql],
            env=mysql_env, capture_output=True, text=True, timeout=10
        )

        for line in verify_result.stdout.strip().split('\n'):
            if not line.strip():
                continue
            parts = line.split('\t')
            mid = parts[0] if len(parts) > 0 else '?'
            host = parts[1] if len(parts) > 1 else '?'
            cloned.append({"mid": mid, "name": mid})
            print(f"[Coaching Shinobi] Cloned: {mid} host={host}")

    except Exception as e:
        print(f"[Coaching Shinobi] Clone failed: {e}")
        return {"success": False, "error": f"Clone failed: {e}"}

    print(f"[Coaching Shinobi] Clone results: {len(cloned)} cloned, {len(failed)} failed")

    return {
        "success": True,
        "coachingGroupKey": coaching_gk,
        "coachingApiKey": coaching_api_key,
        "coachingEmail": coaching_email,
        "coachingPassword": coaching_password,
        "clonedMonitors": cloned,
        "failedMonitors": failed,
        "totalOpsMonitors": len(ops_monitors),
    }


def list_shinobi_accounts():
    """List all Shinobi user accounts from database"""
    db_config = get_shinobi_db_config()
    if not db_config:
        return {"success": False, "error": "Could not read Shinobi database config"}

    try:
        sql = "SELECT ke, uid, mail FROM Users;"
        result = subprocess.run([
            'mysql', '-N', '-B',
            '-u', db_config.get('user', 'majesticflame'),
            f"-p{db_config.get('password', '')}",
            '-h', db_config.get('host', 'localhost'),
            db_config.get('database', 'ccio'),
            '-e', sql
        ], capture_output=True, text=True, timeout=10)

        if result.returncode != 0:
            return {"success": False, "error": f"DB query failed: {result.stderr.strip()}"}

        accounts = []
        for line in result.stdout.strip().split('\n'):
            if not line.strip():
                continue
            parts = line.split('\t')
            if len(parts) < 3:
                continue
            ke, uid, mail = parts[0], parts[1], parts[2]

            # Get API key for this user
            api_sql = f"SELECT code FROM API WHERE ke='{ke}' AND uid='{uid}' LIMIT 1;"
            api_result = subprocess.run([
                'mysql', '-N', '-B',
                '-u', db_config.get('user', 'majesticflame'),
                f"-p{db_config.get('password', '')}",
                '-h', db_config.get('host', 'localhost'),
                db_config.get('database', 'ccio'),
                '-e', api_sql
            ], capture_output=True, text=True, timeout=10)

            api_key = api_result.stdout.strip() if api_result.returncode == 0 else None

            accounts.append({
                "groupKey": ke,
                "userId": uid,
                "email": mail,
                "apiKey": api_key if api_key else None
            })

        return {"success": True, "accounts": accounts}
    except Exception as e:
        return {"success": False, "error": str(e)}

def create_shinobi_user_in_db(group_key, user_id, email, password):
    """DEPRECATED: Create Shinobi user directly in database.
    Use super admin API instead: POST /super/{token}/accounts/registerAdmin
    Kept only for legacy/emergency use."""
    db_config = get_shinobi_db_config()
    if not db_config:
        return {"success": False, "error": "Could not read Shinobi database config"}

    pass_hash = hash_shinobi_password(password)

    details = json.dumps({
        "factorAuth": "0",
        "size": "10000",
        "days": "5",
        "event_days": "10",
        "log_days": "10",
        "max_camera": "20",
        "permissions": "all",
        "use_admin": "1"
    })

    try:
        check_sql = f"SELECT ke, uid FROM Users WHERE mail = '{email}';"
        check_result = subprocess.run([
            'mysql', '-N', '-B',
            '-u', db_config.get('user', 'majesticflame'),
            f"-p{db_config.get('password', '')}",
            '-h', db_config.get('host', 'localhost'),
            db_config.get('database', 'ccio'),
            '-e', check_sql
        ], capture_output=True, text=True, timeout=10)

        if check_result.stdout.strip():
            parts = check_result.stdout.strip().split('\t')
            existing_ke = parts[0] if len(parts) > 0 else ''
            existing_uid = parts[1] if len(parts) > 1 else ''
            print(f"[Shinobi DB] User exists: ke={existing_ke}, uid={existing_uid}")

            if existing_ke != group_key:
                return {
                    "success": False,
                    "error": f"Email already exists with different group_key ({existing_ke})",
                    "existingGroupKey": existing_ke
                }
            return {"success": True, "existed": True, "uid": existing_uid, "ke": existing_ke}

        insert_sql = f"INSERT INTO Users (ke, uid, mail, pass, details) VALUES ('{group_key}', '{user_id}', '{email}', '{pass_hash}', '{details}');"
        insert_result = subprocess.run([
            'mysql',
            '-u', db_config.get('user', 'majesticflame'),
            f"-p{db_config.get('password', '')}",
            '-h', db_config.get('host', 'localhost'),
            db_config.get('database', 'ccio'),
            '-e', insert_sql
        ], capture_output=True, text=True, timeout=10)

        if insert_result.returncode == 0:
            print(f"[Shinobi DB] User created: ke={group_key}, uid={user_id}, email={email}")
            return {"success": True, "existed": False, "uid": user_id, "ke": group_key}
        else:
            print(f"[Shinobi DB] Insert failed: {insert_result.stderr}")
            return {"success": False, "error": f"Database insert failed: {insert_result.stderr[:200]}"}

    except Exception as e:
        print(f"[Shinobi DB] Exception: {e}")
        return {"success": False, "error": str(e)}

def _find_shinobi_dir():
    """Find the Shinobi installation directory."""
    candidates = ['/home/Shinobi', '/opt/shinobi', '/home/camera']
    for d in candidates:
        if os.path.exists(os.path.join(d, 'conf.json')):
            return d
    return '/home/Shinobi'  # default

def _modify_conf_json(shinobi_dir, updates):
    """Directly modify Shinobi's conf.json in Python (no dependency on modifyConfiguration.js)."""
    conf_path = os.path.join(shinobi_dir, 'conf.json')
    try:
        with open(conf_path, 'r') as f:
            conf = json.load(f)
        for key, value in updates.items():
            conf[key] = value
        with open(conf_path, 'w') as f:
            json.dump(conf, f, indent=2)
        print(f"[FTP Events] Updated conf.json: {list(updates.keys())}")
        return True
    except Exception as e:
        print(f"[FTP Events] Failed to modify conf.json: {e}")
        return False

def _restart_shinobi():
    """Restart Shinobi and wait for it to come back up."""
    # Try PM2 first (common process names)
    pm2_names = ['camera', 'Shinobi', 'shinobi']
    restarted = False
    for name in pm2_names:
        result = subprocess.run(['pm2', 'restart', name],
            capture_output=True, text=True, timeout=30, env=_pm2_env())
        if result.returncode == 0:
            print(f"[FTP Events] Restarted Shinobi via pm2 ({name})")
            restarted = True
            break

    if not restarted:
        # Try systemctl
        result = subprocess.run(['sudo', 'systemctl', 'restart', 'shinobi'],
            capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            print("[FTP Events] Restarted Shinobi via systemctl")
            restarted = True

    if not restarted:
        print("[FTP Events] Could not restart Shinobi (tried pm2 and systemctl)")
        return False

    # Wait for Shinobi to come back up
    for i in range(20):
        time.sleep(3)
        try:
            req = urllib.request.Request("http://127.0.0.1:8080/", method='GET')
            urllib.request.urlopen(req, timeout=5)
            print(f"[FTP Events] Shinobi is back up after {(i+1)*3}s")
            return True
        except:
            pass
    print("[FTP Events] Warning: Shinobi did not respond after 60s")
    return True  # continue anyway

def ensure_journald_persistent():
    """Ensure systemd-journald keeps logs across reboots (Storage=persistent).

    Many RPi images ship journald as volatile, so every reboot wipes the journal.
    That erases the button daemon's [PRESS]/[HTTP] history and agent logs right
    when they're needed to diagnose a freeze that the customer 'fixed' by
    power-cycling -- making the press-vs-event cross-check impossible after the
    fact. Persistent storage keeps that history so a recurrence can be proven
    instead of guessed.

    Writing Storage=persistent into /etc/systemd/journald.conf is NOT enough:
    Raspberry Pi OS ships /usr/lib/systemd/journald.conf.d/40-rpi-volatile-storage.conf
    with Storage=volatile, and drop-ins take precedence over the main config
    file. The override has to be a drop-in under /etc with a higher number.
    Seen on Calcadao BH rasp2 (27/08/2026): journald.conf said persistent,
    /var/log/journal existed and was empty, and the journal still lived in /run --
    so the crash that cost 169 lost button presses left no evidence behind.

    Idempotent, and checks the OUTCOME (journal files actually on disk) rather
    than the presence of a config line, which is what made the previous version
    return early while storage stayed volatile.
    """
    time.sleep(25)  # let the system settle before restarting journald
    try:
        try:
            with open("/etc/machine-id", "r") as f:
                machine_id = f.read().strip()
        except Exception:
            machine_id = ""
        journal_dir = os.path.join("/var/log/journal", machine_id) if machine_id else "/var/log/journal"

        # Already effective? Only true when journald really writes to disk.
        try:
            if machine_id and any(n.endswith(".journal") for n in os.listdir(journal_dir)):
                return
        except Exception:
            pass

        dropin_dir = "/etc/systemd/journald.conf.d"
        dropin = os.path.join(dropin_dir, "99-gravae-persistent.conf")
        # Size caps are not optional: without them the journal grows on the SD card.
        content = (
            "[Journal]\n"
            "Storage=persistent\n"
            "SystemMaxUse=200M\n"
            "SystemMaxFileSize=20M\n"
            "MaxRetentionSec=30day\n"
        )

        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False, suffix="_journald_dropin.conf") as tf:
            tf.write(content)
            tmp = tf.name
        subprocess.run(["sudo", "mkdir", "-p", dropin_dir], check=False, timeout=10)
        subprocess.run(["sudo", "cp", tmp, dropin], check=False, timeout=10)
        subprocess.run(["sudo", "chmod", "644", dropin], check=False, timeout=10)
        try:
            os.unlink(tmp)
        except Exception:
            pass

        if machine_id:
            subprocess.run(["sudo", "mkdir", "-p", journal_dir], check=False, timeout=10)
            subprocess.run(["sudo", "chown", "root:systemd-journal", journal_dir], check=False, timeout=10)
            subprocess.run(["sudo", "chmod", "2755", journal_dir], check=False, timeout=10)
        subprocess.run(["sudo", "systemd-tmpfiles", "--create", "--prefix", "/var/log/journal"],
                       check=False, timeout=15)
        subprocess.run(["sudo", "systemctl", "restart", "systemd-journald"], check=False, timeout=20)
        time.sleep(3)
        subprocess.run(["sudo", "journalctl", "--flush"], check=False, timeout=20)

        landed = False
        try:
            landed = any(n.endswith(".journal") for n in os.listdir(journal_dir))
        except Exception:
            pass
        if landed:
            print(f"[journald] Persistent storage active at {journal_dir} (drop-in {dropin})")
        else:
            print(f"[journald] Drop-in written but journal still not on disk at {journal_dir}")
    except Exception as e:
        print(f"[journald] ensure persistent failed: {e}")


def ensure_pm2_cgroup_isolated():
    """Stop a gravae-agent/gravae-phoenix restart from killing Shinobi with it.

    Root cause seen across the fleet (2026-07-30: 285 of 350 Pis affected): the PM2
    God daemon is spawned as a child of whichever process calls `pm2` first after
    boot. When that caller is gravae-agent or gravae-phoenix, God -- and the
    camera.js it supervises -- land inside that unit's cgroup. Every time systemd
    restarts the unit it tears down the whole cgroup, so Shinobi dies as collateral.
    Port 8080 disappears, the button daemon gets `[Errno 111] Connection refused`,
    and presses are lost silently: no alarm fires because the agent itself is up.
    RRBT Beach Tennis lost 71 presses over 3 days this way.

    Two layers, both idempotent and neither restarts anything that is serving:

    1) KillMode=process drop-ins on gravae-agent and gravae-phoenix. systemd then
       kills only the unit's main process on restart, never inherited children.
       This neutralises the damage even while God sits in the wrong cgroup, which
       is what makes the fix safe to roll out without touching a running Shinobi.

    2) pm2-root.service enabled. On the next boot systemd starts it before the
       agent, so God is born in /system.slice/pm2-root.service and the cgroup is
       correct from then on.

    Deliberately does NOT re-parent PM2 now: that means stopping phoenix+agent,
    killing God and restarting camera.js -- seconds of downtime per Pi, pointless
    to repeat on every agent start. Layer 1 already removes the risk; layer 2
    settles it on the next reboot.
    """
    time.sleep(40)  # let the startup burst finish first
    try:
        changed = []
        for unit in ("gravae-agent", "gravae-phoenix"):
            d = f"/etc/systemd/system/{unit}.service.d"
            conf = f"{d}/10-killmode.conf"
            try:
                with open(conf, "r") as f:
                    if "KillMode=process" in f.read():
                        continue
            except Exception:
                pass
            subprocess.run(["sudo", "mkdir", "-p", d], check=False, timeout=10)
            import tempfile
            with tempfile.NamedTemporaryFile("w", delete=False, suffix="_killmode.conf") as tf:
                tf.write("# Gravae: nao derrubar PM2/Shinobi herdados quando esta unit reinicia.\n"
                         "# Ver ensure_pm2_cgroup_isolated() em gravae_agent.py\n"
                         "[Service]\nKillMode=process\n")
                tmp = tf.name
            subprocess.run(["sudo", "cp", tmp, conf], check=False, timeout=10)
            try:
                os.unlink(tmp)
            except Exception:
                pass
            changed.append(unit)
        if changed:
            subprocess.run(["sudo", "systemctl", "daemon-reload"], check=False, timeout=20)
            print(f"[pm2-cgroup] KillMode=process aplicado em: {', '.join(changed)}")

        # 2) pm2-root.service habilitado para o proximo boot
        st = subprocess.run(["sudo", "systemctl", "is-enabled", "pm2-root.service"],
                            capture_output=True, text=True, timeout=10)
        if "enabled" not in (st.stdout or ""):
            subprocess.run(["sudo", "env", f"PATH={os.environ.get('PATH','')}",
                            "pm2", "startup", "systemd", "-u", "root", "--hp", "/root"],
                           check=False, timeout=45)
            subprocess.run(["sudo", "systemctl", "enable", "pm2-root.service"],
                           check=False, timeout=20)
            print("[pm2-cgroup] pm2-root.service criado e habilitado")

        # 3) so reporta o estado atual -- diagnostico, sem acao disruptiva
        pid = subprocess.run(["sudo", "pgrep", "-f", "node.*Shinobi/camera.js"],
                             capture_output=True, text=True, timeout=10).stdout.split("\n")[0].strip()
        if pid:
            cg = subprocess.run(["sudo", "cat", f"/proc/{pid}/cgroup"],
                                capture_output=True, text=True, timeout=10).stdout.strip()
            cg = cg.replace("0::", "")
            if cg and "pm2-root.service" not in cg:
                print(f"[pm2-cgroup] camera.js ainda em {cg} -- "
                      "protegido por KillMode; corrige sozinho no proximo boot")
            else:
                print(f"[pm2-cgroup] camera.js isolado corretamente ({cg})")

        # 4) aposentar o pm2-<usuario>.service (ver retire_user_pm2_units)
        retire_user_pm2_units()
    except Exception as e:
        print(f"[pm2-cgroup] ensure failed: {e}")


def _root_pm2_has_shinobi_online():
    """True se o PM2 canonico (/root/.pm2) esta com camera/Shinobi online."""
    try:
        r = subprocess.run(["pm2", "jlist"], capture_output=True, text=True,
                           timeout=30, env=_pm2_env())
        if r.returncode != 0 or not r.stdout.strip():
            return False
        start = r.stdout.find("[")
        procs = json.loads(r.stdout[start:]) if start >= 0 else []
        return any(p.get("name") in ("camera", "Shinobi", "shinobi")
                   and (p.get("pm2_env") or {}).get("status") == "online"
                   for p in procs)
    except Exception as e:
        print(f"[pm2-user] nao consegui ler o pm2 do root: {e}")
        return False


def retire_user_pm2_units():
    """Desliga o pm2-<usuario>.service que briga com o PM2 canonico do root.

    Visto na frota em 02/09/2026: 389 Pis, 14.493 alertas em 7 dias do tipo
    "Removed 1 stray PM2 daemon". Mecanismo: um `pm2 startup` feito como
    replayme/gravae deixou uma unit pm2-<usuario>.service com Restart=on-failure
    e `pm2 resurrect`, e o dump.pm2 desse home tem `camera`. A cada boot (e a cada
    vez que o phoenix mata o daemon extra) o systemd religa a unit, que sobe um
    SEGUNDO camera.js -- dois ffmpeg por monitor por alguns segundos -- ate o
    phoenix matar de novo. Loop de 2 a 6 minutos, para sempre.

    Idempotente e conservador: so age se o PM2 do root esta com camera online
    (senao o PM2 do usuario pode ser o unico que esta gravando e fica como esta).
    Nunca toca no root. Nao reinicia nada que esteja servindo.
    """
    if not _root_pm2_has_shinobi_online():
        print("[pm2-user] PM2 do root sem camera online; nao mexo nas units de usuario")
        return
    users = []
    for u in (CONFIG.get('arenaUser') or 'gravae', 'gravae', 'replayme'):
        if u and u != 'root' and u not in users:
            users.append(u)
    for user in users:
        unit = f"pm2-{user}.service"
        st = subprocess.run(["sudo", "systemctl", "is-enabled", unit],
                            capture_output=True, text=True, timeout=10)
        state = (st.stdout or st.stderr or "").strip()
        active = subprocess.run(["sudo", "systemctl", "is-active", unit],
                                capture_output=True, text=True, timeout=10).stdout.strip()
        unit_exists = state and "not-found" not in state and "No such file" not in state
        if unit_exists and (state in ("enabled", "enabled-runtime", "static") or active == "active"):
            subprocess.run(["sudo", "systemctl", "disable", "--now", unit],
                           check=False, capture_output=True, timeout=30)
            print(f"[pm2-user] {unit} desabilitado e parado (estava {state}/{active})")
        # daemon e camera.js sobressalentes desse usuario (o phoenix tambem mata, mas
        # aqui evitamos a janela de ffmpeg duplicado ate ele passar)
        pids = subprocess.run(["sudo", "pgrep", "-u", user, "-f",
                               "PM2 v|/home/Shinobi/camera.js|/home/Shinobi/cron.js"],
                              capture_output=True, text=True, timeout=10).stdout.split()
        for pid in pids:
            subprocess.run(["sudo", "kill", pid], check=False, timeout=10)
        if pids:
            print(f"[pm2-user] matei {len(pids)} processo(s) PM2/Shinobi do usuario {user}: {' '.join(pids)}")
        dump = f"/home/{user}/.pm2/dump.pm2"
        if os.path.exists(dump):
            stamp = datetime.now().strftime("%Y%m%d")
            subprocess.run(["sudo", "mv", dump, f"{dump}.desativado-{stamp}"],
                           check=False, timeout=10)
            print(f"[pm2-user] {dump} renomeado; `pm2 resurrect` como {user} nao sobe mais nada")


def ensure_shinobi_probe_disabled():
    """Ensure probeMonitorOnStart:false in Shinobi's conf.json.

    Root cause of the recurring "aperto retorna 200 mas nao gera evento/video" bug:
    with probeMonitorOnStart ON (Shinobi's factory default), every monitor (re)start
    runs a 2s ffprobe first; if it fails/times out (network blip, camera reconnecting)
    Shinobi aborts registering the monitor in s.group[].activeMonitors -- the stream
    keeps running but button triggers hit /motion/, return HTTP 200, and are silently
    dropped ("No Monitor Found, Ignoring Request"). Only a full camera.js restart
    re-registers, so "reinicia e volta mas repete". Runs on every agent start
    (idempotent) so it covers fresh installs (removes the factory default), updates on
    existing arenas, and SD swaps.
    """
    time.sleep(22)  # let Shinobi settle after boot before possibly restarting it
    try:
        shinobi_dir = _find_shinobi_dir()
        conf_path = os.path.join(shinobi_dir, 'conf.json')
        if not os.path.exists(conf_path):
            return
        with open(conf_path, 'r') as f:
            conf = json.load(f)
        if conf.get('probeMonitorOnStart') is False:
            return  # already disabled, nothing to do
        if _modify_conf_json(shinobi_dir, {'probeMonitorOnStart': False}):
            print("[Shinobi] Set probeMonitorOnStart=false in conf.json; restarting Shinobi")
            _restart_shinobi()
    except Exception as e:
        print(f"[Shinobi] ensure probeMonitorOnStart failed: {e}")


def ensure_shinobi_fatalretry_patched():
    """Restore Shinobi's fast (5s) monitor-start retry, dropping the 10-min penalty box.

    Root cause of the fleet-wide "arena online (Watching) but silently not recording
    after a reboot" bug. A recent Shinobi commit (5228559b, later 823b8148) added a
    back-off in libs/monitor/utils.js: after 3 fast fatal errors a monitor's start
    retry is delayed 10 minutes (originally 1 hour):

        },activeMonitor.errorFatalCount >= 3 ? 1000 * 60 * 10 : 5000);

    On boot the LAN/camera stays unreachable for ~40s while the Pi gets its IP, so the
    monitor fails to start >=3 times within ~15s and lands in the penalty box. Meanwhile
    the stream ffmpeg reconnects on its own (monitor shows "Watching") which flips
    isStarted=true, so when the delayed retry finally fires launchMonitorProcesses
    early-returns ("Monitor Already Started") and the SIP recording path is never
    re-armed: button triggers return "Trigger Successful" but nothing records until a
    manual `pm2 restart camera`. The older (Dec 2025) Shinobi retried every 5s and
    recovered on its own -- confirmed by A/B + reproduced/fixed with this exact change.

    Fix: drop the penalty box so the retry is always 5s. Idempotent: once the pattern
    is gone this is a no-op. Runs on every agent start so it covers fresh installs on
    the buggy Shinobi, updates on existing arenas, and SD swaps.
    """
    time.sleep(26)  # settle after boot; runs just after ensure_shinobi_probe_disabled
    try:
        shinobi_dir = _find_shinobi_dir()
        utils_path = os.path.join(shinobi_dir, 'libs', 'monitor', 'utils.js')
        if not os.path.exists(utils_path):
            return
        with open(utils_path, 'r') as f:
            src = f.read()
        # matches "activeMonitor.errorFatalCount >= 3 ? 1000 * 60 * <N> : 5000" (N = 10 or 60)
        pattern = re.compile(
            r'activeMonitor\.errorFatalCount\s*>=\s*3\s*\?\s*1000\s*\*\s*60\s*\*\s*\d+\s*:\s*5000'
        )
        if not pattern.search(src):
            return  # already patched or not the buggy Shinobi -> no-op
        patched = pattern.sub('5000', src)
        bak = utils_path + '.bak-fatalretry'
        if not os.path.exists(bak):
            try:
                with open(bak, 'w') as f:
                    f.write(src)
            except Exception:
                pass
        with open(utils_path, 'w') as f:
            f.write(patched)
        print("[Shinobi] Patched monitor-start retry penalty in utils.js -> always 5s; restarting Shinobi")
        _restart_shinobi()
    except Exception as e:
        print(f"[Shinobi] ensure fatalretry patch failed: {e}")


def ensure_shinobi_motionlock_patched():
    """Fix Shinobi's stuck `motion_lock` that silently kills recording after a mid-run
    camera/RTSP drop.

    Root cause of "arena online (Watching) but stops recording on its own -- every
    button press returns HTTP 200 but writes 0 Event/0 MP4, and only `pm2 restart
    camera` recovers". Proven by instrumentation on the live event pipeline: when
    stuck, `checkMotionLock` (libs/events/utils.js) sees `activeMonitor.motion_lock`
    truthy and does `return false`, so the event is dropped before it ever reaches the
    recorder.

    `motion_lock` is a setTimeout handle set by setMotionLock (15s). In cameraDestroy
    (libs/monitor/utils.js) it is the ONLY timer in the teardown batch that does
    `clearTimeout(activeMonitor.motion_lock)` WITHOUT the matching
    `delete(activeMonitor.motion_lock)` that every sibling timer has. clearTimeout
    cancels the timer -- so the callback that would delete the property never runs --
    but the property keeps the dead handle (truthy) forever. During the relaunch storm
    of a camera drop (setMotionLock every ~5s + cameraDestroy cancelling it) the lock
    is never released, so all triggers are rejected until the process is restarted.

    Regression introduced by Shinobi commit 638b0076 "Refactor Monitor Launch Sequence"
    (adds setMotionLock); the older Dec-2025 Shinobi did not have it. Fix mirrors the
    convention of the neighbouring timers: insert `delete(activeMonitor.motion_lock)`
    right after the cameraDestroy `clearTimeout(activeMonitor.motion_lock)`. Deleting a
    lock can only ever ALLOW a trigger, never block one -- safe by construction.
    Reproduced (block RTSP mid-run -> next trigger STUCK) and fixed (next trigger records
    on its own) with this exact change. Idempotent: no-op once the delete is in place or
    on a Shinobi version without the buggy anchor.
    """
    time.sleep(30)  # settle after boot; runs just after ensure_shinobi_fatalretry_patched
    try:
        shinobi_dir = _find_shinobi_dir()
        utils_path = os.path.join(shinobi_dir, 'libs', 'monitor', 'utils.js')
        if not os.path.exists(utils_path):
            return
        with open(utils_path, 'r') as f:
            src = f.read()
        # cameraDestroy teardown: motion_lock clearTimeout immediately followed by the
        # resetFatalErrorCountTimer clearTimeout (unique to cameraDestroy). Insert the
        # missing delete in between. Anchor stops matching once patched -> idempotent.
        anchor = re.compile(
            r'(clearTimeout\(activeMonitor\.motion_lock\)\n)'
            r'(\s*)'
            r'(clearTimeout\(activeMonitor\.resetFatalErrorCountTimer\))'
        )
        if not anchor.search(src):
            return  # already patched, or different Shinobi version -> no-op
        patched = anchor.sub(
            lambda m: m.group(1) + m.group(2) + 'delete(activeMonitor.motion_lock)\n' + m.group(2) + m.group(3),
            src,
            count=1,
        )
        bak = utils_path + '.bak-motionlock'
        if not os.path.exists(bak):
            try:
                with open(bak, 'w') as f:
                    f.write(src)
            except Exception:
                pass
        with open(utils_path, 'w') as f:
            f.write(patched)
        print("[Shinobi] Patched stuck motion_lock in cameraDestroy (added delete); restarting Shinobi")
        _restart_shinobi()
    except Exception as e:
        print(f"[Shinobi] ensure motionlock patch failed: {e}")


def ensure_detector_frames_disabled():
    """Force Shinobi detector_send_frames='0' on ALL monitors. Shinobi otherwise
    decodes the FULL stream in software to feed the detector (~50% CPU per camera
    on a Pi 4 -> superaquecimento -> travamento termico). Toda a frota Gravae grava
    por BOTAO (GPIO/SIP-trigger), nao por deteccao de pixel, entao esse feed nao
    serve pra nada em lugar nenhum -> desligar incondicionalmente (decisao do dono).
    Idempotente; reinicia o Shinobi so quando de fato alterou algo.
    """
    time.sleep(24)
    try:
        cond = "JSON_UNQUOTE(JSON_EXTRACT(details,'$.detector_send_frames')) <> '0'"
        sel = "SELECT COUNT(*) FROM Monitors WHERE " + cond
        r = subprocess.run(['mysql', '-u', 'majesticflame', 'ccio', '-N', '-e', sel],
                           capture_output=True, text=True, timeout=15)
        n = int((r.stdout or '0').strip() or '0')
        if n <= 0:
            return
        upd = "UPDATE Monitors SET details=JSON_SET(details,'$.detector_send_frames','0') WHERE " + cond
        subprocess.run(['mysql', '-u', 'majesticflame', 'ccio', '-e', upd],
                       capture_output=True, text=True, timeout=20)
        print("[Shinobi] Disabled wasteful detector_send_frames on %d monitor(s); restarting Shinobi" % n)
        _restart_shinobi()
    except Exception as e:
        print("[Shinobi] ensure detector_send_frames failed: %s" % e)


def setup_ftp_events():
    """Install ftp-srv and enable FTP event server in Shinobi for alarm input cameras.
    This runs in the foreground. For background execution, use setup_ftp_events_async().

    Steps:
    1. Install ftp-srv npm package in Shinobi directory
    2. Enable FTP settings in conf.json (via super API or direct file edit)
    3. Restart Shinobi to pick up changes
    4. Verify FTP port is listening
    """
    shinobi_dir = _find_shinobi_dir()
    print(f"[FTP Events] Shinobi dir: {shinobi_dir}")

    # Step 1: Install ftp-srv npm package
    print("[FTP Events] Installing ftp-srv@4.6.2...")
    try:
        result = subprocess.run(['npm', 'install', 'ftp-srv@4.6.2'],
            cwd=shinobi_dir, capture_output=True, text=True, timeout=180)
        if result.returncode != 0:
            print(f"[FTP Events] npm install failed: {result.stderr}")
            return {"success": False, "error": f"npm install ftp-srv failed: {result.stderr}"}
        print("[FTP Events] ftp-srv installed successfully")
    except Exception as e:
        print(f"[FTP Events] npm install exception: {e}")
        return {"success": False, "error": str(e)}

    # Step 2: Enable FTP in conf.json
    # Full FTP configuration with all required settings
    ftp_config = {
        "dropInEventServer": True,
        "ftpServer": True,
        "ftpServerPort": 2121,
        "ftpServerUrl": "ftp://0.0.0.0:{{PORT}}",
        "dropInEventsDir": "/dev/shm/streams/dropInEvents",
    }

    # Try super admin API first (/super/{token}/system/configure)
    super_token = ensure_super_admin_token()
    if not super_token:
        super_token = get_shinobi_super_key()

    api_updated = False
    if super_token:
        print(f"[FTP Events] Trying super API to update conf.json...")
        try:
            # Read current conf.json, merge FTP settings, send via API
            conf_path = os.path.join(shinobi_dir, 'conf.json')
            with open(conf_path, 'r') as f:
                current_conf = json.load(f)
            current_conf.update(ftp_config)
            configure_url = f"http://127.0.0.1:8080/super/{super_token}/system/configure"
            req_data = json.dumps({"data": current_conf}).encode()
            req = urllib.request.Request(configure_url, data=req_data,
                headers={'Content-Type': 'application/json'}, method='POST')
            response = urllib.request.urlopen(req, timeout=15)
            resp_data = json.loads(response.read().decode())
            if resp_data.get('ok'):
                api_updated = True
                print("[FTP Events] conf.json updated via super API")
            else:
                print(f"[FTP Events] Super API returned: {resp_data}")
        except Exception as e:
            print(f"[FTP Events] Super API failed: {e}")

    # Fallback: direct file edit
    if not api_updated:
        print("[FTP Events] Updating conf.json directly...")
        _modify_conf_json(shinobi_dir, ftp_config)

    # Create dropInEvents directory
    events_dir = "/dev/shm/streams/dropInEvents"
    os.makedirs(events_dir, exist_ok=True)

    # Step 3: Restart Shinobi so it picks up the FTP config
    print("[FTP Events] Restarting Shinobi...")
    _restart_shinobi()

    # Step 4: Verify FTP port is listening
    ftp_running = False
    for i in range(10):
        time.sleep(2)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(('127.0.0.1', 2121))
            s.close()
            ftp_running = True
            print(f"[FTP Events] FTP server running on port 2121 (after {(i+1)*2}s)")
            break
        except:
            pass

    if not ftp_running:
        print("[FTP Events] Warning: FTP port 2121 not listening after 20s")

    # Restart button service if it was running
    try:
        subprocess.run(['systemctl', 'restart', 'gravae-buttons'],
            capture_output=True, text=True, timeout=15)
    except:
        pass

    print(f"[FTP Events] Setup complete (ftp_running={ftp_running})")
    return {"success": True, "ftpRunning": ftp_running, "ftpPort": 2121}

def setup_ftp_events_async():
    """Run FTP events setup in a background thread.
    Returns immediately so the HTTP response isn't blocked."""
    def _run():
        try:
            result = setup_ftp_events()
            if result.get('success'):
                print("[FTP Events Async] FTP setup completed successfully")
            else:
                print(f"[FTP Events Async] FTP setup failed: {result.get('error')}")
        except Exception as e:
            print(f"[FTP Events Async] Exception: {e}")
    threading.Thread(target=_run, daemon=True).start()

# ─── Per-monitor configuration (v3) ──────────────────────────────────
#
# Lets the OPS panel edit Shinobi monitor details directly via SQL,
# bypassing Shinobi's `configureMonitor` endpoint which silently
# re-coerces detector boolean strings ('1') to integers (1) and
# disables sip event recording.
#
# IMPORTANT: This whitelist MUST stay in sync with
# src/lib/shinobi-monitor-schema.ts in the OPS repo.
# Both ends coerce the same way; OPS rejects unknown keys, agent
# rejects them again as defense-in-depth.

# (col=top-level Monitors column, otherwise nested in details JSON)
_MONITOR_FIELDS = {
    # connection (column-level)
    'name':            {'col': True,  'type': 'string'},
    'mode':            {'col': True,  'type': 'enum',   'enum': ['start','stop','idle']},
    'type':            {'col': True,  'type': 'enum',   'enum': ['h264','mjpeg','local','jpeg']},
    'host':            {'col': True,  'type': 'string'},
    'port':            {'col': True,  'type': 'int',    'min': 1, 'max': 65535},
    'path':            {'col': True,  'type': 'string'},
    'ext':             {'col': True,  'type': 'enum',   'enum': ['mp4','mkv','webm']},
    # connection (details)
    'protocol':        {'type': 'enum', 'enum': ['rtsp','rtmp','http','udp']},
    'muser':           {'type': 'string'},
    'mpass':           {'type': 'string'},
    'rtsp_transport':  {'type': 'enum', 'enum': ['tcp','udp']},
    # live HLS
    'stream_type':     {'type': 'enum', 'enum': ['hls','mjpeg','mp4','b64','flv']},
    'stream_vcodec':   {'type': 'enum', 'enum': ['copy','libx264','auto']},
    'stream_acodec':   {'type': 'enum', 'enum': ['aac','copy','ac3','no']},
    'hls_time':        {'type': 'str-int', 'min': 1, 'max': 10},
    'hls_list_size':   {'type': 'str-int', 'min': 2, 'max': 60},
    # record (continuous)
    'vcodec':          {'type': 'enum', 'enum': ['copy','libx264','auto']},
    'acodec':          {'type': 'enum', 'enum': ['ac3','aac','copy','no']},
    'cutoff':          {'type': 'str-int', 'min': 1, 'max': 60},
    'max_keep_days':   {'type': 'str-int', 'min': 1, 'max': 365},
    # detector (sip event recording) — locks enforce invariants
    'detector':                       {'type': 'str-bool', 'lock': '1'},
    'detector_trigger':               {'type': 'str-bool', 'lock': '1'},
    'detector_record_method':         {'type': 'enum',     'enum': ['sip','hot'], 'lock': 'sip'},
    'detector_use_motion':            {'type': 'str-bool', 'lock': '0'},
    'detector_buffer_seconds_before': {'type': 'str-int',  'min': 0, 'max': 300},
    'detector_send_video_length':     {'type': 'str-int',  'min': 1, 'max': 600},
    'detector_buffer_vcodec':         {'type': 'enum', 'enum': ['copy','auto','libx264']},
    'detector_buffer_acodec':         {'type': 'enum', 'enum': ['ac3','aac','copy','no']},
    'detector_save':                  {'type': 'str-bool'},
    'detector_send_frames':           {'type': 'str-bool'},
    'detector_timeout':               {'type': 'string'},
    # advanced
    'aduration':                   {'type': 'int', 'min': 0},
    'probesize':                   {'type': 'int', 'min': 0},
    'wall_clock_timestamp_ignore': {'type': 'str-bool'},
    'watchdog_reset':              {'type': 'str-bool'},
    'crf':                         {'type': 'string'},
    'cust_input':                  {'type': 'string'},
    'cust_stream':                 {'type': 'string'},
    'cust_record':                 {'type': 'string'},
}


def _coerce_monitor_field(key, raw):
    """Coerce + validate a single field value. Returns the canonical value or raises."""
    f = _MONITOR_FIELDS.get(key)
    if not f:
        raise ValueError(f"unknown field: {key}")
    if 'lock' in f:
        return f['lock']
    if raw is None or raw == '':
        return None
    t = f['type']
    if t in ('string', 'password'):
        return str(raw)
    if t == 'int':
        n = int(raw)
        if 'min' in f and n < f['min']:
            raise ValueError(f"{key} < min {f['min']}")
        if 'max' in f and n > f['max']:
            raise ValueError(f"{key} > max {f['max']}")
        return n
    if t == 'str-int':
        n = int(raw)
        if 'min' in f and n < f['min']:
            raise ValueError(f"{key} < min {f['min']}")
        if 'max' in f and n > f['max']:
            raise ValueError(f"{key} > max {f['max']}")
        return str(n)
    if t == 'str-bool':
        s = str(raw).lower()
        if s in ('1', 'true'):  return '1'
        if s in ('0', 'false'): return '0'
        raise ValueError(f"{key} must be boolean ('1'/'0')")
    if t == 'enum':
        s = str(raw)
        if s not in f['enum']:
            raise ValueError(f"{key} must be one of {f['enum']}")
        return s
    raise ValueError(f"{key}: unknown type {t}")


def _sql_quote_str(v):
    """Escape a value for inclusion inside a single-quoted SQL literal."""
    return str(v).replace('\\', '\\\\').replace("'", "''")


def _shinobi_mysql_cmd_base():
    db = get_shinobi_db_config() or {}
    return [
        'mysql',
        '-u', db.get('user', 'majesticflame'),
        '-h', db.get('host', '127.0.0.1'),
        db.get('database', 'ccio'),
    ], db.get('password', '')


def _shinobi_mysql_query_json(sql, expect_array=False):
    """Run a SELECT that returns a single column of JSON. Returns parsed value."""
    base, pw = _shinobi_mysql_cmd_base()
    env = os.environ.copy()
    if pw:
        env['MYSQL_PWD'] = pw
    cmd = base + ['-N', '-B', '--raw', '-e', sql]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"mysql query failed: {result.stderr.strip()}")
    out = result.stdout.strip()
    if not out:
        return [] if expect_array else None
    try:
        return json.loads(out)
    except Exception as e:
        raise RuntimeError(f"mysql json parse failed: {e}; out={out[:200]}")


def _shinobi_mysql_exec(sql):
    base, pw = _shinobi_mysql_cmd_base()
    env = os.environ.copy()
    if pw:
        env['MYSQL_PWD'] = pw
    cmd = base + ['-e', sql]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"mysql exec failed: {result.stderr.strip()}")
    return True


def shinobi_monitor_list(group_key=None):
    gk = group_key or CONFIG.get('shinobiGroupKey')
    if not gk:
        return {"success": False, "error": "shinobiGroupKey missing in agent config"}
    sql = (
        "SELECT JSON_ARRAYAGG(JSON_OBJECT("
        "'mid', mid, 'name', name, 'mode', mode, 'type', type, 'ext', ext, "
        "'host', host, 'port', port, 'path', path"
        f")) FROM Monitors WHERE ke = '{_sql_quote_str(gk)}'"
    )
    arr = _shinobi_mysql_query_json(sql, expect_array=True)
    return {"success": True, "groupKey": gk, "monitors": arr or []}


def shinobi_monitor_get(mid, group_key=None):
    gk = group_key or CONFIG.get('shinobiGroupKey')
    if not gk:
        return {"success": False, "error": "shinobiGroupKey missing in agent config"}
    sql = (
        "SELECT JSON_OBJECT("
        "'mid', mid, 'name', name, 'mode', mode, 'type', type, 'ext', ext, "
        "'host', host, 'port', port, 'path', path, 'details', details"
        f") FROM Monitors WHERE ke = '{_sql_quote_str(gk)}' AND mid = '{_sql_quote_str(mid)}'"
    )
    obj = _shinobi_mysql_query_json(sql)
    if not obj:
        return {"success": False, "error": f"monitor {mid} not found"}
    return {"success": True, "monitor": obj}


def _audit_monitor_change(mid, prev, columns, details_patch, who=None):
    try:
        log_dir = '/var/log/gravae'
        os.makedirs(log_dir, exist_ok=True)
        entry = {
            "ts": datetime.now().isoformat(),
            "mid": mid,
            "groupKey": CONFIG.get('shinobiGroupKey'),
            "who": who,
            "columns": columns,
            "detailsPatch": details_patch,
            "previousColumns": {k: prev.get(k) for k in columns.keys()},
            "previousDetails": {k: (prev.get('details') or {}).get(k) for k in details_patch.keys()},
        }
        with open(os.path.join(log_dir, 'monitor-changes.log'), 'a') as f:
            f.write(json.dumps(entry) + '\n')
    except Exception as e:
        print(f"[monitor-audit] failed: {e}")


def shinobi_monitor_update(mid, fields, who=None, group_key=None):
    gk = group_key or CONFIG.get('shinobiGroupKey')
    if not gk:
        return {"success": False, "error": "shinobiGroupKey missing"}
    if not isinstance(fields, dict) or not fields:
        return {"success": False, "error": "fields must be a non-empty object"}

    columns = {}
    details_patch = {}
    errors = []
    for k, v in fields.items():
        try:
            value = _coerce_monitor_field(k, v)
        except Exception as e:
            errors.append(str(e))
            continue
        if _MONITOR_FIELDS[k].get('col'):
            columns[k] = value
        else:
            details_patch[k] = value
    if errors:
        return {"success": False, "error": "; ".join(errors)}

    prev_resp = shinobi_monitor_get(mid, group_key=gk)
    if not prev_resp.get('success'):
        return prev_resp
    prev = prev_resp['monitor']

    set_clauses = []
    if details_patch:
        json_str = json.dumps(details_patch)
        set_clauses.append(f"details = JSON_MERGE_PATCH(details, '{_sql_quote_str(json_str)}')")
    for col, val in columns.items():
        if val is None:
            set_clauses.append(f"`{col}` = NULL")
        elif isinstance(val, (int, float)):
            set_clauses.append(f"`{col}` = {val}")
        else:
            set_clauses.append(f"`{col}` = '{_sql_quote_str(val)}'")

    if not set_clauses:
        return {"success": True, "changed": False, "message": "no changes"}

    sql = (
        f"UPDATE Monitors SET {', '.join(set_clauses)} "
        f"WHERE ke = '{_sql_quote_str(gk)}' AND mid = '{_sql_quote_str(mid)}'"
    )
    try:
        _shinobi_mysql_exec(sql)
    except Exception as e:
        return {"success": False, "error": f"sql update failed: {e}"}

    _audit_monitor_change(mid, prev, columns, details_patch, who)

    return {
        "success": True,
        "changed": True,
        "appliedColumns": columns,
        "appliedDetails": details_patch,
    }


_monitor_control_lock = threading.Lock()


def shinobi_monitor_control(mid, action, group_key=None):
    """Control only one monitor. Never fall back to a process-wide restart.

    A REST acknowledgement is acceptance, not proof of working camera media.
    Timeout is uncertain and must be reconciled from status before retrying.
    """
    gk = group_key or CONFIG.get('shinobiGroupKey')
    api_key = CONFIG.get('shinobiApiKey')
    if (not isinstance(mid, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', mid)
            or not isinstance(gk, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', gk)
            or action not in ('start', 'stop', 'record', 'restart')):
        return {"success": False, "errorCode": "INVALID_MONITOR_CONTROL"}
    if not api_key:
        return {"success": False, "errorCode": "SHINOBI_AUTH_REQUIRED"}
    if not _monitor_control_lock.acquire(blocking=False):
        return {"success": False, "errorCode": "MONITOR_CONTROL_BUSY"}
    sent = False
    try:
        current = shinobi_monitor_get(mid, group_key=gk)
        if not current.get('success') or current.get('monitor', {}).get('mid') != mid:
            return {"success": False, "errorCode": "MONITOR_NOT_FOUND"}
        mode = current['monitor'].get('mode')
        if action == 'restart' and mode not in ('start', 'record', 'stop'):
            return {"success": False, "errorCode": "MONITOR_MODE_UNKNOWN"}
        if action == 'restart' and mode == 'stop':
            return {"success": True, "method": "granular", "accepted": False, "state": "stopped"}
        actions = ['stop', mode] if action == 'restart' else [action]
        from urllib.parse import quote
        base_url = "http://127.0.0.1:8080/{}/monitor/{}/{}".format(quote(api_key, safe=''), gk, mid)
        for step in actions:
            sent = True
            with urllib.request.urlopen(base_url + '/' + step, timeout=15) as response:
                result = json.loads(response.read(65536))
            if not isinstance(result, dict) or result.get('ok') is not True:
                return {"success": False, "method": "granular", "errorCode": "MONITOR_CONTROL_REJECTED", "failedStep": step, "reconcileRequired": True}
            if action == 'restart' and step == 'stop':
                time.sleep(2)
        return {"success": True, "method": "granular", "accepted": True, "requestedMode": actions[-1], "mediaVerified": False}
    except Exception:
        # Do not log URLs: local Shinobi credentials are part of the URL.
        return {"success": False, "method": "granular", "errorCode": "MONITOR_CONTROL_UNCERTAIN" if sent else "MONITOR_READ_FAILED", "reconcileRequired": sent}
    finally:
        _monitor_control_lock.release()


def shinobi_monitor_restart(mid, group_key=None):
    return shinobi_monitor_control(mid, 'restart', group_key=group_key)


def ensure_super_admin_token():
    """Ensure super.json has the correct password hash and a valid token.

    Fixes:
    - super.json might have md5 hash while Shinobi uses sha256 (or vice versa)
    - super.json might not have a tokens array

    Returns the super admin token or None.
    """
    import string
    import random
    import hashlib

    super_paths = ['/home/Shinobi/super.json', '/opt/shinobi/super.json']
    super_path = None
    super_data = None

    for path in super_paths:
        try:
            with open(path, 'r') as f:
                super_data = json.load(f)
                super_path = path
                break
        except:
            continue

    if not super_data or not super_path:
        print("[Shinobi Super] super.json not found")
        return None

    # Handle array format: [{"mail": "...", "pass": "...", "tokens": [...]}]
    if isinstance(super_data, list) and len(super_data) > 0:
        entry = super_data[0]
    elif isinstance(super_data, dict):
        # Old object format - convert to array
        first_key = list(super_data.keys())[0] if super_data else None
        if first_key and isinstance(super_data[first_key], dict):
            entry = super_data[first_key]
            entry.setdefault('mail', 'admin@shinobi.video')
        else:
            entry = {"mail": "admin@shinobi.video", "pass": ""}
        super_data = [entry]
    else:
        print("[Shinobi Super] super.json format not recognized")
        return None

    modified = False

    # Fix password hash to match Shinobi's configured algorithm
    conf = get_shinobi_config()
    if conf:
        password_type = conf.get('passwordType', 'md5').lower()
        current_hash = entry.get('pass', '')
        # Default super admin password is "admin"
        expected_hashes = {
            'md5': hashlib.md5(b'admin').hexdigest(),
            'sha256': hashlib.sha256(b'admin').hexdigest(),
        }
        correct_hash = expected_hashes.get(password_type, expected_hashes['md5'])

        # If the current hash matches any known "admin" hash but not the correct one, fix it
        if current_hash in expected_hashes.values() and current_hash != correct_hash:
            print(f"[Shinobi Super] Fixing password hash from {password_type} (was wrong type)")
            entry['pass'] = correct_hash
            modified = True

    # Ensure tokens array exists with at least one token
    tokens = entry.get('tokens', [])
    if isinstance(tokens, dict):
        tokens = list(tokens.keys())
    if not tokens:
        token = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(40))
        entry['tokens'] = [token]
        modified = True
        print(f"[Shinobi Super] Generated super admin token")
    else:
        token = tokens[0] if isinstance(tokens, list) else list(tokens)[0]

    if modified:
        try:
            with open(super_path, 'w') as f:
                json.dump(super_data, f, indent=2)
            print(f"[Shinobi Super] Updated {super_path}")
            # Shinobi reads super.json only at startup — must restart for new token to work
            print("[Shinobi Super] Restarting Shinobi to load updated super.json...")
            try:
                result = subprocess.run(['pm2', 'restart', 'all'], capture_output=True, text=True, timeout=15, env=_pm2_env())
                if result.returncode == 0:
                    print("[Shinobi Super] Shinobi restarted via pm2")
                else:
                    # Fallback: try restarting the node process directly
                    subprocess.run(['sudo', 'pkill', '-f', 'camera.js'], capture_output=True, timeout=5)
                    print("[Shinobi Super] Sent kill signal to camera.js")
                import time
                time.sleep(3)  # Wait for Shinobi to come back up
            except Exception as restart_err:
                print(f"[Shinobi Super] Failed to restart Shinobi: {restart_err}")
        except Exception as e:
            print(f"[Shinobi Super] Failed to write {super_path}: {e}")

    return token


def setup_shinobi_account(group_key, email, password):
    """Setup Shinobi account using the super admin API.

    Flow:
    1. Ensure super admin token exists in super.json
    2. Create account via /super/<token>/accounts/registerAdmin (Shinobi recognizes immediately)
    3. Login as the new user to get a session token
    4. Create API key via Shinobi's API endpoint (so it shows in UI)
    5. Fallback to DB direct if API methods fail
    """
    log.info(f"Setting up Shinobi account: {email}", extra={"group_key": group_key})
    import string
    import random

    print(f"[Shinobi Setup] Starting setup with group_key={group_key}, email={email}")

    if not group_key:
        return {"success": False, "error": "Group key is required"}
    if not email:
        return {"success": False, "error": "Email is required"}
    if not password:
        return {"success": False, "error": "Password is required"}

    # Step 1: Ensure super admin token
    super_token = ensure_super_admin_token()
    if not super_token:
        super_token = get_shinobi_super_key()
    print(f"[Shinobi Setup] Super token: {'found' if super_token else 'NOT FOUND'}")

    # Step 2: Create account via super admin API (preferred - immediate recognition)
    account_existed = False
    actual_uid = None

    if super_token:
        # Wait for Shinobi to be ready (may have just been restarted by ensure_super_admin_token)
        for wait_attempt in range(6):
            try:
                health_req = urllib.request.Request("http://127.0.0.1:8080/", method='GET')
                health_resp = urllib.request.urlopen(health_req, timeout=5)
                if health_resp.status == 200:
                    break
            except:
                pass
            if wait_attempt < 5:
                print(f"[Shinobi Setup] Waiting for Shinobi to be ready... ({wait_attempt + 1}/6)")
                time.sleep(2)

        register_url = f"http://127.0.0.1:8080/super/{super_token}/accounts/registerAdmin"
        register_data = json.dumps({"data": {
            "mail": email,
            "pass": password,
            "password_again": password,
            "ke": group_key,
            "details": {
                "factorAuth": "0",
                "size": "10000",
                "days": "5",
                "event_days": "10",
                "log_days": "10",
                "max_camera": "20",
                "permissions": "all",
                "use_admin": "1",
                "lang": "pt"
            }
        }}).encode()

        try:
            req = urllib.request.Request(register_url, data=register_data, headers={'Content-Type': 'application/json'})
            response = urllib.request.urlopen(req, timeout=30)
            result = json.loads(response.read().decode())
            print(f"[Shinobi Setup] registerAdmin response: ok={result.get('ok')}, msg={result.get('msg', '')}")

            if result.get('ok'):
                user_info = result.get('user', {})
                actual_uid = user_info.get('uid', '')
                print(f"[Shinobi Setup] Account created via super API: uid={actual_uid}")
            elif 'already exists' in str(result.get('msg', '')).lower() or 'in use' in str(result.get('msg', '')).lower():
                account_existed = True
                print(f"[Shinobi Setup] Account already exists (email in use)")
            elif 'key exists' in str(result.get('msg', '')).lower():
                account_existed = True
                print(f"[Shinobi Setup] Account already exists (group key in use)")
            else:
                print(f"[Shinobi Setup] registerAdmin failed: {result.get('msg')}")
        except Exception as e:
            print(f"[Shinobi Setup] registerAdmin exception: {e}")

    # If super API failed and account doesn't exist, return error
    if not actual_uid and not account_existed:
        return {"success": False, "error": "Failed to create Shinobi account via super admin API. Check super.json token and Shinobi status."}

    # Step 3: Login as user (with retry for newly created accounts)
    login_url = "http://127.0.0.1:8080/?json=true"
    login_data = json.dumps({"mail": email, "pass": password, "machineID": "gravae-agent"}).encode()

    verified_user_id = None
    verified_group_key = None
    session_token = None
    login_error = None

    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(2)
                print(f"[Shinobi Setup] Login retry {attempt + 1}/3...")

            req = urllib.request.Request(login_url, data=login_data, headers={'Content-Type': 'application/json'})
            response = urllib.request.urlopen(req, timeout=30)
            result = json.loads(response.read().decode())

            if not result.get('ok', True):
                login_error = "Login returned ok=false"
                continue

            user_data = result.get('$user', {})
            verified_user_id = user_data.get('uid', '')
            verified_group_key = user_data.get('ke', '')
            session_token = user_data.get('auth_token', '')

            if verified_user_id:
                print(f"[Shinobi Setup] Login OK - uid: {verified_user_id}, ke: {verified_group_key}")
                break
            else:
                login_error = "Login response missing user ID"

        except Exception as e:
            login_error = str(e)
            print(f"[Shinobi Setup] Login attempt {attempt + 1} failed: {e}")

    if not verified_user_id:
        if account_existed:
            return {"success": False, "error": f"Account exists but login failed - wrong password? Error: {login_error}"}
        return {"success": False, "error": f"Login failed after account creation: {login_error}"}

    if verified_group_key and verified_group_key != group_key:
        return {
            "success": False,
            "error": f"Account exists with different group_key ({verified_group_key}). Use '{verified_group_key}' or different email.",
            "existingGroupKey": verified_group_key
        }

    # Step 4: Create API key via Shinobi's API (shows in UI)
    api_key = None

    if session_token:
        api_add_url = f"http://127.0.0.1:8080/{session_token}/api/{verified_group_key}/add"
        api_data = json.dumps({
            "data": {
                "ip": "0.0.0.0",
                "details": {
                    "treatAsSub": "0", "permissionSet": "", "monitorsRestricted": "0",
                    "monitorPermissions": {},
                    "auth_socket": "1", "create_api_keys": "1", "edit_user": "1",
                    "edit_permissions": "1", "get_monitors": "1", "edit_monitors": "1",
                    "control_monitors": "1", "get_logs": "1", "watch_stream": "1",
                    "watch_snapshot": "1", "watch_videos": "1", "delete_videos": "1",
                    "view_monitor": "1", "edit_monitor": "1", "view_events": "1",
                    "delete_events": "1", "monitor_create": "1", "monitor_edit": "1",
                    "monitor_delete": "1", "video_delete": "1", "event_delete": "1",
                    "log_view": "1", "get_alarms": "1", "edit_alarms": "1"
                }
            }
        }).encode()

        try:
            req = urllib.request.Request(api_add_url, data=api_data, headers={'Content-Type': 'application/json'})
            response = urllib.request.urlopen(req, timeout=30)
            resp_text = response.read().decode()
            result = json.loads(resp_text)
            print(f"[Shinobi Setup] API add response: {resp_text[:200]}")
            # Try multiple response formats (Shinobi versions vary)
            api_key = (
                result.get('api', {}).get('code', '') or
                result.get('key', '') or
                result.get('code', '') or
                result.get('api', {}).get('key', '')
            )
            if api_key:
                print(f"[Shinobi Setup] API key created via Shinobi API: {api_key[:8]}...")
            else:
                print(f"[Shinobi Setup] API key creation returned OK but no key found in response")
        except Exception as e:
            print(f"[Shinobi Setup] API key via Shinobi API failed: {e}")

    if api_key:
        status_msg = "verified (existing)" if account_existed else "created"
        return {
            "success": True,
            "groupKey": verified_group_key or group_key,
            "apiKey": api_key,
            "userId": verified_user_id,
            "superToken": super_token,
            "message": f"Account {status_msg}, API key generated"
        }

    return {"success": False, "error": "Could not create API key via Shinobi API. Login succeeded but API key creation failed."}

def cleanup_shinobi(group_key, email, password):
    """Delete all monitors and API keys for a group, optionally delete user"""
    import urllib.error

    if not group_key or not email or not password:
        return {"success": False, "error": "groupKey, email and password required"}

    login_url = "http://127.0.0.1:8080/?json=true"
    login_data = json.dumps({"mail": email, "pass": password, "machineID": "gravae-agent"}).encode()

    try:
        req = urllib.request.Request(login_url, data=login_data, headers={'Content-Type': 'application/json'})
        response = urllib.request.urlopen(req, timeout=30)
        result = json.loads(response.read().decode())

        user_data = result.get('$user', {})
        session_token = user_data.get('auth_token', '')
        verified_group_key = user_data.get('ke', '')

        if not session_token:
            return {"success": False, "error": "Could not login to Shinobi"}

        if verified_group_key != group_key:
            return {"success": False, "error": f"Group key mismatch: expected {group_key}, got {verified_group_key}"}

    except Exception as e:
        return {"success": False, "error": f"Login failed: {str(e)}"}

    deleted_monitors = []
    errors = []

    try:
        monitors_url = f"http://127.0.0.1:8080/{session_token}/monitor/{group_key}"
        req = urllib.request.Request(monitors_url)
        response = urllib.request.urlopen(req, timeout=30)
        monitors = json.loads(response.read().decode())

        print(f"[Shinobi Cleanup] Found {len(monitors)} monitors to delete")

        for monitor in monitors:
            if not isinstance(monitor, dict):
                continue
            mid = monitor.get('mid', '')
            if mid:
                try:
                    delete_url = f"http://127.0.0.1:8080/{session_token}/configureMonitor/{group_key}/{mid}/delete"
                    req = urllib.request.Request(delete_url, method='POST')
                    urllib.request.urlopen(req, timeout=30)
                    deleted_monitors.append(mid)
                    print(f"[Shinobi Cleanup] Deleted monitor {mid}")
                except Exception as e:
                    errors.append(f"monitor {mid}: {str(e)}")
    except Exception as e:
        errors.append(f"list monitors: {str(e)}")

    db_config = get_shinobi_db_config()
    user_deleted = False
    if db_config:
        try:
            sql = f"DELETE FROM API WHERE ke = '{group_key}';"
            result = subprocess.run([
                'mysql',
                '-u', db_config.get('user', 'majesticflame'),
                f"-p{db_config.get('password', '')}",
                '-h', db_config.get('host', 'localhost'),
                db_config.get('database', 'ccio'),
                '-e', sql
            ], capture_output=True, text=True, timeout=10)

            if result.returncode == 0:
                print(f"[Shinobi Cleanup] Deleted API keys for group {group_key}")
            else:
                errors.append(f"delete API keys: {result.stderr}")
        except Exception as e:
            errors.append(f"delete API keys: {str(e)}")

        try:
            sql = f"DELETE FROM Users WHERE ke = '{group_key}' AND mail = '{email}';"
            result = subprocess.run([
                'mysql',
                '-u', db_config.get('user', 'majesticflame'),
                f"-p{db_config.get('password', '')}",
                '-h', db_config.get('host', 'localhost'),
                db_config.get('database', 'ccio'),
                '-e', sql
            ], capture_output=True, text=True, timeout=10)

            if result.returncode == 0:
                print(f"[Shinobi Cleanup] Deleted user {email} for group {group_key}")
                user_deleted = True
            else:
                errors.append(f"delete user: {result.stderr}")
        except Exception as e:
            errors.append(f"delete user: {str(e)}")

    return {
        "success": len(errors) == 0,
        "deletedMonitors": deleted_monitors,
        "userDeleted": user_deleted,
        "errors": errors if errors else None,
    }

# === Cloudflare Tunnel ===
def install_cloudflared():
    result = subprocess.run(['which', 'cloudflared'], capture_output=True)
    if result.returncode != 0:
        try:
            arch = subprocess.run(['dpkg', '--print-architecture'], capture_output=True, text=True).stdout.strip()
            # Select correct package for architecture
            if arch == 'arm64':
                url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64.deb'
            elif arch == 'armhf':
                url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm.deb'
            else:
                url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb'
            subprocess.run(['curl', '-L', '--output', '/tmp/cloudflared.deb', url], check=True)
            subprocess.run(['sudo', 'dpkg', '-i', '/tmp/cloudflared.deb'], check=True)
        except Exception as e:
            return {"success": False, "error": str(e)}
    return {"success": True}

def setup_quick_tunnel():
    subprocess.run(['pkill', '-f', 'cloudflared.*tunnel'], capture_output=True)
    time.sleep(2)

    shinobi_url = agent_url = None

    try:
        with open('/tmp/cf_shinobi.log', 'w') as log:
            subprocess.Popen(['cloudflared', 'tunnel', '--url', 'http://127.0.0.1:8080', '--no-autoupdate'], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(15):
            time.sleep(1)
            try:
                with open('/tmp/cf_shinobi.log', 'r') as f:
                    match = re.search(r'https://[a-z0-9-]+\\.trycloudflare\\.com', f.read())
                    if match:
                        shinobi_url = match.group(0)
                        break
            except:
                pass
    except Exception as e:
        return {"success": False, "error": str(e)}

    try:
        with open('/tmp/cf_agent.log', 'w') as log:
            subprocess.Popen(['cloudflared', 'tunnel', '--url', 'http://localhost:8888', '--no-autoupdate'], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(15):
            time.sleep(1)
            try:
                with open('/tmp/cf_agent.log', 'r') as f:
                    match = re.search(r'https://[a-z0-9-]+\\.trycloudflare\\.com', f.read())
                    if match:
                        agent_url = match.group(0)
                        break
            except:
                pass
    except Exception as e:
        return {"success": False, "error": str(e)}

    return {"success": True, "shinobiUrl": shinobi_url or "", "agentUrl": agent_url or ""}

def _fix_cloudflared_service():
    """Apply fixes to cloudflared systemd service:
    - Type=simple (Type=notify times out on slow connections)
    - --protocol http2 (QUIC/UDP often blocked on arena networks)
    """
    svc_path = '/etc/systemd/system/cloudflared.service'
    if not os.path.exists(svc_path):
        return
    try:
        with open(svc_path, 'r') as f:
            content = f.read()
        modified = False
        if 'Type=notify' in content:
            content = content.replace('Type=notify', 'Type=simple')
            modified = True
        if 'tunnel run' in content and '--protocol http2' not in content:
            content = content.replace('tunnel run', 'tunnel --protocol http2 run')
            modified = True
        if modified:
            with open(svc_path, 'w') as f:
                f.write(content)
            subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
            print("[Tunnel] Applied systemd fixes: Type=simple, --protocol http2")
    except Exception as e:
        print(f"[Tunnel] Failed to fix cloudflared service: {e}")

def _enable_phoenix_after_tunnel():
    """Enable Phoenix daemon after tunnel is confirmed running"""
    try:
        # Remove install kill switch
        if os.path.exists('/etc/gravae/no_reboot'):
            os.remove('/etc/gravae/no_reboot')
        subprocess.run(['sudo', 'systemctl', 'unmask', 'gravae-phoenix'], capture_output=True)
        subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
        subprocess.run(['sudo', 'systemctl', 'enable', 'gravae-phoenix'], capture_output=True)
        subprocess.run(['sudo', 'systemctl', 'restart', 'gravae-phoenix'], capture_output=True)
        print("[Tunnel] Phoenix enabled after tunnel setup")
    except Exception as e:
        print(f"[Tunnel] Failed to enable Phoenix: {e}")

def run_tunnel_with_token(tunnel_token, tunnel_name='custom-tunnel'):
    """Run cloudflared with a token (ingress configured via Cloudflare API)"""
    install_result = install_cloudflared()
    if not install_result.get('success'):
        return install_result

    subprocess.run(['sudo', 'systemctl', 'stop', 'cloudflared'], capture_output=True)
    subprocess.run(['pkill', '-f', 'cloudflared'], capture_output=True)
    time.sleep(2)

    try:
        subprocess.run(['sudo', 'cloudflared', 'service', 'uninstall'], capture_output=True)
        time.sleep(1)

        result = subprocess.run(
            ['sudo', 'cloudflared', 'service', 'install', tunnel_token],
            capture_output=True, text=True
        )

        if result.returncode != 0:
            log_path = f'/tmp/cf_{tunnel_name}.log'
            with open(log_path, 'w') as log:
                subprocess.Popen(
                    ['cloudflared', 'tunnel', 'run', '--token', tunnel_token],
                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True
                )
            time.sleep(5)
            pgrep = subprocess.run(['pgrep', '-f', 'cloudflared.*tunnel'], capture_output=True)
            if pgrep.returncode != 0:
                return {"success": False, "error": "Tunnel failed to start"}
            return {"success": True, "method": "manual", "log": log_path}
        else:
            # Apply Type=simple + protocol http2 fixes
            _fix_cloudflared_service()
            subprocess.run(['sudo', 'systemctl', 'restart', 'cloudflared'], capture_output=True)
            time.sleep(5)
            status = subprocess.run(['systemctl', 'is-active', 'cloudflared'], capture_output=True, text=True)
            if status.stdout.strip() != 'active':
                # Try one more time
                subprocess.run(['sudo', 'systemctl', 'start', 'cloudflared'], capture_output=True)
                time.sleep(5)
                status = subprocess.run(['systemctl', 'is-active', 'cloudflared'], capture_output=True, text=True)
                if status.stdout.strip() != 'active':
                    return {"success": False, "error": "Tunnel service not active after fixes"}
            # Tunnel is running, enable Phoenix
            _enable_phoenix_after_tunnel()
            return {"success": True, "method": "systemd"}
    except Exception as e:
        return {"success": False, "error": str(e)}

def setup_named_tunnel(tunnel_token, shinobi_hostname, agent_hostname):
    subprocess.run(['sudo', 'systemctl', 'stop', 'cloudflared'], capture_output=True)
    subprocess.run(['pkill', '-f', 'cloudflared'], capture_output=True)
    time.sleep(2)

    try:
        subprocess.run(['sudo', 'cloudflared', 'service', 'uninstall'], capture_output=True)
        time.sleep(1)

        result = subprocess.run(
            ['sudo', 'cloudflared', 'service', 'install', tunnel_token],
            capture_output=True, text=True
        )

        if result.returncode != 0:
            with open('/tmp/cf_named.log', 'w') as log:
                subprocess.Popen(['cloudflared', 'tunnel', 'run', '--token', tunnel_token], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            time.sleep(5)
            pgrep = subprocess.run(['pgrep', '-f', 'cloudflared.*tunnel'], capture_output=True)
            if pgrep.returncode != 0:
                return {"success": False, "error": "Tunnel failed to start"}
        else:
            _fix_cloudflared_service()
            subprocess.run(['sudo', 'systemctl', 'restart', 'cloudflared'], capture_output=True)
            time.sleep(5)
            status = subprocess.run(['systemctl', 'is-active', 'cloudflared'], capture_output=True, text=True)
            if status.stdout.strip() != 'active':
                return {"success": False, "error": "Tunnel service not active"}

        _enable_phoenix_after_tunnel()
        return {"success": True, "shinobiUrl": f"https://{shinobi_hostname}", "agentUrl": f"https://{agent_hostname}"}
    except Exception as e:
        return {"success": False, "error": str(e)}

def setup_cloudflare_tunnel(tunnel_type='quick', tunnel_token=None, shinobi_hostname=None, agent_hostname=None):
    log.info(f"Setting up Cloudflare tunnel: type={tunnel_type}",
             extra={"shinobi_hostname": shinobi_hostname, "agent_hostname": agent_hostname})
    install_result = install_cloudflared()
    if not install_result.get('success'):
        return install_result

    if tunnel_type == 'named' and tunnel_token:
        return setup_named_tunnel(tunnel_token, shinobi_hostname, agent_hostname)
    return setup_quick_tunnel()

# === Discovery (for Import) ===
def get_cloudflared_info():
    """Get information about Cloudflare tunnel installation and configuration"""
    info = {
        "installed": False,
        "running": False,
        "serviceActive": False,
        "tunnelId": None,
        "ingress": [],
        "configPath": None
    }

    result = subprocess.run(['which', 'cloudflared'], capture_output=True, text=True)
    info["installed"] = result.returncode == 0

    if not info["installed"]:
        return info

    status = subprocess.run(['systemctl', 'is-active', 'cloudflared'], capture_output=True, text=True)
    info["serviceActive"] = status.stdout.strip() == 'active'

    pgrep = subprocess.run(['pgrep', '-f', 'cloudflared'], capture_output=True)
    info["running"] = pgrep.returncode == 0

    config_paths = [
        '/etc/cloudflared/config.yml',
        '/root/.cloudflared/config.yml',
        '/home/pi/.cloudflared/config.yml',
        '/home/gravae/.cloudflared/config.yml',
        '/home/replayme/.cloudflared/config.yml'
    ]

    for path in config_paths:
        if os.path.exists(path):
            info["configPath"] = path
            try:
                with open(path, 'r') as f:
                    content = f.read()
                    for line in content.splitlines():
                        if 'tunnel:' in line:
                            parts = line.split(':')
                            if len(parts) > 1:
                                info["tunnelId"] = parts[1].strip()
                        if 'hostname:' in line:
                            parts = line.split(':')
                            if len(parts) > 1:
                                hostname = parts[1].strip()
                                if hostname:
                                    info["ingress"].append(hostname)
            except:
                pass
            break

    try:
        result = subprocess.run(['systemctl', 'cat', 'cloudflared'], capture_output=True, text=True)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if '--token' in line or 'tunnel run' in line:
                    info["configuredViaApi"] = True
                    break
    except:
        pass

    return info

def get_shinobi_info():
    """Get information about Shinobi installation"""
    info = {
        "installed": False,
        "running": False,
        "path": None,
        "port": 8080,
        "groupKey": None,
        "apiKey": None,
        "monitors": [],
        "monitorCount": 0
    }

    shinobi_paths = ['/home/Shinobi', '/opt/shinobi']
    for path in shinobi_paths:
        if os.path.exists(path):
            info["installed"] = True
            info["path"] = path
            break

    if not info["installed"]:
        return info

    try:
        netstat = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        if ':8080' in netstat.stdout:
            info["running"] = True
    except:
        pass

    if not info["running"]:
        pm2_paths = ['/usr/bin/pm2', '/usr/local/bin/pm2', 'pm2']
        for pm2_path in pm2_paths:
            try:
                pm2_check = subprocess.run([pm2_path, 'jlist'], capture_output=True, text=True, timeout=5)
                if pm2_check.returncode == 0 and pm2_check.stdout.strip():
                    pm2_list = json.loads(pm2_check.stdout)
                    for proc in pm2_list:
                        proc_name = proc.get('name', '').lower()
                        if 'shinobi' in proc_name or 'camera' in proc_name:
                            info["running"] = proc.get('pm2_env', {}).get('status') == 'online'
                            break
                    break
            except:
                continue

    conf_path = os.path.join(info["path"] or '/home/Shinobi', 'conf.json')
    if os.path.exists(conf_path):
        try:
            with open(conf_path, 'r') as f:
                conf = json.load(f)
                info["port"] = conf.get('port', 8080)
        except:
            pass

    db_config = get_shinobi_db_config()
    if db_config:
        try:
            sql = "SELECT mid, name, ke FROM Monitors;"
            result = subprocess.run([
                'mysql', '-N', '-B',
                '-u', db_config.get('user', 'majesticflame'),
                f"-p{db_config.get('password', '')}",
                '-h', db_config.get('host', 'localhost'),
                db_config.get('database', 'ccio'),
                '-e', sql
            ], capture_output=True, text=True, timeout=10)

            if result.returncode == 0 and result.stdout.strip():
                for line in result.stdout.strip().splitlines():
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        monitor = {"mid": parts[0], "name": parts[1]}
                        if len(parts) >= 3:
                            monitor["ke"] = parts[2]
                            if not info["groupKey"]:
                                info["groupKey"] = parts[2]
                        info["monitors"].append(monitor)
                info["monitorCount"] = len(info["monitors"])
        except Exception as e:
            print(f"Error getting monitors: {e}")

    if db_config and info["groupKey"]:
        try:
            sql = f"SELECT code FROM API WHERE ke = '{info['groupKey']}' LIMIT 1;"
            result = subprocess.run([
                'mysql', '-N', '-B',
                '-u', db_config.get('user', 'majesticflame'),
                f"-p{db_config.get('password', '')}",
                '-h', db_config.get('host', 'localhost'),
                db_config.get('database', 'ccio'),
                '-e', sql
            ], capture_output=True, text=True, timeout=10)

            if result.returncode == 0 and result.stdout.strip():
                info["apiKey"] = result.stdout.strip()
        except:
            pass

    return info

def get_full_discovery():
    """Get complete system discovery for arena import"""
    return {
        "timestamp": datetime.now().isoformat(),
        "device": {
            "serial": get_device_serial(),
            "model": get_device_model(),
            "hostname": get_hostname(),
            "localIp": get_local_ip(),
            "os": get_os_info(),
            "gpio": get_gpio_info()
        },
        "system": {
            "uptime": get_uptime(),
            "memory": get_memory_info(),
            "cpu": get_cpu_info(),
            "disk": get_disk_info()
        },
        "cloudflare": get_cloudflared_info(),
        "shinobi": get_shinobi_info(),
        "buttonDaemon": {**get_button_daemon_status(), **find_legacy_botao()},
        "agent": {
            "version": VERSION,
            "config": CONFIG
        }
    }

# === Button Daemon ===
def check_button_daemon_deps(script_content=None):
    """Check if dependencies for button daemon are available"""
    issues = []

    # If script is Python, only check for python3 + RPi.GPIO
    if script_content and ('import RPi.GPIO' in script_content or script_content.startswith('#!/usr/bin/env python3')):
        result = subprocess.run(['which', 'python3'], capture_output=True)
        if result.returncode != 0:
            issues.append("python3 nao instalado")
        else:
            # Check if RPi.GPIO (or rpi-lgpio drop-in) is available
            check = subprocess.run(
                ['python3', '-c', 'import RPi.GPIO'],
                capture_output=True, text=True, timeout=10
            )
            if check.returncode != 0:
                issues.append("RPi.GPIO nao instalado (sudo apt install python3-rpi-lgpio ou python3-rpi.gpio)")
        return issues

    # Legacy: Node.js-based daemons
    gpio_info = get_gpio_info()
    recommended = gpio_info.get('recommended_lib', 'pigpio')
    daemon_dir = os.path.dirname(_get_button_daemon_path())

    if recommended == 'gpiomon':
        result = subprocess.run(['which', 'gpiomon'], capture_output=True)
        if result.returncode != 0:
            issues.append("gpiomon nao instalado (sudo apt install gpiod)")
    elif recommended == 'onoff':
        result = subprocess.run(['which', 'node'], capture_output=True)
        if result.returncode != 0:
            issues.append("Node.js nao esta instalado")
        onoff_path = os.path.join(daemon_dir, 'node_modules', 'onoff')
        if not os.path.exists(onoff_path):
            issues.append("Biblioteca 'onoff' nao instalada (npm install onoff)")
    else:
        result = subprocess.run(['which', 'node'], capture_output=True)
        if result.returncode != 0:
            issues.append("Node.js nao esta instalado")
        pigpiod_check = subprocess.run(['pgrep', 'pigpiod'], capture_output=True)
        if pigpiod_check.returncode == 0:
            subprocess.run(['sudo', 'killall', 'pigpiod'], capture_output=True)
            subprocess.run(['sudo', 'rm', '-f', '/var/run/pigpio.pid'], capture_output=True)
        pigpio_path = os.path.join(daemon_dir, 'node_modules', 'pigpio')
        if not os.path.exists(pigpio_path):
            issues.append("Biblioteca 'pigpio' nao instalada (npm install pigpio)")

    return issues

def deploy_button_daemon(script_content):
    try:
        dep_issues = check_button_daemon_deps(script_content)
        if dep_issues:
            return {
                "success": False,
                "error": "Dependencias faltando: " + "; ".join(dep_issues),
                "dependencies": dep_issues
            }

        daemon_dir = os.path.dirname(_get_button_daemon_path())
        os.makedirs(daemon_dir, exist_ok=True)

        # Detect script type: Python or Node.js
        is_python = ('import RPi.GPIO' in script_content or 'cleanup_stale_gpio' in script_content or script_content.startswith('#!/usr/bin/env python3'))

        if is_python:
            script_path = os.path.join(daemon_dir, 'button-daemon.py')
            exec_cmd = f"/usr/bin/python3 -u {script_path}"
            daemon_type = "python"
        else:
            gpio_info = get_gpio_info()
            recommended = gpio_info.get('recommended_lib', 'pigpio')

            if recommended == 'gpiomon':
                script_path = os.path.join(daemon_dir, 'button-daemon.sh')
                exec_cmd = script_path
                daemon_type = "gpiomon"
            else:
                script_path = _get_button_daemon_path()
                exec_cmd = f"/usr/bin/node {script_path}"
                daemon_type = "nodejs"

            # Install npm dependencies if needed (for Node.js scripts only)
            if recommended == 'pigpio':
                pigpio_path = os.path.join(daemon_dir, 'node_modules', 'pigpio')
                if not os.path.exists(pigpio_path):
                    print("[Buttons] pigpio npm module missing, installing...")
                    pkg_json = os.path.join(daemon_dir, 'package.json')
                    if not os.path.exists(pkg_json):
                        subprocess.run(['npm', 'init', '-y'], cwd=daemon_dir, capture_output=True, timeout=10)
                    env = os.environ.copy()
                    env['NODE_OPTIONS'] = '--dns-result-order=ipv4first'
                    subprocess.run(['npm', 'config', 'set', 'prefer-ip-version', '4'],
                        cwd=daemon_dir, capture_output=True, timeout=10)
                    install_result = subprocess.run(
                        ['npm', 'install', 'pigpio'],
                        cwd=daemon_dir, capture_output=True, text=True, timeout=120, env=env
                    )
                    if install_result.returncode != 0:
                        return {
                            "success": False,
                            "error": f"Falha ao instalar pigpio npm: {install_result.stderr[:200]}",
                            "details": install_result.stderr
                        }
                    print("[Buttons] pigpio npm module installed")
            elif recommended == 'onoff':
                onoff_path = os.path.join(daemon_dir, 'node_modules', 'onoff')
                if not os.path.exists(onoff_path):
                    print("[Buttons] onoff npm module missing, installing...")
                    pkg_json = os.path.join(daemon_dir, 'package.json')
                    if not os.path.exists(pkg_json):
                        subprocess.run(['npm', 'init', '-y'], cwd=daemon_dir, capture_output=True, timeout=10)
                    install_result = subprocess.run(
                        ['npm', 'install', 'onoff'],
                        cwd=daemon_dir, capture_output=True, text=True, timeout=120
                    )
                    if install_result.returncode != 0:
                        return {
                            "success": False,
                            "error": f"Falha ao instalar onoff npm: {install_result.stderr[:200]}",
                            "details": install_result.stderr
                        }
                    print("[Buttons] onoff npm module installed")

        # Write the script
        with open(script_path, 'w') as f:
            f.write(script_content)
        os.chmod(script_path, 0o755)

        # Update systemd service
        service_lines = [
            "[Unit]",
            f"Description=Gravae Button Daemon ({daemon_type})",
            "After=network.target",
            "StartLimitIntervalSec=120",
            "StartLimitBurst=5",
            "",
            "[Service]",
            "Type=simple",
        ]
        if is_python:
            # Kill stale GPIO processes before starting (Trixie/lgpio fix: claims persist after SIGKILL)
            service_lines.append('ExecStartPre=/bin/bash -c "for pid in $(lsof -t /dev/gpiochip0 2>/dev/null); do kill -9 $pid 2>/dev/null; done; sleep 1; true"')
        # Only kill pigpiod for pigpio (npm library)
        elif daemon_type == 'nodejs':
            gpio_info = get_gpio_info()
            if gpio_info.get('recommended_lib', 'pigpio') == 'pigpio':
                service_lines.append('ExecStartPre=/bin/bash -c "killall pigpiod 2>/dev/null; rm -f /var/run/pigpio.pid; true"')
                service_lines.append("Environment=PIGPIO_PORT=8889")
        service_lines.extend([
            f"ExecStart={exec_cmd}",
            "Restart=on-failure",
            "RestartSec=15",
            "TimeoutStopSec=10",
            "User=root",
            f"WorkingDirectory={daemon_dir}",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ])
        service_content = "\n".join(service_lines)
        with open('/etc/systemd/system/gravae-buttons.service', 'w') as f:
            f.write(service_content)
        subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)

        restart_result = subprocess.run(
            ['systemctl', 'restart', 'gravae-buttons'],
            capture_output=True,
            text=True
        )

        if restart_result.returncode != 0:
            journal = subprocess.run(
                ['journalctl', '-u', 'gravae-buttons', '-n', '10', '--no-pager'],
                capture_output=True,
                text=True
            )
            error_details = restart_result.stderr or journal.stdout or "Erro desconhecido"
            return {
                "success": False,
                "error": f"Servico nao iniciou: {error_details[:200]}",
                "details": error_details
            }

        time.sleep(2)

        status_result = subprocess.run(
            ['systemctl', 'is-active', 'gravae-buttons'],
            capture_output=True,
            text=True
        )
        is_active = status_result.stdout.strip() == 'active'

        if not is_active:
            journal = subprocess.run(
                ['journalctl', '-u', 'gravae-buttons', '-n', '10', '--no-pager'],
                capture_output=True,
                text=True
            )
            return {
                "success": False,
                "error": "Servico iniciou mas nao esta ativo",
                "details": journal.stdout[:500] if journal.stdout else "Sem logs"
            }

        return {"success": True, "message": "Button daemon deployed and running"}
    except Exception as e:
        return {"success": False, "error": f"Excecao: {str(e)}"}


def find_legacy_botao():
    """Find legacy botao.py script on the filesystem and parse its triggers."""
    import re

    user = CONFIG.get('arenaUser', 'gravae')
    arena_type = CONFIG.get('arenaType', 'gravae')
    type_name = 'Replayme' if arena_type == 'replayme' else 'Gravae'

    # Search common locations (both legacy botao.py and platform button-daemon.py)
    search_paths = [
        f'/home/{user}/Documents/{type_name}/button-daemon.py',
        f'/home/{user}/Documents/Gravae/button-daemon.py',
        f'/home/{user}/Documents/Replayme/button-daemon.py',
        f'/home/{user}/botao.py',
        f'/home/{user}/Documents/{type_name}/botao.py',
        f'/home/{user}/Documents/Gravae/botao.py',
        f'/home/{user}/Documents/Replayme/botao.py',
    ]

    botao_path = None
    botao_content = None
    for path in search_paths:
        if os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    botao_content = f.read()
                botao_path = path
                break
            except Exception:
                continue

    if not botao_content:
        return {"found": False, "triggers": [], "path": None}

    # Parse btn_triggers dict from the script
    # Matches patterns like:   13: ('http://...', 'Quadra 1'),
    triggers = []
    pattern = r'(\d+)\s*:\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]\s*\)'
    for match in re.finditer(pattern, botao_content):
        gpio = int(match.group(1))
        url = match.group(2)
        quadra = match.group(3)
        trigger = {"gpio": gpio, "url": url, "quadra": quadra}
        # Extract monitorId from URL: /motion/{groupKey}/{monitorId}
        mid_match = re.search(r'/motion/[^/]+/([^/?]+)', url)
        if mid_match:
            trigger["monitorId"] = mid_match.group(1)
        triggers.append(trigger)

    return {"found": True, "triggers": triggers, "path": botao_path}


def migrate_legacy_buttons():
    """Migrate legacy botao.py to the standard button-daemon.py service."""
    from datetime import datetime as dt

    legacy = find_legacy_botao()
    if not legacy["found"]:
        return {"success": False, "error": "Nenhum botao.py encontrado no dispositivo"}

    triggers = legacy["triggers"]
    if not triggers:
        return {"success": False, "error": f"botao.py encontrado em {legacy['path']} mas nenhum trigger parseado"}

    user = CONFIG.get('arenaUser', 'gravae')
    arena_type = CONFIG.get('arenaType', 'gravae')
    type_name = 'Replayme' if arena_type == 'replayme' else 'Gravae'
    daemon_dir = f'/home/{user}/Documents/{type_name}'
    daemon_path = os.path.join(daemon_dir, 'button-daemon.py')

    # Build triggers code
    triggers_code = ""
    for t in triggers:
        triggers_code += f"    {t['gpio']}: ('{t['url']}', '{t['quadra']}'),\n"

    # Extract API_KEY and GROUP_KEY from first trigger URL
    api_key = ""
    group_key = ""
    if triggers:
        import re
        url = triggers[0]["url"]
        m = re.match(r'https?://[^/]+/([^/]+)/motion/([^/]+)/', url)
        if m:
            api_key = m.group(1)
            group_key = m.group(2)

    # Generate the standard button-daemon.py script
    script = f'''#!/usr/bin/env python3
"""
Gravae Button Daemon
Migrated from: {legacy["path"]}
Generated: {dt.now().isoformat()}

Uses RPi.GPIO with polling (no pigpiod dependency).
Detects button presses via falling edge on GPIO pins (active LOW with pull-up).
"""

import RPi.GPIO as GPIO
import requests
import time
import os
import signal
import sys
import threading
from datetime import datetime, date

# =========================
# CONFIG
# =========================
COOLDOWN = 1.0          # Cooldown per button (seconds)
DEBOUNCE_TIME = 0.05    # Debounce time (50ms)
POLL_INTERVAL = 0.01    # Polling interval (10ms for fast button detection)
HTTP_TIMEOUT = 5        # HTTP request timeout (seconds)
HEARTBEAT_INTERVAL = 60 # Heartbeat log interval (seconds)
STUCK_LOW_THRESHOLD = 20 # Alert after pin stuck LOW this many seconds

LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
DETAILS_FILE = os.path.join(LOG_DIR, 'button_presses_details.txt')
DAILY_TOTALS_FILE = os.path.join(LOG_DIR, 'button_presses.txt')

# =========================
# SHINOBI CONFIG
# =========================
API_KEY = '{api_key}'
GROUP_KEY = '{group_key}'

# =========================
# BUTTON TRIGGERS: GPIO -> (URL, QUADRA)
# =========================
BTN_TRIGGERS = {{
{triggers_code}}}

# =========================
# GPIO SETUP
# =========================
GPIO.setmode(GPIO.BCM)
GPIO.setwarnings(False)

for pin in BTN_TRIGGERS:
    GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)

# =========================
# STATE
# =========================
button_state = {{pin: GPIO.input(pin) for pin in BTN_TRIGGERS}}
last_change_time = {{pin: 0.0 for pin in BTN_TRIGGERS}}
cooldown_expire = {{pin: 0.0 for pin in BTN_TRIGGERS}}
low_since = {{pin: None for pin in BTN_TRIGGERS}}
button_presses = {{pin: 0 for pin in BTN_TRIGGERS}}
current_day = date.today()
stopping = False
lock = threading.Lock()

# =========================
# HELPERS
# =========================
def ensure_log_dir():
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR, exist_ok=True)

def append_line(filepath, line):
    ensure_log_dir()
    with open(filepath, 'a') as f:
        f.write(line + '\n')

def now_str():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def save_daily_totals(day_to_save):
    parts = []
    total = 0
    for pin in BTN_TRIGGERS:
        count = button_presses[pin]
        if count > 0:
            quadra = BTN_TRIGGERS[pin][1]
            parts.append(f'{{quadra}}: {{count}}')
            total += count
            button_presses[pin] = 0
    line = f'{{day_to_save}} - {{", ".join(parts) + ", " if parts else ""}}Total: {{total}}'
    append_line(DAILY_TOTALS_FILE, line)

def rollover_if_needed():
    global current_day
    today = date.today()
    if today > current_day:
        try:
            save_daily_totals(current_day)
        except Exception as e:
            print(f'[WARN] Falha ao salvar totais: {{e}}')
        current_day = today

# =========================
# HTTP REQUEST (THREADED)
# =========================
def send_request(url, quadra, ts):
    try:
        response = requests.get(url, timeout=HTTP_TIMEOUT)
        print(f'[HTTP] {{ts}} {{quadra}} -> {{response.status_code}}')
    except requests.RequestException as e:
        print(f'[HTTP] {{ts}} {{quadra}} -> ERRO: {{e}}')

# =========================
# BUTTON PRESS HANDLER
# =========================
def on_button_press(pin):
    rollover_if_needed()
    url, quadra = BTN_TRIGGERS[pin]
    ts = now_str()
    button_presses[pin] += 1
    append_line(DETAILS_FILE, f'{{ts}} - {{quadra}}')
    print(f'[PRESS] {{ts}} - {{quadra}} (GPIO{{pin}})')
    t = threading.Thread(target=send_request, args=(url, quadra, ts))
    t.daemon = True
    t.start()

# =========================
# POLLING LOOP
# =========================
def poll_buttons():
    current_time = time.time()
    for pin in BTN_TRIGGERS:
        state = GPIO.input(pin)
        if state != button_state[pin] and (current_time - last_change_time[pin]) > DEBOUNCE_TIME:
            if not state:
                with lock:
                    if current_time >= cooldown_expire[pin]:
                        on_button_press(pin)
                        cooldown_expire[pin] = current_time + COOLDOWN
            button_state[pin] = state
            last_change_time[pin] = current_time
        if state == 0:
            if low_since[pin] is None:
                low_since[pin] = current_time
            elif (current_time - low_since[pin]) >= STUCK_LOW_THRESHOLD:
                quadra = BTN_TRIGGERS[pin][1]
                dur = int(current_time - low_since[pin])
                print(f'[ALERT] {{now_str()}} {{quadra}} (GPIO{{pin}}) stuck LOW ~{{dur}}s')
                low_since[pin] = current_time
        else:
            low_since[pin] = None

# =========================
# HEARTBEAT
# =========================
last_heartbeat = time.time()

def check_heartbeat():
    global last_heartbeat
    now = time.time()
    if now - last_heartbeat >= HEARTBEAT_INTERVAL:
        rollover_if_needed()
        pins_str = ', '.join(str(p) for p in BTN_TRIGGERS)
        print(f'[HB] {{now_str()}} alive | GPIOs: {{pins_str}}')
        last_heartbeat = now

# =========================
# SHUTDOWN
# =========================
def shutdown(signum=None, frame=None):
    global stopping
    if stopping:
        return
    stopping = True
    print('[EXIT] Shutting down...')
    try:
        save_daily_totals(current_day)
    except Exception as e:
        print(f'[WARN] Falha ao salvar totais: {{e}}')
    GPIO.cleanup()
    sys.exit(0)

signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)

# =========================
# MAIN
# =========================
print(f'[INIT] Gravae Button Daemon started')
print(f'[INIT] Buttons: {{len(BTN_TRIGGERS)}}')
print(f'[INIT] GPIOs: {{", ".join(str(p) for p in BTN_TRIGGERS)}}')
print(f'[INIT] Cooldown: {{COOLDOWN}}s | Debounce: {{DEBOUNCE_TIME}}s | Poll: {{POLL_INTERVAL}}s')

try:
    while not stopping:
        poll_buttons()
        check_heartbeat()
        time.sleep(POLL_INTERVAL)
except KeyboardInterrupt:
    shutdown()
except Exception as e:
    print(f'[FATAL] {{e}}')
    shutdown()
'''

    try:
        # Write the new script
        os.makedirs(daemon_dir, exist_ok=True)
        with open(daemon_path, 'w') as f:
            f.write(script)
        os.chmod(daemon_path, 0o755)

        # Create/update systemd service for Python daemon
        service_content = f"""[Unit]
Description=Gravae Button Daemon
After=network.target
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u {daemon_path}
Restart=on-failure
RestartSec=15
TimeoutStopSec=5
User=root
WorkingDirectory={daemon_dir}

[Install]
WantedBy=multi-user.target
"""
        with open('/etc/systemd/system/gravae-buttons.service', 'w') as f:
            f.write(service_content)

        subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)
        subprocess.run(['systemctl', 'enable', 'gravae-buttons'], capture_output=True)

        # Kill legacy botao.py process if running
        subprocess.run(['pkill', '-f', 'botao.py'], capture_output=True)
        time.sleep(1)

        # Start the new service
        subprocess.run(['systemctl', 'restart', 'gravae-buttons'], capture_output=True)
        time.sleep(2)

        # Verify
        status = subprocess.run(['systemctl', 'is-active', 'gravae-buttons'], capture_output=True, text=True)
        is_active = status.stdout.strip() == 'active'

        if not is_active:
            journal = subprocess.run(
                ['journalctl', '-u', 'gravae-buttons', '-n', '10', '--no-pager'],
                capture_output=True, text=True
            )
            return {
                "success": False,
                "error": "Servico migrado mas nao iniciou",
                "triggers": triggers,
                "details": journal.stdout[:500] if journal.stdout else "Sem logs"
            }

        return {
            "success": True,
            "message": f"Migrado {len(triggers)} botoes de {legacy['path']}",
            "triggers": triggers,
            "legacyPath": legacy["path"],
            "newPath": daemon_path,
            "serviceActive": True
        }
    except Exception as e:
        return {"success": False, "error": f"Excecao na migracao: {str(e)}", "triggers": triggers}


# === Cleanup ===
def cleanup_arena(options=None):
    """Clean up arena data from the device"""
    if options is None:
        options = {}

    results = {
        "buttons": None,
        "logs": None,
        "tunnel": None,
        "config": None,
        "phoenix": None,
    }
    errors = []

    # Always stop Phoenix first to prevent reboots during cleanup
    try:
        subprocess.run(['systemctl', 'stop', 'gravae-phoenix'], capture_output=True)
        subprocess.run(['systemctl', 'disable', 'gravae-phoenix'], capture_output=True)
        results["phoenix"] = "stopped"
    except Exception as e:
        errors.append(f"phoenix: {str(e)}")
        results["phoenix"] = "error"

    if options.get('buttons', True):
        try:
            subprocess.run(['systemctl', 'stop', 'gravae-buttons'], capture_output=True)
            subprocess.run(['systemctl', 'disable', 'gravae-buttons'], capture_output=True)
            if os.path.exists(_get_button_daemon_path()):
                os.remove(_get_button_daemon_path())
            results["buttons"] = "cleaned"
        except Exception as e:
            errors.append(f"buttons: {str(e)}")
            results["buttons"] = "error"

    if options.get('logs', True):
        try:
            log_dir = os.path.dirname(_get_button_daemon_path()) + '/logs'
            if os.path.exists(log_dir):
                import shutil
                shutil.rmtree(log_dir)
            results["logs"] = "cleaned"
        except Exception as e:
            errors.append(f"logs: {str(e)}")
            results["logs"] = "error"

    if options.get('tunnel', True):
        try:
            subprocess.run(['pkill', '-f', 'cloudflared'], capture_output=True)
            for f in ['/tmp/cf_shinobi.log', '/tmp/cf_agent.log', '/tmp/cf_named.log']:
                if os.path.exists(f):
                    os.remove(f)
            results["tunnel"] = "stopped"
        except Exception as e:
            errors.append(f"tunnel: {str(e)}")
            results["tunnel"] = "error"

    if options.get('config', True):
        try:
            if os.path.exists(CONFIG_PATH):
                with open(CONFIG_PATH, 'r') as f:
                    config = json.load(f)
                clean_config = {
                    "deviceId": config.get("deviceId"),
                    "arenaType": config.get("arenaType"),
                    "arenaUser": config.get("arenaUser"),
                    "cleanedAt": datetime.now().isoformat(),
                }
                with open(CONFIG_PATH, 'w') as f:
                    json.dump(clean_config, f, indent=2)
            results["config"] = "cleaned"
        except Exception as e:
            errors.append(f"config: {str(e)}")
            results["config"] = "error"

    return {
        "success": len(errors) == 0,
        "results": results,
        "errors": errors if errors else None,
    }

# === Phoenix Integration ===
PHOENIX_LOG_PATH = "/var/log/gravae/phoenix.log"
PHOENIX_ALERT_DB = "/var/log/gravae/alerts.db"

def get_core_voltage():
    """Read core voltage via vcgencmd. Returns float or None."""
    try:
        result = subprocess.run(
            ["vcgencmd", "measure_volts", "core"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            # Output: volt=1.2000V
            value = result.stdout.strip().replace("volt=", "").replace("V", "")
            return round(float(value), 4)
    except:
        pass
    return None

def get_phoenix_status():
    """Get Phoenix daemon status with full system info"""
    status = {
        "running": False,
        "version": "unknown",
        "uptime": None,
        "lastCheck": None,
        "services": {},
        "connectivity": True,
        "resources": {},
        "monitors": []
    }

    try:
        result = subprocess.run(
            ["systemctl", "is-active", "gravae-phoenix"],
            capture_output=True, text=True, timeout=5
        )
        status["running"] = result.stdout.strip() == "active"
    except:
        pass

    # Read actual Phoenix version from script file
    phoenix_script = os.path.join(AGENT_PATH, "phoenix_daemon.py")
    try:
        if os.path.exists(phoenix_script):
            with open(phoenix_script, "r") as f:
                for line in f:
                    if line.strip().startswith("VERSION"):
                        ver = line.split("=", 1)[1].strip().strip('"').strip("'")
                        status["version"] = ver
                        break
    except:
        pass

    services_to_check = [
        ("gravae-agent", "gravae-agent"),
        ("cloudflared", "cloudflared"),
        ("shinobi", "pm2"),
        ("gravae-buttons", "gravae-buttons")
    ]

    for service_name, check_type in services_to_check:
        try:
            if check_type == "pm2":
                # Check port 8080 first (most reliable), fallback to pm2 list
                is_running = False
                try:
                    import urllib.request
                    req = urllib.request.Request("http://127.0.0.1:8080/", method="HEAD")
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        is_running = resp.status < 500
                except:
                    pass
                if not is_running:
                    for pm2_path in ["/usr/local/bin/pm2", "/usr/bin/pm2", "pm2"]:
                        try:
                            result = subprocess.run(
                                ["sudo", pm2_path, "jlist"],
                                capture_output=True, text=True, timeout=10
                            )
                            if result.returncode == 0 and result.stdout.strip():
                                processes = json.loads(result.stdout)
                                is_running = any(
                                    p.get("pm2_env", {}).get("status") == "online"
                                    for p in processes
                                    if p.get("name", "").lower() in ("camera", "shinobi")
                                )
                            break
                        except:
                            continue
                status["services"][service_name] = is_running
            else:
                result = subprocess.run(
                    ["systemctl", "is-active", service_name],
                    capture_output=True, text=True, timeout=5
                )
                status["services"][service_name] = result.stdout.strip() == "active"
        except:
            status["services"][service_name] = False

    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            status["resources"]["temp"] = round(int(f.read().strip()) / 1000, 1)
    except:
        pass

    try:
        with open("/proc/meminfo", "r") as f:
            meminfo = {}
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1])
            total = meminfo.get("MemTotal", 0)
            free = meminfo.get("MemFree", 0) + meminfo.get("Buffers", 0) + meminfo.get("Cached", 0)
            if total > 0:
                status["resources"]["memory"] = round(((total - free) / total) * 100, 1)
    except:
        pass

    try:
        st = os.statvfs("/")
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        if total > 0:
            status["resources"]["disk"] = round(((total - free) / total) * 100, 1)
    except:
        pass

    voltage = get_core_voltage()
    if voltage is not None:
        status["resources"]["voltage"] = voltage

    # Throttling / undervoltage flags from hardware
    try:
        result = subprocess.run(
            ["vcgencmd", "get_throttled"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            throttled_val = int(result.stdout.strip().split("=")[-1], 16)
            status["resources"]["throttled"] = throttled_val
            status["resources"]["undervoltage_now"] = bool(throttled_val & 0x1)
            status["resources"]["undervoltage_boot"] = bool(throttled_val & 0x10000)
    except:
        pass

    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", "8.8.8.8"],
            capture_output=True, timeout=5
        )
        status["connectivity"] = result.returncode == 0
    except:
        status["connectivity"] = False

    # Speed test results from Phoenix ResourceMonitor
    try:
        phoenix_log = "/var/log/gravae/phoenix.log"
        # Read from Phoenix shared state file if available
        speed_file = "/tmp/gravae_speed_test.json"
        if os.path.exists(speed_file):
            with open(speed_file) as f:
                speed_data = json.load(f)
            status["resources"]["download_speed_mbps"] = speed_data.get("speed_mbps")
            status["resources"]["upload_speed_mbps"] = speed_data.get("upload_mbps")
            status["resources"]["slow_internet"] = speed_data.get("slow", False)
            status["resources"]["very_slow"] = speed_data.get("very_slow", False)
    except:
        pass

    try:
        shinobi_conf = get_shinobi_config()
        if shinobi_conf:
            api_key = shinobi_conf.get("apiKey") or CONFIG.get("shinobiApiKey")
            group_key = shinobi_conf.get("groupKey") or CONFIG.get("shinobiGroupKey")

            if api_key and group_key:
                monitors_url = f"http://127.0.0.1:8080/{api_key}/monitor/{group_key}"
                req = urllib.request.Request(monitors_url)
                req.add_header("Accept", "application/json")
                response = urllib.request.urlopen(req, timeout=5)
                monitors_data = json.loads(response.read().decode())

                if isinstance(monitors_data, list):
                    for m in monitors_data[:20]:
                        if not isinstance(m, dict):
                            continue
                        status["monitors"].append({
                            "mid": m.get("mid", ""),
                            "name": m.get("name", m.get("mid", "")),
                            "mode": m.get("mode", "unknown"),
                            "status": m.get("status", "unknown"),
                            "type": m.get("type", "")
                        })
    except Exception as e:
        print(f"Failed to get monitors: {e}")

    # Auditoria aperto -> video (PressToVideoAuditor do Phoenix). O OPS le' isso
    # para virar a anomaly `press_without_video`. Ausente = nao auditado ainda.
    try:
        _pa = "/var/log/gravae/press_audit.json"
        if os.path.exists(_pa):
            with open(_pa) as f:
                status["pressAudit"] = json.load(f)
    except Exception as e:
        print(f"Failed to read press audit status: {e}")

    # Botao disparando sozinho ou preso (ButtonHealthWatcher do Phoenix >= 1.21.0).
    try:
        _bh = "/var/log/gravae/button_health.json"
        if os.path.exists(_bh):
            with open(_bh) as f:
                status["buttonHealth"] = json.load(f)
    except Exception as e:
        print(f"Failed to read button health status: {e}")

    if os.path.exists(PHOENIX_LOG_PATH):
        try:
            with open(PHOENIX_LOG_PATH, "r") as f:
                lines = f.readlines()
                if lines:
                    last_line = lines[-1].strip()
                    try:
                        last_entry = json.loads(last_line)
                        status["lastCheck"] = last_entry.get("timestamp")
                    except:
                        pass
        except:
            pass

    return status

def phoenix_disable():
    """Disable Phoenix daemon - emergency kill switch

    This will:
    1. Create the kill switch file to prevent reboots
    2. Stop the Phoenix service
    3. Disable the service from starting on boot
    """
    result = {
        "success": True,
        "killSwitch": False,
        "serviceStopped": False,
        "serviceDisabled": False,
        "errors": []
    }

    # 1. Create kill switch file
    try:
        os.makedirs("/etc/gravae", exist_ok=True)
        with open("/etc/gravae/no_reboot", "w") as f:
            f.write(f"Phoenix disabled via agent at {datetime.now().isoformat()}\n")
        result["killSwitch"] = True
    except Exception as e:
        result["errors"].append(f"Failed to create kill switch: {e}")
        result["success"] = False

    # 2. Stop the service
    try:
        subprocess.run(["sudo", "systemctl", "stop", "gravae-phoenix"],
                      capture_output=True, timeout=10)
        # Also kill any running process
        subprocess.run(["sudo", "pkill", "-9", "-f", "phoenix_daemon.py"],
                      capture_output=True, timeout=5)
        result["serviceStopped"] = True
    except Exception as e:
        result["errors"].append(f"Failed to stop service: {e}")

    # 3. Disable the service
    try:
        subprocess.run(["sudo", "systemctl", "disable", "gravae-phoenix"],
                      capture_output=True, timeout=10)
        result["serviceDisabled"] = True
    except Exception as e:
        result["errors"].append(f"Failed to disable service: {e}")

    # Verify it's stopped
    try:
        check = subprocess.run(["systemctl", "is-active", "gravae-phoenix"],
                              capture_output=True, text=True, timeout=5)
        result["status"] = check.stdout.strip()
    except:
        result["status"] = "unknown"

    return result

def phoenix_enable():
    """Re-enable Phoenix daemon

    This will:
    1. Remove the kill switch file
    2. Enable the service
    3. Start the Phoenix service
    """
    result = {
        "success": True,
        "killSwitchRemoved": False,
        "serviceEnabled": False,
        "serviceStarted": False,
        "errors": []
    }

    # 1. Remove kill switch file
    try:
        if os.path.exists("/etc/gravae/no_reboot"):
            os.remove("/etc/gravae/no_reboot")
        result["killSwitchRemoved"] = True
    except Exception as e:
        result["errors"].append(f"Failed to remove kill switch: {e}")

    # 2. Enable the service
    try:
        subprocess.run(["sudo", "systemctl", "enable", "gravae-phoenix"],
                      capture_output=True, timeout=10)
        result["serviceEnabled"] = True
    except Exception as e:
        result["errors"].append(f"Failed to enable service: {e}")
        result["success"] = False

    # 3. Start the service
    try:
        subprocess.run(["sudo", "systemctl", "start", "gravae-phoenix"],
                      capture_output=True, timeout=10)
        result["serviceStarted"] = True
    except Exception as e:
        result["errors"].append(f"Failed to start service: {e}")
        result["success"] = False

    # Verify it's running
    try:
        check = subprocess.run(["systemctl", "is-active", "gravae-phoenix"],
                              capture_output=True, text=True, timeout=5)
        result["status"] = check.stdout.strip()
    except:
        result["status"] = "unknown"

    return result

def get_phoenix_alerts(limit=50, pending_only=True):
    """Get Phoenix alerts from database"""
    alerts = []

    if not os.path.exists(PHOENIX_ALERT_DB):
        return {"alerts": [], "total": 0}

    try:
        import sqlite3
        conn = sqlite3.connect(PHOENIX_ALERT_DB)
        cursor = conn.cursor()

        if pending_only:
            cursor.execute(
                "SELECT id, timestamp, type, severity, message, details FROM alerts WHERE synced = 0 ORDER BY id DESC LIMIT ?",
                (limit,)
            )
        else:
            cursor.execute(
                "SELECT id, timestamp, type, severity, message, details FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,)
            )

        for row in cursor:
            alerts.append({
                "id": row[0],
                "timestamp": row[1],
                "type": row[2],
                "severity": row[3],
                "message": row[4],
                "details": json.loads(row[5]) if row[5] else None
            })

        cursor.execute("SELECT COUNT(*) FROM alerts WHERE synced = 0")
        total = cursor.fetchone()[0]

        conn.close()
        return {"alerts": alerts, "total": total}

    except Exception as e:
        return {"alerts": [], "total": 0, "error": str(e)}

def mark_phoenix_alerts_synced(alert_ids):
    """Mark alerts as synced"""
    if not alert_ids or not os.path.exists(PHOENIX_ALERT_DB):
        return False

    try:
        import sqlite3
        conn = sqlite3.connect(PHOENIX_ALERT_DB)
        placeholders = ",".join("?" * len(alert_ids))
        conn.execute(f"UPDATE alerts SET synced = 1 WHERE id IN ({placeholders})", alert_ids)
        conn.commit()
        conn.close()
        return True
    except:
        return False

def get_phoenix_logs(lines=100):
    """Get recent Phoenix log entries"""
    logs = []

    if not os.path.exists(PHOENIX_LOG_PATH):
        return {"logs": [], "error": "Log file not found"}

    try:
        with open(PHOENIX_LOG_PATH, "r") as f:
            all_lines = f.readlines()
            recent_lines = all_lines[-lines:] if len(all_lines) > lines else all_lines

            for line in recent_lines:
                line = line.strip()
                if line:
                    try:
                        entry = json.loads(line)
                        logs.append(entry)
                    except:
                        logs.append({"raw": line})

        return {"logs": logs}
    except Exception as e:
        return {"logs": [], "error": str(e)}

def get_phoenix_history(days=10):
    """Get persisted offline events from Phoenix's offline_events table.

    Phoenix v1.14.2+ writes a row every time connectivity transitions. Rows
    left with end_at=NULL across a Phoenix restart are backfilled as
    cause='power' (Pi rebooted = only way Phoenix exits without a clean
    mark_online). The OPS ticket Device tab consumes this via
    /api/tickets/offline-history/[id]?days=N.
    """
    try:
        days = max(1, min(30, int(days)))
    except (TypeError, ValueError):
        days = 10

    if not os.path.exists(PHOENIX_ALERT_DB):
        return {"events": [], "days": days, "note": "phoenix alert db not present yet"}

    try:
        import sqlite3
        from datetime import datetime, timedelta
        conn = sqlite3.connect(PHOENIX_ALERT_DB)
        # Table exists only when Phoenix v1.14.2+ has run at least once.
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='offline_events'"
        )
        if cur.fetchone() is None:
            conn.close()
            return {
                "events": [],
                "days": days,
                "note": "offline_events table not yet created — phoenix may still be on pre-1.14.2",
            }

        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        cursor = conn.execute(
            "SELECT start_at, end_at, cause, evidence FROM offline_events "
            "WHERE start_at >= ? ORDER BY id DESC",
            (cutoff,),
        )
        events = []
        for start_at, end_at, cause, evidence in cursor:
            duration = None
            if end_at:
                try:
                    duration = (datetime.fromisoformat(end_at)
                                - datetime.fromisoformat(start_at)).total_seconds()
                except Exception:
                    duration = None
            events.append({
                "startAt": start_at,
                "endAt": end_at,
                "durationSeconds": duration,
                "cause": cause or "unknown",
                "evidence": evidence,
            })
        conn.close()
        return {"events": events, "days": days}
    except Exception as e:
        return {"events": [], "days": days, "error": str(e)}


def get_button_history():
    """Get recent button press history from Shinobi events and button daemon logs"""
    button_presses = []

    # --- Source 1: Shinobi events (motion triggers from button daemon) ---
    try:
        shinobi_conf = get_shinobi_config()
        if shinobi_conf.get("apiKey") and shinobi_conf.get("groupKey"):
            api_key = shinobi_conf["apiKey"]
            group_key = shinobi_conf["groupKey"]

            monitors_url = f"http://127.0.0.1:8080/{api_key}/monitor/{group_key}"
            try:
                req = urllib.request.Request(monitors_url)
                response = urllib.request.urlopen(req, timeout=5)
                monitors = json.loads(response.read().decode())

                for monitor in monitors[:10]:
                    if not isinstance(monitor, dict):
                        continue
                    mid = monitor.get("mid", "")
                    mname = monitor.get("name", mid)

                    events_url = f"http://127.0.0.1:8080/{api_key}/events/{group_key}/{mid}"
                    try:
                        req = urllib.request.Request(events_url)
                        response = urllib.request.urlopen(req, timeout=5)
                        events = json.loads(response.read().decode())

                        for event in events[:5]:
                            details = event.get("details") or {}
                            reason = details.get("reason", "")
                            plug = details.get("plug", "")
                            if reason in ("motion", "recording", "object", ""):
                                button_presses.append({
                                    "monitor": mname,
                                    "monitorId": mid,
                                    "timestamp": event.get("time", ""),
                                    "action": reason or "triggered",
                                    "type": "shinobi_event",
                                    "gpio": plug if plug.startswith("GPIO") else "",
                                })
                    except:
                        pass
            except Exception as e:
                print(f"Failed to get Shinobi events: {e}")
    except:
        pass

    # --- Source 2: Button daemon detail logs (plain text) ---
    # The button daemon writes: "2024-02-08 14:30:22 - Cancha 1"
    # or with arrow format: "2024-02-08 14:30:22 - Btn1 -> [Cancha 1, Cancha 2]"
    daemon_dir = os.path.dirname(_get_button_daemon_path())
    detail_log_paths = [
        os.path.join(daemon_dir, "logs", "button_presses_details.txt"),
        "/home/Gravae/Documents/Gravae/logs/button_presses_details.txt",
        "/home/gravae/Documents/Gravae/logs/button_presses_details.txt",
        "/home/pi/Documents/Gravae/logs/button_presses_details.txt",
    ]

    for log_path in detail_log_paths:
        if os.path.exists(log_path):
            try:
                with open(log_path, "r") as f:
                    lines = f.readlines()[-50:]
                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                        # Parse formats:
                        # New: "2024-02-08 14:30:22 - GPIO21 - Cancha 1, Cancha 2"
                        # Old: "2024-02-08 14:30:22 - Cancha 1"
                        # Arrow: "2024-02-08 14:30:22 - Btn1 -> [Cancha 1, Cancha 2]"
                        parts = line.split(" - ")
                        if len(parts) >= 3:
                            # New format with GPIO
                            timestamp = parts[0].strip()
                            gpio_part = parts[1].strip()
                            monitor_part = " - ".join(parts[2:]).strip()
                            button_presses.append({
                                "monitor": monitor_part,
                                "monitorId": "",
                                "timestamp": timestamp,
                                "action": "pressed",
                                "type": "button_daemon",
                                "gpio": gpio_part if gpio_part.startswith("GPIO") else "",
                            })
                        elif len(parts) == 2:
                            # Old format without GPIO
                            timestamp = parts[0].strip()
                            monitor_part = parts[1].strip()
                            button_presses.append({
                                "monitor": monitor_part,
                                "monitorId": "",
                                "timestamp": timestamp,
                                "action": "pressed",
                                "type": "button_daemon",
                                "gpio": "",
                            })
            except:
                pass
            break

    # --- Source 3: Legacy JSON log files ---
    legacy_log_paths = [
        "/var/log/gravae/buttons.log",
        "/home/gravae/Documents/Gravae/buttons.log",
        "/home/pi/Documents/Gravae/buttons.log"
    ]

    for log_path in legacy_log_paths:
        if os.path.exists(log_path):
            try:
                with open(log_path, "r") as f:
                    lines = f.readlines()[-50:]
                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                            if entry.get("type") == "button_press":
                                button_presses.append({
                                    "monitor": entry.get("monitor", "unknown"),
                                    "monitorId": entry.get("monitorId", ""),
                                    "timestamp": entry.get("timestamp", ""),
                                    "action": entry.get("action", "pressed"),
                                    "type": "button_daemon",
                                    "gpio": entry.get("gpio", ""),
                                })
                        except:
                            pass
            except:
                pass
            break

    button_presses.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return {"buttonPresses": button_presses[:30]}

# === Camera Discovery ===
def discover_cameras():
    """Discover cameras on the local network using Hikvision SADP, Dahua/Intelbras DHIP, and ONVIF WS-Discovery."""
    import re
    from xml.etree import ElementTree

    results = []
    seen = set()

    # Get local IP to filter out self
    local_ip = ''
    try:
        s_tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_tmp.connect(('8.8.8.8', 80))
        local_ip = s_tmp.getsockname()[0]
        s_tmp.close()
    except:
        pass

    # 1. Hikvision SADP - multicast 239.255.255.250:37020 (runs first for accurate brand)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(5)
        s.bind(('', 37020))
        mreq = struct.pack('4sL', socket.inet_aton('239.255.255.250'), socket.INADDR_ANY)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        probe = '<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>' + str(uuid.uuid4()) + '</Uuid><Types>inquiry</Types></Probe>'
        s.sendto(probe.encode(), ('239.255.255.250', 37020))
        print("[CameraDiscovery] SADP probe sent")
        while True:
            try:
                data, addr = s.recvfrom(4096)
                root = ElementTree.fromstring(data.decode(errors='ignore'))
                ip = root.findtext('IPv4Address', '')
                if ip and ip not in seen:
                    seen.add(ip)
                    results.append({
                        'ip': ip,
                        'brand': 'Hikvision',
                        'model': root.findtext('DeviceDescription', ''),
                        'mac': root.findtext('MAC', '')
                    })
            except socket.timeout:
                break
            except:
                continue
        s.close()
    except Exception as e:
        print(f"[CameraDiscovery] SADP error: {e}")

    # 3. Dahua/Intelbras - broadcast 255.255.255.255:37810
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(5)
        s.bind(('', 0))
        header = struct.pack('<IIIIII', 0x20000000, 0x03, 0, 0, 0, 0)
        s.sendto(header, ('255.255.255.255', 37810))
        print("[CameraDiscovery] Dahua DHIP probe sent")
        while True:
            try:
                data, addr = s.recvfrom(4096)
                ip = addr[0]
                if ip not in seen and not ip.startswith('127.') and ip != local_ip:
                    seen.add(ip)
                    model = ''
                    mac = ''
                    try:
                        payload = data[32:].decode(errors='ignore')
                        if '{' in payload:
                            info = json.loads(payload[payload.index('{'):])
                            model = info.get('DeviceType', '')
                            mac = info.get('MAC', info.get('Mac', ''))
                    except:
                        pass
                    results.append({
                        'ip': ip,
                        'brand': 'Dahua/Intelbras',
                        'model': model,
                        'mac': mac
                    })
            except socket.timeout:
                break
            except:
                continue
        s.close()
    except Exception as e:
        print(f"[CameraDiscovery] Dahua error: {e}")

    sadp_dhip_count = len(results)

    # 3. ONVIF WS-Discovery - multicast 239.255.255.250:3702 (catches anything SADP/DHIP missed)
    try:
        probe_uuid = str(uuid.uuid4())
        ws_probe = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
            ' xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
            ' xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"'
            ' xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof">'
            '<soap:Header>'
            '<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
            '<wsa:MessageID>urn:uuid:' + probe_uuid + '</wsa:MessageID>'
            '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
            '</soap:Header>'
            '<soap:Body>'
            '<wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe>'
            '</soap:Body>'
            '</soap:Envelope>'
        )
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
        s.settimeout(5)
        s.bind(('', 0))
        s.sendto(ws_probe.encode(), ('239.255.255.250', 3702))
        print("[CameraDiscovery] ONVIF WS-Discovery probe sent")
        while True:
            try:
                data, addr = s.recvfrom(65535)
                ip = addr[0]
                if ip in seen or ip == local_ip or ip.startswith('127.'):
                    continue
                resp = data.decode(errors='ignore')
                xaddrs_match = re.search(r'XAddrs[^>]*>([^<]+)', resp)
                if xaddrs_match:
                    xaddrs = xaddrs_match.group(1)
                    ip_matches = re.findall(r'https?://(\d+\.\d+\.\d+\.\d+)', xaddrs)
                    for found_ip in ip_matches:
                        if found_ip not in seen and found_ip != local_ip:
                            seen.add(found_ip)
                            # Detect brand - check for Hikvision indicators first
                            brand = 'IP Camera'
                            resp_lower = resp.lower()
                            scopes_text = ''
                            scopes_match = re.search(r'Scopes[^>]*>([^<]+)', resp)
                            if scopes_match:
                                scopes_text = scopes_match.group(1).lower()
                            all_text = resp_lower + ' ' + scopes_text
                            # Hikvision check (including OEM like Intelbras-Hikvision)
                            if 'hikvision' in all_text or 'hikdigital' in all_text or 'hik' in scopes_text:
                                brand = 'Hikvision'
                            elif 'dahua' in all_text:
                                brand = 'Dahua/Intelbras'
                            elif 'intelbras' in all_text:
                                brand = 'Intelbras'
                            elif 'axis' in all_text:
                                brand = 'Axis'
                            # Extract model from hardware scope
                            model = ''
                            if scopes_match:
                                hw_match = re.search(r'hardware/([^\s]+)', scopes_match.group(1))
                                if hw_match:
                                    model = hw_match.group(1)
                            results.append({
                                'ip': found_ip,
                                'brand': brand,
                                'model': model,
                                'mac': ''
                            })
                elif ip not in seen:
                    seen.add(ip)
                    results.append({
                        'ip': ip,
                        'brand': 'IP Camera',
                        'model': '',
                        'mac': ''
                    })
            except socket.timeout:
                break
            except:
                continue
        s.close()
        print(f"[CameraDiscovery] ONVIF found {len(results) - sadp_dhip_count} additional devices")
    except Exception as e:
        print(f"[CameraDiscovery] ONVIF error: {e}")

    print(f"[CameraDiscovery] Total found: {len(results)} cameras")
    return {"success": True, "cameras": results}

# === CropMode (gravacao por falha da botoeira) ===
# O modulo vem junto com o agente desde a 4.3.0, mas so age quando o OPS manda:
# atualizar o agente nao instala venv nem liga servico. Import tardio para um
# crop_mode.py ausente/quebrado nunca derrubar o agente.
CROP_MODE_STATUS_BY_CODE = {
    'INVALID_CROP_MODE_REQUEST': 400,
    'CROP_MODE_UNSUPPORTED_PLATFORM': 422,
    'CROP_MODE_NOT_INSTALLED': 409,
    'CROP_MODE_MODEL_MISSING': 409,
    'CROP_MODE_MODEL_OFFSET': 409,
    'CROP_MODE_MODEL_CHECKSUM': 422,
}


def _crop_mode():
    import crop_mode
    return crop_mode


def handle_crop_mode(path, data=None, raw=None, headers=None):
    """Rotas /crop-mode/*. Devolve (payload, status_http). Erros no formato do
    instalador DIRECT: {"errorCode": "...", "detail": "..."}."""
    try:
        module = _crop_mode()
    except Exception as e:
        return {"errorCode": "CROP_MODE_UNAVAILABLE", "detail": f"{type(e).__name__}"}, 503
    try:
        if path == '/crop-mode/status':
            return module.status(VERSION), 200
        if path == '/crop-mode/install-status':
            return {"supported": module.platform_supported(), "installed": module.installed(),
                    "codeCurrent": module.installed() and module.code_current(),
                    "modelPresent": module.model_present(), "service": module.service_state(),
                    "cropModeVersion": module.CROP_MODE_VERSION, "install": module.install_status()}, 200
        if path == '/crop-mode/apply':
            payload = dict(data or {})
            payload.pop('op', None)
            # Servidor HTTP do agente e de uma thread so: espera curta pelo daemon.
            return module.apply(payload, VERSION, wait_seconds=6), 200
        if path == '/crop-mode/install':
            return module.start_install(), 200
        if path == '/crop-mode/model':
            try:
                offset = int((headers or {}).get('X-Crop-Mode-Offset', ''))
            except ValueError:
                offset = -1
            return module.receive_model(offset, raw or b''), 200
    except ValueError as e:
        code = getattr(e, 'code', None) or str(e)
        if not re.fullmatch(r'[A-Z_]{1,80}', code):
            code = 'INVALID_CROP_MODE_REQUEST'
        return {"errorCode": code, "detail": getattr(e, 'detail', None)}, CROP_MODE_STATUS_BY_CODE.get(code, 409)
    except Exception as e:
        log.warning("crop-mode falhou", extra={"path": path, "error": type(e).__name__})
        return {"errorCode": "INSTALL_FAILED", "detail": type(e).__name__}, 500
    return {"errorCode": "NOT_FOUND"}, 404


# === Qualidade da câmera (4.4.0+) ===
# O OPS escolhe o perfil (MAX/FHD/HD) por câmera; o agente aplica na própria
# câmera (ISAPI Hikvision / CGI Intelbras-Dahua) com o IP e login do monitor
# do Shinobi. Import tardio: módulo ausente/quebrado não derruba o agente.
CAMERA_QUALITY_STATUS_BY_CODE = {
    'INVALID_QUALITY': 400,
    'INVALID_CAMERA_REQUEST': 400,
    'MONITOR_NOT_FOUND': 404,
    'CAMERA_HOST_MISSING': 409,
    'CAMERA_NO_CREDENTIALS': 409,
    'CAMERA_BRAND_UNKNOWN': 422,
    'CAMERA_BRAND_UNSUPPORTED': 422,
    'CAMERA_CAPS_UNKNOWN': 422,
    'CAMERA_AUTH_UNSUPPORTED': 422,
    'CAMERA_AUTH_FAILED': 401,
    'CAMERA_REJECTED': 409,
    'CAMERA_UNREACHABLE': 504,
}


def _camera_quality():
    import camera_quality
    return camera_quality


def handle_camera_quality(path, data=None, query=None):
    """Rotas /camera/*. Devolve (payload, status_http); erro = {"errorCode","detail"}."""
    data = data or {}
    query = query or {}
    try:
        module = _camera_quality()
    except Exception as e:
        return {"errorCode": "CAMERA_QUALITY_UNAVAILABLE", "detail": type(e).__name__}, 503
    mid = data.get('mid') if path == '/camera/quality' else (query.get('mid') or [None])[0]
    gk = data.get('groupKey') if path == '/camera/quality' else (query.get('groupKey') or [None])[0]
    if not isinstance(mid, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', mid):
        return {"errorCode": "INVALID_CAMERA_REQUEST", "detail": "mid"}, 400
    try:
        port_raw = data.get('httpPort') if path == '/camera/quality' else (query.get('httpPort') or [None])[0]
        http_port = int(port_raw) if port_raw not in (None, '') else 80
        if not 1 <= http_port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        return {"errorCode": "INVALID_CAMERA_REQUEST", "detail": "httpPort"}, 400
    try:
        current = shinobi_monitor_get(mid, group_key=gk)
        if not current.get('success'):
            return {"errorCode": "MONITOR_NOT_FOUND"}, 404
        monitor = current['monitor']
        if path == '/camera/info':
            brand = (query.get('brand') or [None])[0]
            return module.camera_info(monitor, brand=brand, http_port=http_port), 200
        if path == '/camera/quality':
            result = module.apply_quality(monitor, data.get('quality'), brand=data.get('brand'),
                                          http_port=http_port, allow_reboot=data.get('allowReboot', True) is not False)
            # Resolução nova no meio do stream deixa o ffmpeg/HLS esquisito:
            # reinicia só este monitor. Se a câmera reiniciou, o Shinobi
            # reconecta sozinho quando ela volta.
            if result.get('changed') and not result.get('rebooted') and data.get('restartMonitor', True) is not False:
                restart = shinobi_monitor_restart(mid, group_key=gk)
                result['monitorRestart'] = {k: restart.get(k) for k in ('success', 'errorCode', 'accepted')}
            return result, 200
    except Exception as e:
        code = getattr(e, 'code', None)
        if isinstance(code, str) and re.fullmatch(r'[A-Z_]{1,80}', code):
            detail = getattr(e, 'detail', None)
            return {"errorCode": code, "detail": str(detail)[:200] if detail else None}, CAMERA_QUALITY_STATUS_BY_CODE.get(code, 409)
        log.warning("camera-quality falhou", extra={"path": path, "error": type(e).__name__})
        return {"errorCode": "CAMERA_QUALITY_FAILED", "detail": type(e).__name__}, 500
    return {"errorCode": "NOT_FOUND"}, 404


# === HTTP Handler ===
class AgentHandler(BaseHTTPRequestHandler):
    def _send_json(self, data, status=200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get('Content-Length', 0))

        # Modelo do CropMode: corpo binario, nao passa pelo decode JSON abaixo.
        if path == '/crop-mode/model':
            if length <= 0 or length > 4 * 1024 * 1024:
                self._send_json({"errorCode": "INVALID_CROP_MODE_REQUEST", "detail": "pedaco de 1 B a 4 MiB"}, 400)
                return
            raw = self.rfile.read(length)
            log.info(f"POST {path}", extra={"content_length": length})
            payload, status = handle_crop_mode(path, raw=raw, headers=self.headers)
            self._send_json(payload, status)
            return
        body = self.rfile.read(length).decode() if length else '{}'
        try:
            data = json.loads(body)
        except:
            data = {}

        # Log non-terminal POST requests
        if not path.startswith('/terminal/'):
            log.info(f"POST {path}", extra={"content_length": length})

        # ── Detector de bracos levantados (No-hands) ──────────────────
        # O detector escuta em localhost:8090, porta que NAO tem rota no
        # tunel. O agente e a ponte: e por aqui que o OPS liga, desliga e
        # instala o modo na Pi, como tudo mais que mexe na Raspberry.
        if path.startswith('/hands-up/'):
            if hands_up_module is None:
                self._send_json({"ok": False, "indisponivel": True,
                                 "erro": "hands_up_module ausente nesta Pi",
                                 "detalhe": _HANDS_UP_ERRO}, 503)
                return
            if path == '/hands-up/apply':
                self._send_json(hands_up_module.aplica(data.get('config') or data))
                return
            if path == '/hands-up/install':
                self._send_json(hands_up_module.instala(
                    ops_evento_url=data.get('webhook', ''),
                    nuvem_url=data.get('nuvem', ''),
                    revision=data.get('revision'),
                ))
                return
            if path == '/hands-up/stop':
                self._send_json(hands_up_module.para())
                return

        if path == '/camera/quality':
            payload, status = handle_camera_quality(path, data=data)
            self._send_json(payload, status)
            return

        if path in ('/crop-mode/apply', '/crop-mode/install'):
            payload, status = handle_crop_mode(path, data=data)
            self._send_json(payload, status)
            return

        if path == '/observation/enable':
            secret = data.get('secret')
            ops = data.get('opsUrl')
            if not secret or not ops:
                self._send_json({"error": "secret e opsUrl obrigatorios"}, 400)
                return
            if type(data.get('autoheal', True)) is not bool:
                self._send_json({"error": "autoheal deve ser booleano"}, 400)
                return
            mode = data.get('mode')
            if mode is not None and mode not in observation_mode.MODES:
                self._send_json({"error": "mode deve ser 'semana' ou 'fixo'"}, 400)
                return
            observation_mode.enable(secret, ops, data.get('interval', 45), data.get('until'), data.get('autoheal', True), mode)
            self._send_json({"ok": True, **observation_mode.status()})
            return

        if path == '/observation/disable':
            observation_mode.disable()
            self._send_json({"ok": True, **observation_mode.status()})
            return

        if path == '/terminal/create':
            session_id = create_terminal_session()
            self._send_json({"sessionId": session_id})

        elif path == '/terminal/input':
            session_id = data.get('sessionId')
            input_data = data.get('data', '')
            session = get_terminal_session(session_id)
            if session:
                success = session.write(input_data)
                self._send_json({"success": success})
            else:
                self._send_json({"error": "Session not found"}, 404)

        elif path == '/terminal/resize':
            session_id = data.get('sessionId')
            cols = data.get('cols', 80)
            rows = data.get('rows', 24)
            session = get_terminal_session(session_id)
            if session:
                success = session.resize(cols, rows)
                self._send_json({"success": success})
            else:
                self._send_json({"error": "Session not found"}, 404)

        elif path == '/terminal/close':
            session_id = data.get('sessionId')
            success = close_terminal_session(session_id)
            self._send_json({"success": success})

        elif path == '/update/perform':
            threading.Thread(target=perform_update, daemon=True).start()
            self._send_json({"success": True, "message": "Update started"})

        elif path == '/update/push':
            # Accept script content directly from platform (bypasses GITHUB_RAW_URL)
            script = data.get('script', '')
            filename = data.get('filename', 'gravae_agent.py')
            if not script:
                self._send_json({"success": False, "error": "Script content required"}, 400)
                return
            try:
                import tempfile
                target_path = os.path.join(AGENT_PATH, filename)
                with tempfile.NamedTemporaryFile(mode='w', suffix=f'_{filename}', delete=False) as f:
                    temp_path = f.name
                    f.write(script)
                subprocess.run(['sudo', 'cp', temp_path, target_path], check=True)
                subprocess.run(['sudo', 'chmod', '+x', target_path], check=True)
                os.unlink(temp_path)
                self._send_json({"success": True, "message": f"{filename} updated"})
            except Exception as e:
                self._send_json({"success": False, "error": str(e)})

        elif path == '/update/restart':
            self._send_json({"success": True, "message": "Restarting..."})
            threading.Thread(target=lambda: (time.sleep(1), restart_agent()), daemon=True).start()

        elif path == '/update/rollback':
            # Manual rollback to pre-update version
            backup_exists = os.path.exists(os.path.join(AGENT_PATH, 'gravae_agent.py' + BACKUP_SUFFIX))
            if not backup_exists:
                self._send_json({"success": False, "error": "No backup found to rollback to"})
            else:
                restored = _restore_from_backup()
                if restored:
                    self._send_json({"success": True, "message": f"Rolled back {len(restored)} files. Restarting...", "restored": restored})
                    threading.Thread(target=lambda: (time.sleep(1), restart_agent()), daemon=True).start()
                else:
                    self._send_json({"success": False, "error": "Rollback failed - no files restored"})

        elif path == '/shinobi/setup':
            if not data.get('groupKey') or not data.get('email') or not data.get('password'):
                self._send_json({"success": False, "error": "groupKey, email and password required"}, 400)
                return
            result = setup_shinobi_account(data['groupKey'], data['email'], data['password'])
            if result.get('success') and result.get('apiKey') and result.get('groupKey'):
                CONFIG['shinobiApiKey'] = result['apiKey']
                CONFIG['shinobiGroupKey'] = result['groupKey']
                if result.get('userId'):
                    CONFIG['shinobiUserId'] = result['userId']
                save_config()
                print(f"[Shinobi Setup] Saved credentials to config: apiKey={result['apiKey'][:8]}..., groupKey={result['groupKey']}")
            if result.get('success') and data.get('hasAlarmInput'):
                # Persistir: o phoenix lê do device.json pra não vigiar gravae-buttons
                CONFIG['hasAlarmInput'] = True
                save_config()
                print("[Shinobi Setup] hasAlarmInput=True, starting FTP events setup in background...")
                setup_ftp_events_async()
                result['ftpInstalling'] = True
            self._send_json({**result, "deviceId": CONFIG.get('deviceId'), "deviceSerial": get_device_serial()})

        elif path == '/shinobi/cleanup':
            if not data.get('groupKey') or not data.get('email') or not data.get('password'):
                self._send_json({"success": False, "error": "groupKey, email and password required"}, 400)
                return
            result = cleanup_shinobi(data['groupKey'], data['email'], data['password'])
            self._send_json(result)

        elif path == '/shinobi/ftp-setup':
            # Trigger FTP events setup (for alarm input cameras)
            # Can be called directly for retry if the initial setup failed
            CONFIG['hasAlarmInput'] = True
            save_config()
            setup_ftp_events_async()
            self._send_json({"success": True, "message": "FTP setup started in background"})

        # ─── Shinobi monitor config (v3) ─────────────────────────────
        elif path == '/shinobi/monitor/update':
            mid = data.get('mid')
            fields = data.get('fields')
            who = data.get('who')
            gk = data.get('groupKey')
            if not mid or not isinstance(fields, dict):
                self._send_json({"success": False, "error": "mid + fields required"}, 400)
                return
            try:
                self._send_json(shinobi_monitor_update(mid, fields, who, group_key=gk))
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, 500)

        elif path == '/shinobi/monitor/control':
            result = shinobi_monitor_control(data.get('mid'), data.get('action'), group_key=data.get('groupKey'))
            self._send_json(result, 200 if result.get('success') else 409)

        elif path == '/shinobi/monitor/restart':
            mid = data.get('mid')
            gk = data.get('groupKey')
            if not mid:
                self._send_json({"success": False, "error": "mid required"}, 400)
                return
            try:
                self._send_json(shinobi_monitor_restart(mid, group_key=gk))
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, 500)

        elif path == '/shinobi/ftp-status':
            # Check if Shinobi's FTP server is running
            shinobi_dir = _find_shinobi_dir()
            ftp_installed = os.path.exists(os.path.join(shinobi_dir, 'node_modules', 'ftp-srv'))
            conf_path = os.path.join(shinobi_dir, 'conf.json')
            ftp_enabled = False
            try:
                with open(conf_path, 'r') as f:
                    conf = json.load(f)
                    ftp_enabled = conf.get('ftpServer', False) and conf.get('dropInEventServer', False)
            except:
                pass
            # Check if FTP port is listening (default 2121)
            ftp_port_open = False
            try:
                import socket as _sock
                s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                s.settimeout(2)
                s.connect(('127.0.0.1', 2121))
                s.close()
                ftp_port_open = True
            except:
                pass
            self._send_json({
                "ftpInstalled": ftp_installed,
                "ftpEnabled": ftp_enabled,
                "ftpRunning": ftp_port_open,
                "shinobiDir": shinobi_dir,
            })

        elif path == '/phoenix/disable':
            # Emergency endpoint to disable Phoenix daemon and prevent reboots
            result = phoenix_disable()
            self._send_json(result)

        elif path == '/phoenix/enable':
            # Re-enable Phoenix daemon after emergency disable
            result = phoenix_enable()
            self._send_json(result)

        elif path == '/tunnel/setup':
            result = setup_cloudflare_tunnel(
                tunnel_type=data.get('type', 'quick'),
                tunnel_token=data.get('tunnelToken'),
                shinobi_hostname=data.get('shinobiHostname'),
                agent_hostname=data.get('agentHostname')
            )
            self._send_json({**result, "deviceId": CONFIG.get('deviceId'), "deviceSerial": get_device_serial()})

        elif path == '/tunnel/run':
            tunnel_token = data.get('tunnelToken')
            tunnel_name = data.get('tunnelName', 'custom-tunnel')
            if not tunnel_token:
                self._send_json({"success": False, "error": "tunnelToken required"}, 400)
                return
            result = run_tunnel_with_token(tunnel_token, tunnel_name)
            self._send_json(result)

        elif path == '/buttons/migrate-legacy':
            self._send_json(migrate_legacy_buttons())

        elif path == '/buttons/deploy':
            if not data.get('script'):
                self._send_json({"success": False, "error": "Script required"}, 400)
                return
            self._send_json(deploy_button_daemon(data['script']))

        elif path == '/buttons/restart':
            try:
                subprocess.run(['systemctl', 'restart', 'gravae-buttons'], check=True)
                time.sleep(2)
                self._send_json({"success": True, "status": get_button_daemon_status()})
            except Exception as e:
                self._send_json({"success": False, "error": str(e)})

        elif path == '/config/update':
            # Update config with tunnel hostnames (for emergency SSH access, etc.)
            updated = []
            if data.get('shinobiHostname'):
                CONFIG['shinobiHostname'] = data['shinobiHostname']
                updated.append('shinobiHostname')
            if data.get('agentHostname'):
                CONFIG['agentHostname'] = data['agentHostname']
                updated.append('agentHostname')
            if data.get('sshHostname'):
                CONFIG['sshHostname'] = data['sshHostname']
                updated.append('sshHostname')
            if data.get('tunnelId'):
                CONFIG['tunnelId'] = data['tunnelId']
                updated.append('tunnelId')
            if updated:
                save_config()
                self._send_json({"success": True, "updated": updated, "config": CONFIG})
            else:
                self._send_json({"success": False, "error": "No fields to update"}, 400)

        elif path == '/cleanup':
            options = {
                'buttons': data.get('buttons', True),
                'logs': data.get('logs', True),
                'tunnel': data.get('tunnel', True),
                'config': data.get('config', True),
            }
            result = cleanup_arena(options)
            self._send_json(result)

        elif path == '/phoenix/alerts/sync':
            alert_ids = data.get('alertIds', [])
            success = mark_phoenix_alerts_synced(alert_ids)
            self._send_json({"success": success})

        elif path == '/phoenix/status':
            self._send_json(get_phoenix_status())

        elif path == '/phoenix/monitors':
            api_key = data.get('apiKey') or CONFIG.get('shinobiApiKey')
            group_key = data.get('groupKey') or CONFIG.get('shinobiGroupKey')

            if not api_key or not group_key:
                self._send_json({"monitors": [], "error": "No Shinobi credentials available"})
                return

            try:
                shinobi_url = f"http://127.0.0.1:8080/{api_key}/monitor/{group_key}"
                req = urllib.request.Request(shinobi_url, headers={'Accept': 'application/json'})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    monitors_data = json.loads(resp.read().decode())

                monitors = []
                if not isinstance(monitors_data, list):
                    monitors_data = []
                for m in monitors_data:
                    if not isinstance(m, dict):
                        continue
                    mid = m.get('mid', '')
                    name = m.get('name', mid)
                    mode = m.get('mode', 'stop')
                    status = m.get('status', 'unknown')

                    is_online = mode == 'start' and status not in ['died', 'connecting', 'failed', 'error']

                    events = []
                    try:
                        events_url = f"http://127.0.0.1:8080/{api_key}/events/{group_key}/{mid}?limit=5"
                        events_req = urllib.request.Request(events_url, headers={'Accept': 'application/json'})
                        with urllib.request.urlopen(events_req, timeout=5) as events_resp:
                            events_data = json.loads(events_resp.read().decode())
                            for ev in (events_data if isinstance(events_data, list) else []):
                                events.append({
                                    'time': ev.get('time', ''),
                                    'reason': ev.get('reason', ''),
                                    'confidence': ev.get('confidence'),
                                    'plug': ev.get('plug', '')
                                })
                    except:
                        pass

                    monitors.append({
                        'mid': mid,
                        'name': name,
                        'mode': mode,
                        'status': status,
                        'isOnline': is_online,
                        'events': events
                    })

                self._send_json({"monitors": monitors})
            except Exception as e:
                self._send_json({"monitors": [], "error": str(e)})

        elif path == '/network/check-ip':
            # Check if an IP is already in use on the network
            ip = data.get('ip')
            interface = data.get('interface', 'eth0')

            if not ip:
                self._send_json({"success": False, "error": "ip is required"}, 400)
                return

            result = check_ip_conflict(interface, ip)
            self._send_json(result)

        elif path == '/network/configure':
            # Configure static IP or DHCP
            action = data.get('action')  # 'static' or 'dhcp'
            interface = data.get('interface', 'eth0')

            if action == 'static':
                ip = data.get('ip')
                prefix = data.get('prefix', 24)
                gateway = data.get('gateway')
                dns = data.get('dns')

                if not ip or not gateway:
                    self._send_json({"success": False, "error": "ip and gateway are required"}, 400)
                    return

                result = configure_network_static(interface, ip, prefix, gateway, dns)
                self._send_json(result)

            elif action == 'dhcp':
                result = configure_network_dhcp(interface)
                self._send_json(result)

            else:
                self._send_json({"success": False, "error": "action must be 'static' or 'dhcp'"}, 400)

        elif path == '/network/alias':
            # Add or remove IP alias
            action = data.get('action', 'add')  # 'add' or 'remove'
            interface = data.get('interface', 'eth0')
            ip = data.get('ip')
            prefix = data.get('prefix', 24)
            label = data.get('label')  # Optional, like eth0:1

            if not ip:
                self._send_json({"success": False, "error": "ip is required"}, 400)
                return

            if action == 'add':
                result = add_network_alias(interface, ip, prefix, label)
            elif action == 'remove':
                result = remove_network_alias(interface, ip, prefix)
            else:
                self._send_json({"success": False, "error": "action must be 'add' or 'remove'"}, 400)
                return

            self._send_json(result)

        elif path == '/coaching/cleanup':
            email = data.get('email')
            if not email:
                self._send_json({"success": False, "error": "email required"}, 400)
                return
            _cleanup_existing_coaching_account(email)
            self._send_json({"success": True, "email": email})

        elif path == '/coaching/setup-shinobi':
            arena_name = data.get('arenaName', 'unknown')
            if not arena_name:
                self._send_json({"success": False, "error": "arenaName is required"}, 400)
                return
            result = setup_coaching_shinobi(arena_name, password=data.get('password'))
            self._send_json(result)

        elif path.startswith('/coaching/') and _coaching_module:
            _coaching_module.handle_request(self, 'POST', path, data)

        else:
            self._send_json({"error": "Not found"}, 404)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == '/direct/status':
            from device_readiness import public_direct_status
            self._send_json(public_direct_status())
            return

        if path == '/camera/info':
            payload, status = handle_camera_quality(path, query=query)
            self._send_json(payload, status)
            return

        if path in ('/crop-mode/status', '/crop-mode/install-status'):
            payload, status = handle_crop_mode(path)
            self._send_json(payload, status)
            return

        if path == '/hands-up/status':
            if hands_up_module is None:
                self._send_json({"instalado": False, "indisponivel": True,
                                 "erro": "hands_up_module ausente nesta Pi"}, 503)
                return
            self._send_json(hands_up_module.status())
            return

        if path == '/terminal/output':
            session_id = query.get('sessionId', [None])[0]
            session = get_terminal_session(session_id)
            if session:
                output = session.get_output()
                self._send_json({"output": output, "connected": session.running})
            else:
                self._send_json({"error": "Session not found"}, 404)
            return

        if path == '/terminal/status':
            cleanup_old_sessions()
            self._send_json({"activeSessions": len(terminal_sessions)})
            return

        if path == '/update/check':
            self._send_json(check_for_updates())
            return

        if path == '/phoenix/history':
            days = query.get('days', ['10'])[0]
            self._send_json(get_phoenix_history(days))
            return

        if path == '/update/status':
            self._send_json(update_status)
            return

        if path == '/update/version':
            self._send_json({"version": VERSION})
            return

        # ─── Shinobi monitor config (v3) ──────────────────────────────
        if path == '/shinobi/monitor/list':
            gk = query.get('groupKey', [None])[0]
            self._send_json(shinobi_monitor_list(group_key=gk))
            return

        if path == '/shinobi/monitor/get':
            mid = query.get('mid', [None])[0]
            gk = query.get('groupKey', [None])[0]
            if not mid:
                self._send_json({"success": False, "error": "mid required"}, 400)
                return
            self._send_json(shinobi_monitor_get(mid, group_key=gk))
            return

        if path == '/shinobi/monitor/changes':
            try:
                lines_n = int(query.get('limit', ['100'])[0])
                lines_n = max(1, min(lines_n, 1000))
                p = '/var/log/gravae/monitor-changes.log'
                if not os.path.exists(p):
                    self._send_json({"entries": []})
                    return
                with open(p) as f:
                    lines = f.readlines()[-lines_n:]
                entries = []
                for ln in lines:
                    try: entries.append(json.loads(ln))
                    except: pass
                self._send_json({"entries": entries})
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, 500)
            return

        # === Log Endpoints ===
        if path == '/logs':
            lines = int(query.get('lines', ['100'])[0])
            component = query.get('component', [None])[0]
            level = query.get('level', [None])[0]
            source = query.get('source', ['memory'])[0]  # memory or file

            if source == 'file':
                entries = get_log_file_entries(
                    component=component or 'agent', lines=lines
                )
            else:
                entries = get_recent_logs(
                    lines=lines, component=component, level=level
                )
            self._send_json({"entries": entries, "count": len(entries)})
            return

        if path == '/logs/stats':
            self._send_json(get_log_stats())
            return

        if path.startswith('/coaching/') and _coaching_module:
            _coaching_module.handle_request(self, 'GET', path)
            return

        routes = {
            '/': lambda: {"status": "ok", "agent": "gravae", "version": VERSION, "deviceId": CONFIG.get("deviceId"), "deviceSerial": get_device_serial(), "deviceModel": get_device_model()},
            '/health': lambda: {"status": "ok", "agent": "gravae", "version": VERSION},
            '/config': lambda: CONFIG,
            '/system/info': get_full_system_info,
            '/system/memory': get_memory_info,
            '/system/cpu': get_cpu_info,
            '/system/disk': get_disk_info,
            '/system/network': lambda: {"localIp": get_local_ip(), "gateway": get_gateway(), "hostname": get_hostname()},
            '/system/uptime': get_uptime,
            '/network/info': get_network_interfaces,
            '/observation/status': observation_mode.status,
            '/hardware/info': lambda: {"model": get_device_model(), "serial": get_device_serial(), "os": get_os_info(), "gpio": get_gpio_info()},
            '/gpio/info': get_gpio_info,
            '/buttons/status': get_button_daemon_status,
            '/buttons/presses': lambda: get_button_presses(query.get('limit', ['60'])[0]),
            '/buttons/mapping': lambda: {"mapping": get_button_mapping(), "running": get_button_daemon_status().get("running", False)},
            '/buttons/legacy': find_legacy_botao,
            '/update/backup-status': lambda: {
                "hasBackup": os.path.exists(os.path.join(AGENT_PATH, 'gravae_agent.py' + BACKUP_SUFFIX)),
                "updatePending": os.path.exists(UPDATE_FLAG_FILE),
                "updateTimestamp": int(open(UPDATE_FLAG_FILE).read()) if os.path.exists(UPDATE_FLAG_FILE) else None,
                "recoveryTimerActive": subprocess.run(['systemctl', 'is-active', 'gravae-agent-recovery.timer'], capture_output=True, text=True).stdout.strip() == 'active',
            },
            '/discovery': get_full_discovery,
            '/phoenix/status': get_phoenix_status,
            '/phoenix/alerts': get_phoenix_alerts,
            '/phoenix/logs': get_phoenix_logs,
            '/phoenix/monitors': get_phoenix_monitors,
            '/phoenix/buttons': get_button_history,
            '/shinobi/accounts': list_shinobi_accounts,
            '/shinobi/monitors': get_shinobi_monitors,
            '/cameras/discover': discover_cameras
        }
        if path in routes:
            self._send_json(routes[path]())
        else:
            self._send_json({"error": "Not found"}, 404)

    def log_message(self, format, *args):
        # Suppress noisy HTTP request logs (200s) to keep logs clean
        msg = args[0] if args else format
        if '"GET /health' in str(msg) or '"GET / ' in str(msg):
            return  # Skip health checks
        log.debug(f"HTTP {msg}")

def _fix_dangerous_settings():
    """Fix dangerous systemd settings that can cause boot loops.
    Called on every agent startup to undo damage from previous versions.

    Fixes:
    1. RuntimeWatchdogSec in system.conf - hardware watchdog causes infinite reboot on slow RPi
    2. Phoenix service Type=notify - can fail to send sd_notify, blocking service
    3. Cloudflared service Type=notify + missing --protocol http2
    """
    # 1. Remove RuntimeWatchdogSec from system.conf (hardware watchdog is too dangerous on RPi)
    try:
        system_conf = '/etc/systemd/system.conf'
        if os.path.exists(system_conf):
            with open(system_conf, 'r') as f:
                content = f.read()
            if 'RuntimeWatchdogSec=60' in content:
                content = content.replace('RuntimeWatchdogSec=60', '#RuntimeWatchdogSec=off')
                with open('/tmp/system.conf', 'w') as f:
                    f.write(content)
                subprocess.run(['sudo', 'mv', '/tmp/system.conf', system_conf], check=True)
                subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
                print("[Startup] FIXED: Removed dangerous RuntimeWatchdogSec=60 from system.conf")
    except Exception as e:
        print(f"[Startup] Failed to fix system.conf: {e}")

    # 2. Fix Phoenix service (Type=notify → Type=simple, remove WatchdogSec)
    try:
        phoenix_svc = '/etc/systemd/system/gravae-phoenix.service'
        if os.path.exists(phoenix_svc):
            with open(phoenix_svc, 'r') as f:
                content = f.read()
            modified = False
            if 'Type=notify' in content:
                content = content.replace('Type=notify', 'Type=simple')
                modified = True
            # Remove WatchdogSec line entirely
            new_lines = []
            for line in content.splitlines():
                if line.strip().startswith('WatchdogSec='):
                    modified = True
                    continue
                new_lines.append(line)
            if modified:
                with open(phoenix_svc, 'w') as f:
                    f.write('\n'.join(new_lines) + '\n')
                subprocess.run(['sudo', 'systemctl', 'daemon-reload'], capture_output=True)
                print("[Startup] FIXED: Phoenix service → Type=simple, removed WatchdogSec")
    except Exception as e:
        print(f"[Startup] Failed to fix phoenix service: {e}")

    # 3. Fix cloudflared service (Type=notify → Type=simple, add --protocol http2)
    _fix_cloudflared_service()

    # 4. Fix corrupted Shinobi PM2 cwd (coaching install bug)
    # If camera.js has pm_cwd != /home/Shinobi, it crash-loops trying to read
    # /opt/gravae-agent/languages/en_CA.json. Delete + re-register with correct cwd.
    _fix_shinobi_pm2_cwd()


def _fix_shinobi_pm2_cwd():
    """Detect and fix corrupted Shinobi PM2 cwd.

    Bug: phoenix_daemon.py used to call `pm2 start /home/Shinobi/camera.js` without
    cwd=, so the subprocess inherited the agent's cwd (/opt/gravae-agent). PM2 saved
    pm_cwd=/opt/gravae-agent in its dump. Shinobi resolves s.location.languages from
    process.cwd() and crashes trying to read /opt/gravae-agent/languages/en_CA.json.
    """
    try:
        shinobi_dir = None
        for candidate in ['/home/Shinobi', '/opt/Shinobi']:
            if os.path.exists(os.path.join(candidate, 'camera.js')):
                shinobi_dir = candidate
                break
        if not shinobi_dir:
            return

        result = subprocess.run(
            ['pm2', 'jlist'],
            capture_output=True, text=True, timeout=10, env=_pm2_env()
        )
        if result.returncode != 0 or not result.stdout.strip():
            return

        procs = json.loads(result.stdout)
        corrupted = []
        for p in procs:
            name = p.get('name', '')
            if name.lower() not in ('camera', 'cron'):
                continue
            pm2_env = p.get('pm2_env', {}) or {}
            pm_cwd = pm2_env.get('pm_cwd', '')
            if pm_cwd and pm_cwd != shinobi_dir:
                corrupted.append(name)

        if not corrupted:
            return

        print(f"[Startup] FIXED: PM2 cwd corrupted for {corrupted}, re-registering with cwd={shinobi_dir}")

        for name in corrupted:
            subprocess.run(['sudo', 'pm2', 'delete', name], capture_output=True, timeout=10)

        for name in corrupted:
            script = os.path.join(shinobi_dir, f'{name}.js')
            if not os.path.exists(script):
                continue
            subprocess.run(
                ['sudo', 'pm2', 'start', script, '--name', name],
                capture_output=True, timeout=30,
                cwd=shinobi_dir
            )

        subprocess.run(['sudo', 'pm2', 'save'], capture_output=True, timeout=10, cwd=shinobi_dir)
        print(f"[Startup] PM2 cwd fix complete, dump saved")
    except Exception as e:
        print(f"[Startup] Failed to check/fix Shinobi PM2 cwd: {e}")


def _get_shinobi_ffmpeg_binary():
    """Return the ffmpeg binary Shinobi actually runs.

    Shinobi's conf.json may point ffmpegDir at a bundled static build (some
    arenas ship a 4.2.1 static binary on a Debian 12 host, where the system
    ffmpeg is 5.1). Reading the version from /usr/bin/ffmpeg would then pick
    the wrong RTSP timeout flag and kill every monitor on the device.
    """
    try:
        with open('/home/Shinobi/conf.json', 'r') as fh:
            conf = json.load(fh)
        ffmpeg_dir = (conf.get('ffmpegDir') or '').strip()
        if ffmpeg_dir:
            candidate = ffmpeg_dir
            if os.path.isdir(candidate):
                candidate = os.path.join(candidate, 'ffmpeg')
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
            print(f"[Shinobi] conf.json ffmpegDir={ffmpeg_dir} not usable, falling back to /usr/bin/ffmpeg")
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[Shinobi] Could not read Shinobi conf.json: {e}")
    return '/usr/bin/ffmpeg'


def _get_shinobi_ffmpeg_major():
    """Major version of the ffmpeg Shinobi runs, or None if it can't be read.

    Retries up to 3 times to handle slow boot.
    """
    binary = _get_shinobi_ffmpeg_binary()
    for attempt in range(3):
        try:
            result = subprocess.run(
                [binary, '-version'],
                capture_output=True, text=True, timeout=10
            )
            first_line = result.stdout.split('\n')[0] if result.stdout else ''
            match = re.search(r'version\s+(\d+)\.', first_line)
            if match:
                major = int(match.group(1))
                print(f"[Shinobi] FFmpeg {major}.x detected at {binary}")
                return major
            print(f"[Shinobi] Could not parse ffmpeg version: {first_line[:80]}")
        except Exception as e:
            print(f"[Shinobi] ffmpeg version check attempt {attempt+1} failed: {e}")
        if attempt < 2:
            time.sleep(5)
    return None


def _get_ffmpeg_timeout_flag():
    """Detect the correct RTSP timeout flag for the FFmpeg Shinobi runs.
    - FFmpeg < 5: -stimeout (microseconds)
    - FFmpeg >= 5: -timeout (microseconds), -stimeout was removed in 5.0

    Using the wrong one is fatal, in both directions: -stimeout on >= 5 gives
    "Unrecognized option 'stimeout'", and -timeout on 4.x makes the RTSP demuxer
    listen instead of connect ("Unable to open RTSP for listening"). Either way
    ffmpeg never starts and the monitors go to Died.
    """
    major = _get_shinobi_ffmpeg_major()
    if major is not None:
        flag = '-timeout' if major >= 5 else '-stimeout'
        print(f"[Shinobi] Using {flag} for FFmpeg {major}.x")
        return flag
    # Default to -stimeout (safe for Bullseye which is ~70% of devices)
    print("[Shinobi] ffmpeg version detection failed, defaulting to -stimeout")
    return '-stimeout'


def _ensure_shinobi_running():
    """Check if Shinobi PM2 process is running, restart if needed.
    Runs in a background thread on startup with a short delay.

    Order matters: we resurrect FIRST (if empty), then check for pm_cwd
    corruption in the freshly loaded state. The early-startup call from
    _fix_dangerous_settings() runs too early — pm2 God daemon may be cold
    (pm2-root.service failed/not yet resurrected), so jlist returns [] and
    the corruption check has nothing to see. Running the check here, after
    resurrect has had a chance to populate state, catches dumps that were
    saved with bad cwd from older agent versions.
    """
    import time
    time.sleep(10)  # Wait for system to settle
    try:
        result = subprocess.run(
            ['sudo', 'pm2', 'jlist'],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0:
            print("[Shinobi] PM2 not available, skipping health check")
            return

        import json as _json
        processes = _json.loads(result.stdout) if result.stdout.strip() else []
        shinobi_running = False
        for p in processes:
            name = p.get('name', '').lower()
            status = p.get('pm2_env', {}).get('status', '')
            if name in ('shinobi', 'camera'):
                if status == 'online':
                    shinobi_running = True
                else:
                    print(f"[Shinobi] PM2 process '{p.get('name')}' is {status}, restarting...")
                    subprocess.run(['sudo', 'pm2', 'restart', p.get('name')], capture_output=True, timeout=30)
                    shinobi_running = True

        if not shinobi_running and processes:
            # PM2 exists but no Shinobi process found at all - try restart all
            print("[Shinobi] No Shinobi/camera PM2 process found, trying pm2 restart all...")
            subprocess.run(['sudo', 'pm2', 'restart', 'all'], capture_output=True, timeout=30)
        elif not processes:
            # PM2 has no processes - try to resurrect (loads /root/.pm2/dump.pm2)
            print("[Shinobi] PM2 has no processes, trying pm2 resurrect...")
            subprocess.run(['sudo', 'pm2', 'resurrect'], capture_output=True, timeout=30)
            # Give PM2 a moment to boot the resurrected processes before we
            # inspect them for cwd corruption.
            time.sleep(3)

        # Always re-run the cwd corruption check at this point. The early call
        # from _fix_dangerous_settings() runs before pm2 resurrect has loaded
        # anything, so it never sees corrupted state. By the time we're here
        # (10s+ after startup, possibly after an explicit resurrect above), the
        # corrupted dump — if any — is loaded and detectable.
        _fix_shinobi_pm2_cwd()
        _fix_shinobi_detector_field_types()
    except Exception as e:
        print(f"[Shinobi] Health check error: {e}")


def _fix_shinobi_detector_field_types():
    # Shinobi's libs/ffmpeg/builders.js gates detectorStream.m3u8 output with
    # `e.details.detector === '1' && e.details.detector_trigger === '1'`. Some
    # write paths store these as integer 1, so 1 !== '1' fails silently:
    # sip event recording spawns ffmpeg against a nonexistent m3u8 and no MP4
    # ever lands on disk even though motion events are logged.
    try:
        db_config = get_shinobi_db_config()
        if not db_config:
            return

        mysql_env = dict(os.environ)
        mysql_env['MYSQL_PWD'] = db_config.get('password') or ''
        mysql_cmd = [
            'mysql',
            '-u', db_config.get('user', 'majesticflame'),
            '-h', db_config.get('host', '127.0.0.1'),
            db_config.get('database', 'ccio'),
            '-N', '-s', '-e',
        ]

        check_sql = (
            "SELECT COUNT(*) FROM Monitors WHERE "
            "JSON_TYPE(JSON_EXTRACT(details, '$.detector')) = 'INTEGER' OR "
            "JSON_TYPE(JSON_EXTRACT(details, '$.detector_trigger')) = 'INTEGER';"
        )
        check = subprocess.run(mysql_cmd + [check_sql], env=mysql_env,
                               capture_output=True, text=True, timeout=10)
        if check.returncode != 0:
            return  # DB not reachable yet, skip silently
        try:
            affected = int((check.stdout or '0').strip())
        except ValueError:
            return
        if affected == 0:
            return

        fix_sql = (
            "UPDATE Monitors SET details = JSON_REPLACE(details, "
            "'$.detector', JSON_UNQUOTE(JSON_EXTRACT(details, '$.detector')), "
            "'$.detector_trigger', JSON_UNQUOTE(JSON_EXTRACT(details, '$.detector_trigger'))) "
            "WHERE JSON_TYPE(JSON_EXTRACT(details, '$.detector')) = 'INTEGER' "
            "OR JSON_TYPE(JSON_EXTRACT(details, '$.detector_trigger')) = 'INTEGER';"
        )
        result = subprocess.run(mysql_cmd + [fix_sql], env=mysql_env,
                                capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            print(f"[Shinobi] detector type fix UPDATE failed: {result.stderr[:200]}")
            return

        print(f"[Shinobi] FIXED: coerced detector/detector_trigger to string on {affected} monitor(s)")
        # Shinobi only reads monitor details at startup / restart, so the fix
        # only takes effect on the running ffmpeg after we bounce it.
        subprocess.run(['sudo', 'pm2', 'restart', 'camera'],
                       capture_output=True, text=True, timeout=30)
        print("[Shinobi] Restarted camera PM2 so detector stream output picks up the fixed types")
    except Exception as e:
        print(f"[Shinobi] detector type fix error: {e}")


def _fix_mariadb_user_hosts():
    """Ensure MariaDB user 'majesticflame' exists for both 'localhost' and '127.0.0.1'.

    The Shinobi installer creates the user with one host (usually 127.0.0.1), but
    MariaDB treats localhost (Unix socket) and 127.0.0.1 (TCP) as different hosts.
    When skip_name_resolve=ON or reverse DNS is slow/broken, connections via the
    other host fail with Access Denied. This ensures both work.

    Runs on startup with a delay to wait for MariaDB to be ready.
    """
    import time
    time.sleep(15)  # Wait for MariaDB to be ready
    try:
        # Read Shinobi conf.json to get DB credentials
        conf_path = None
        for p in ['/home/Shinobi/conf.json', '/opt/shinobi/conf.json']:
            if os.path.exists(p):
                conf_path = p
                break
        if not conf_path:
            return

        with open(conf_path, 'r') as f:
            conf = json.loads(f.read())
        db = conf.get('db', {})
        db_user = db.get('user', 'majesticflame')
        db_pass = db.get('password', '')
        db_name = db.get('database', 'ccio')

        # Check which hosts already exist for this user
        result = subprocess.run(
            ['sudo', 'mysql', '-u', 'root', '-N', '-e',
             f"SELECT host FROM mysql.user WHERE user='{db_user}';"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return

        existing_hosts = {h.strip() for h in result.stdout.strip().split('\n') if h.strip()}

        needs_fix = False
        for host in ['localhost', '127.0.0.1']:
            if host not in existing_hosts:
                needs_fix = True
                # Build the IDENTIFIED BY clause
                if db_pass:
                    identified = f"IDENTIFIED BY '{db_pass}'"
                else:
                    identified = "IDENTIFIED BY ''"

                sql = f"CREATE USER IF NOT EXISTS '{db_user}'@'{host}' {identified}; GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'{host}';"
                res = subprocess.run(
                    ['sudo', 'mysql', '-u', 'root', '-e', sql],
                    capture_output=True, text=True, timeout=10
                )
                if res.returncode == 0:
                    print(f"[MariaDB] Added user {db_user}@{host}")
                else:
                    print(f"[MariaDB] Failed to add {db_user}@{host}: {res.stderr.strip()}")

        if needs_fix:
            subprocess.run(
                ['sudo', 'mysql', '-u', 'root', '-e', 'FLUSH PRIVILEGES;'],
                capture_output=True, timeout=10
            )
            print("[MariaDB] Flushed privileges")
        else:
            print(f"[MariaDB] User {db_user} already has both localhost and 127.0.0.1 grants")

    except Exception as e:
        print(f"[MariaDB] User host fix error: {e}")


def _fix_shinobi_monitors_stimeout():
    """Add RTSP timeout to all Shinobi monitors to prevent FFmpeg from hanging
    indefinitely when RTSP connections drop. Detects FFmpeg version to use the
    correct flag (-stimeout for FFmpeg <7, -timeout for FFmpeg >=7).
    Uses MySQL JSON_SET to update only the cust_input field.
    Runs in a background thread on startup with a delay to let Shinobi start."""
    import time
    time.sleep(30)  # Wait for Shinobi to be ready

    group_key = CONFIG.get('shinobiGroupKey')
    if not group_key:
        return

    try:
        timeout_flag = _get_ffmpeg_timeout_flag()

        db_config = get_shinobi_db_config()
        if not db_config:
            print("[Shinobi] Cannot read DB config for timeout fix")
            return

        db_name = db_config.get('database', 'ccio')
        env = os.environ.copy()
        if db_config.get('password'):
            env['MYSQL_PWD'] = db_config['password']

        # Count monitors that need the correct timeout flag
        # Matches monitors with no cust_input, empty cust_input, or wrong flag
        check = subprocess.run(
            ['sudo', 'mysql', '-N', db_name, '-e',
             f"SELECT COUNT(*) FROM Monitors WHERE ke='{group_key}' "
             f"AND (JSON_EXTRACT(details, '$.cust_input') IS NULL "
             f"OR JSON_EXTRACT(details, '$.cust_input') = '' "
             f"OR JSON_EXTRACT(details, '$.cust_input') NOT LIKE '%{timeout_flag} 5000000%');"],
            capture_output=True, text=True, env=env, timeout=10
        )

        count = int(check.stdout.strip()) if check.returncode == 0 and check.stdout.strip() else 0
        if count == 0:
            return  # All monitors already have the correct timeout

        # Update all monitors that need fixing in one query
        result = subprocess.run(
            ['sudo', 'mysql', db_name, '-e',
             f"UPDATE Monitors SET details = JSON_SET(details, '$.cust_input', '{timeout_flag} 5000000') "
             f"WHERE ke='{group_key}' "
             f"AND (JSON_EXTRACT(details, '$.cust_input') IS NULL "
             f"OR JSON_EXTRACT(details, '$.cust_input') = '' "
             f"OR JSON_EXTRACT(details, '$.cust_input') NOT LIKE '%{timeout_flag} 5000000%');"],
            capture_output=True, text=True, env=env, timeout=10
        )

        if result.returncode == 0:
            # Restart Shinobi to apply the new FFmpeg flags
            subprocess.run(['sudo', 'pm2', 'restart', 'all'], capture_output=True, timeout=30)
            print(f"[Shinobi] Added '{timeout_flag} 5000000' to {count} monitor(s), restarted Shinobi")
        else:
            print(f"[Shinobi] Failed to update monitors: {result.stderr}")
    except Exception as e:
        print(f"[Shinobi] timeout fix error: {e}")


# Shinobi recente monta o corte SIP com `-c:a ${audioCodec}` (o codec do buffer).
# Com o buffer em ac3 -- que e o que faz o corte mapear o audio (-map 0:1) -- o mp4
# final sai com audio AC3, que navegador/celular nao tocam: o video chega no app mas
# "nao abre/corrompido". Versoes antigas faziam `-c:a aac` fixo.
_CUT_AUDIO_CODEC_RE = re.compile(r'`-c:a \$\{audioCodec\}`')
_CUT_AUDIO_PROBE = '5000000'


def _patch_cut_audio_aac(src):
    """Return utils.js source with the SIP cut forced to AAC audio, or None if
    there is nothing to patch (already patched or older Shinobi)."""
    if not _CUT_AUDIO_CODEC_RE.search(src):
        return None
    return _CUT_AUDIO_CODEC_RE.sub('`-c:a aac`', src)


def ensure_shinobi_cut_audio_aac():
    """Keep button clips with playable AAC audio (Vitor quer o audio, nao desligar).

    1) Any ffmpeg: patch libs/events/utils.js so the SIP cut re-encodes audio to
       AAC instead of copying the buffer codec (AC3 in mp4 doesn't play in the app).
       Validated AA Bahia (ffmpeg 4.3), Pio X (4.3), Super Padel (7.1).
    2) FFmpeg >= 7: monitors with an ac3 buffer also need event_record_probesize /
       event_record_aduration = 5000000. The cut runs with Shinobi's defaults
       (probesize 32, analyzeduration 1000) and ffmpeg 7 can't read the ac3 track
       params that fast -> "aac encoder ... -22" -> 0-byte mp4 (CTF Marcelinho,
       Padel Paradise). The buffer stays ac3 on purpose: with an aac buffer Shinobi
       drops `-map 0:1` and the clip comes out mute.

    Idempotent; restarts Shinobi only when something changed. Runs on every agent
    start so it re-applies after a Shinobi update overwrites utils.js.
    """
    time.sleep(38)  # settle after boot; runs after the other Shinobi self-heals
    changed = False

    try:
        shinobi_dir = _find_shinobi_dir()
        utils_path = os.path.join(shinobi_dir, 'libs', 'events', 'utils.js')
        if os.path.exists(utils_path):
            with open(utils_path, 'r') as f:
                src = f.read()
            patched = _patch_cut_audio_aac(src)
            if patched is not None:
                bak = utils_path + '.bak-audioaac'
                if not os.path.exists(bak):
                    try:
                        with open(bak, 'w') as f:
                            f.write(src)
                    except Exception:
                        pass
                with open(utils_path, 'w') as f:
                    f.write(patched)
                changed = True
                print("[Shinobi] Patched SIP cut audio in events/utils.js -> AAC (was buffer codec/AC3)")
    except Exception as e:
        print(f"[Shinobi] cut audio aac patch failed: {e}")

    group_key = CONFIG.get('shinobiGroupKey')
    major = _get_shinobi_ffmpeg_major()
    if group_key and major is not None and major >= 7:
        try:
            db_config = get_shinobi_db_config()
            if db_config:
                db_name = db_config.get('database', 'ccio')
                env = os.environ.copy()
                if db_config.get('password'):
                    env['MYSQL_PWD'] = db_config['password']
                where = (
                    f"WHERE ke='{group_key}' "
                    f"AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.detector_buffer_acodec')) = 'ac3' "
                    f"AND (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(details, '$.event_record_probesize')), '') <> '{_CUT_AUDIO_PROBE}' "
                    f"OR COALESCE(JSON_UNQUOTE(JSON_EXTRACT(details, '$.event_record_aduration')), '') <> '{_CUT_AUDIO_PROBE}')"
                )
                check = subprocess.run(
                    ['sudo', 'mysql', '-N', db_name, '-e', f"SELECT COUNT(*) FROM Monitors {where};"],
                    capture_output=True, text=True, env=env, timeout=10
                )
                count = int(check.stdout.strip()) if check.returncode == 0 and check.stdout.strip() else 0
                if count:
                    result = subprocess.run(
                        ['sudo', 'mysql', db_name, '-e',
                         f"UPDATE Monitors SET details = JSON_SET(details, "
                         f"'$.event_record_probesize', '{_CUT_AUDIO_PROBE}', "
                         f"'$.event_record_aduration', '{_CUT_AUDIO_PROBE}') {where};"],
                        capture_output=True, text=True, env=env, timeout=10
                    )
                    if result.returncode == 0:
                        changed = True
                        print(f"[Shinobi] FFmpeg {major}.x: set event_record_probesize/aduration="
                              f"{_CUT_AUDIO_PROBE} on {count} ac3-buffer monitor(s)")
                    else:
                        print(f"[Shinobi] Failed to set cut probesize: {result.stderr}")
        except Exception as e:
            print(f"[Shinobi] cut probesize fix error: {e}")

    if changed:
        _restart_shinobi()


def ensure_shinobi_detector_use_motion_off():
    """Force detector_use_motion='0' on this arena's Shinobi monitors.

    detector_use_motion=1 makes Shinobi run its pixel-based motion detector, which
    decodes the stream and spikes CPU whenever there is movement in frame (players on
    court). These arenas record on a physical BUTTON trigger (HTTP /motion/ from the
    button daemon), NOT on pixel motion, so use_motion must stay off -- with it on it
    is pure wasted CPU (reported as "CPU muito alta durante os jogos"). The
    _MONITOR_FIELDS lock only coerces use_motion=0 on writes that go THROUGH the agent;
    monitors created/edited out-of-band keep '1' forever. This self-heal enforces the
    invariant on the existing rows at startup, mirroring _fix_shinobi_monitors_stimeout.

    Idempotent: no-op once every monitor is already off. Restarts Shinobi only when it
    actually changed a row. Disabling motion detection can only reduce CPU and never
    affects the button-triggered recording -- safe by construction.
    """
    import time
    time.sleep(34)  # settle after boot; runs after the other Shinobi self-heals

    group_key = CONFIG.get('shinobiGroupKey')
    if not group_key:
        return

    try:
        db_config = get_shinobi_db_config()
        if not db_config:
            print("[Shinobi] Cannot read DB config for detector_use_motion fix")
            return

        db_name = db_config.get('database', 'ccio')
        env = os.environ.copy()
        if db_config.get('password'):
            env['MYSQL_PWD'] = db_config['password']

        # Count monitors with motion detection still enabled (stored as string or int)
        check = subprocess.run(
            ['sudo', 'mysql', '-N', db_name, '-e',
             f"SELECT COUNT(*) FROM Monitors WHERE ke='{group_key}' "
             f"AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.detector_use_motion')) = '1';"],
            capture_output=True, text=True, env=env, timeout=10
        )

        count = int(check.stdout.strip()) if check.returncode == 0 and check.stdout.strip() else 0
        if count == 0:
            return  # already off everywhere

        result = subprocess.run(
            ['sudo', 'mysql', db_name, '-e',
             f"UPDATE Monitors SET details = JSON_SET(details, '$.detector_use_motion', '0') "
             f"WHERE ke='{group_key}' "
             f"AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.detector_use_motion')) = '1';"],
            capture_output=True, text=True, env=env, timeout=10
        )

        if result.returncode == 0:
            _restart_shinobi()
            print(f"[Shinobi] Disabled detector_use_motion on {count} monitor(s) (wasteful CPU), restarted Shinobi")
        else:
            print(f"[Shinobi] Failed to disable detector_use_motion: {result.stderr}")
    except Exception as e:
        print(f"[Shinobi] detector_use_motion fix error: {e}")


def get_phoenix_monitors():
    """Get Shinobi monitors with events for anomaly detection (GET handler)."""
    api_key = CONFIG.get('shinobiApiKey')
    group_key = CONFIG.get('shinobiGroupKey')

    # Fallback: try to discover credentials from Shinobi DB if not in config
    if not api_key or not group_key:
        try:
            db_pass = ''
            for conf_path in ['/home/Shinobi/conf.json', '/opt/shinobi/conf.json']:
                if os.path.exists(conf_path):
                    with open(conf_path) as f:
                        conf = json.load(f)
                    db_pass = conf.get('db', {}).get('password', '')
                    break

            env = dict(os.environ)
            if db_pass:
                env['MYSQL_PWD'] = db_pass
            # Try with sudo first (some arenas require it), then without
            for cmd_prefix in [['sudo'], []]:
                result = subprocess.run(
                    cmd_prefix + ['mysql', '-u', 'majesticflame', 'ccio', '-N', '-e',
                     "SELECT u.ke, a.code FROM Users u LEFT JOIN API a ON u.ke = a.ke LIMIT 1"],
                    capture_output=True, text=True, timeout=5, env=env
                )
                if result.returncode == 0 and result.stdout.strip():
                    break
            # Fallback: try sudo mysql without user (root auth)
            if result.returncode != 0 or not result.stdout.strip():
                result = subprocess.run(
                    ['sudo', 'mysql', 'ccio', '-N', '-e',
                     "SELECT u.ke, a.code FROM Users u LEFT JOIN API a ON u.ke = a.ke LIMIT 1"],
                    capture_output=True, text=True, timeout=5
                )
            if result.returncode == 0 and result.stdout.strip():
                parts = result.stdout.strip().split('\t')
                if len(parts) >= 2:
                    group_key = parts[0]
                    api_key = parts[1]
        except:
            pass

    if not api_key or not group_key:
        return {"monitors": [], "error": "No Shinobi credentials"}

    try:
        shinobi_url = f"http://127.0.0.1:8080/{api_key}/monitor/{group_key}"
        req = urllib.request.Request(shinobi_url, headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            monitors_data = json.loads(resp.read().decode())

        monitors = []
        if not isinstance(monitors_data, list):
            monitors_data = []
        for m in monitors_data:
            if not isinstance(m, dict):
                continue
            mid = m.get('mid', '')
            name = m.get('name', mid)
            mode = m.get('mode', 'stop')
            status = m.get('status', 'unknown')
            is_online = mode == 'start' and status not in ['died', 'connecting', 'failed', 'error']

            events = []
            try:
                events_url = f"http://127.0.0.1:8080/{api_key}/events/{group_key}/{mid}?limit=5"
                events_req = urllib.request.Request(events_url, headers={'Accept': 'application/json'})
                with urllib.request.urlopen(events_req, timeout=5) as events_resp:
                    events_data = json.loads(events_resp.read().decode())
                    for ev in (events_data if isinstance(events_data, list) else []):
                        events.append({
                            'time': ev.get('time', ''),
                            'reason': ev.get('reason', ''),
                            'plug': ev.get('details', {}).get('plug', '') if isinstance(ev.get('details'), dict) else '',
                        })
            except:
                pass

            monitors.append({
                'mid': mid,
                'name': name,
                'mode': mode,
                'status': status,
                'isOnline': is_online,
                'events': events,
            })

        return {"monitors": monitors}
    except Exception as e:
        return {"monitors": [], "error": str(e)}


def _fix_button_daemon_polling():
    """Update button daemon polling settings for faster press detection.
    Changes COOLDOWN, DEBOUNCE_TIME and POLL_INTERVAL in-place via sed,
    preserving all GPIO-to-monitor mappings. Restarts service if changed."""
    import re
    # Find the button daemon script
    user = CONFIG.get('arenaUser', 'gravae')
    arena_type = CONFIG.get('arenaType', 'gravae')
    type_name = 'Replayme' if arena_type == 'replayme' else 'Gravae'
    candidates = [
        f'/home/{user}/Documents/{type_name}/button-daemon.py',
        f'/home/{user}/Documents/Gravae/button-daemon.py',
        f'/home/{user}/Documents/Replayme/button-daemon.py',
    ]
    daemon_path = None
    for p in candidates:
        if os.path.exists(p):
            daemon_path = p
            break
    if not daemon_path:
        return

    try:
        with open(daemon_path, 'r') as f:
            content = f.read()

        modified = False
        replacements = [
            (r'COOLDOWN\s*=\s*5\.0', 'COOLDOWN = 1.0'),
            (r'DEBOUNCE_TIME\s*=\s*0\.2', 'DEBOUNCE_TIME = 0.05'),
            (r'POLL_INTERVAL\s*=\s*0\.05', 'POLL_INTERVAL = 0.01'),
        ]
        for pattern, replacement in replacements:
            if re.search(pattern, content):
                content = re.sub(pattern, replacement, content)
                modified = True

        if modified:
            with open(daemon_path, 'w') as f:
                f.write(content)
            subprocess.run(['sudo', 'systemctl', 'restart', 'gravae-buttons'], capture_output=True, timeout=10)
            print(f"[Startup] FIXED: Button daemon polling updated (COOLDOWN=1.0, DEBOUNCE=0.05, POLL=0.01)")
        else:
            print("[Startup] Button daemon polling already up to date")
    except Exception as e:
        print(f"[Startup] Button daemon polling fix error: {e}")


def run_startup_repairs():
    """Explicit opt-out for an API-only update of an already running arena.

    Legacy boot behavior remains the default. Controlled updates install a
    systemd drop-in with GRAVAE_STARTUP_REPAIRS=disabled before restarting only
    this service. Repairs must be scheduled separately by OPS.
    """
    policy = os.environ.get('GRAVAE_STARTUP_REPAIRS', 'enabled')
    if policy != 'enabled':
        log.warning("Startup repairs skipped", extra={"policy": policy})
        return

    # Fix git safe.directory for updates (git 2.35.2+ blocks cross-user repos)
    subprocess.run(['git', 'config', '--global', '--add', 'safe.directory', AGENT_PATH], capture_output=True, timeout=5)

    # Fix dangerous settings from previous versions BEFORE anything else
    _fix_dangerous_settings()
    log.info("Dangerous settings check complete")

    # Fix button daemon polling if needed (faster detection)
    _fix_button_daemon_polling()

    # Start post-update health check if needed (background thread)
    threading.Thread(target=_startup_health_check, daemon=True).start()

    # Mantem os modulos DIRECT na mesma versao do agent. Cobre o caso em que o
    # agent ja atualizou mas /opt/gravae-device-client|direct-queue ficaram na
    # versao velha do enrollment (ex.: agent 4.0.12 x modulos 4.0.6 -> 1010).
    # Idempotente e no-op em arena nao-DIRECT; basta reiniciar o agent p/ reconciliar.
    threading.Thread(target=_sync_direct_modules, daemon=True).start()

    # Ensure Shinobi PM2 process is running (background, 10s delay)
    threading.Thread(target=_ensure_shinobi_running, daemon=True).start()

    # Ensure MariaDB user works for both localhost and 127.0.0.1 (background, 15s delay)
    threading.Thread(target=_fix_mariadb_user_hosts, daemon=True).start()

    # Fix Shinobi monitors: add RTSP timeout to prevent stale streams (background, 30s delay)
    threading.Thread(target=_fix_shinobi_monitors_stimeout, daemon=True).start()

    # Keep journald logs across reboots so button/agent history survives a
    # power-cycle and freezes can be diagnosed (press-vs-event). Idempotent.
    threading.Thread(target=ensure_journald_persistent, daemon=True).start()

    # impede que um restart do agent/phoenix derrube o Shinobi junto
    threading.Thread(target=ensure_pm2_cgroup_isolated, daemon=True).start()

    # Ensure Shinobi probeMonitorOnStart=false so a failed 2s ffprobe on a monitor
    # (re)start can no longer unregister it from activeMonitors (aperto 200 sem
    # evento). Idempotent: cobre install de fabrica, update e troca de SD.
    threading.Thread(target=ensure_shinobi_probe_disabled, daemon=True).start()

    # Restaura o retry de 5s do Shinobi (tira a penalty box de 10min que trava a
    # gravacao apos reboot: monitor "Watching" mas /motion/ retorna 200 sem gravar).
    # Idempotent: no-op se ja patchado ou versao nao-buggada do Shinobi.
    threading.Thread(target=ensure_shinobi_fatalretry_patched, daemon=True).start()

    # Corrige o motion_lock preso do Shinobi (cameraDestroy faz clearTimeout sem delete):
    # apos queda de camera no meio, /motion/ retorna 200 mas descarta o evento (0 gravacao)
    # ate um pm2 restart. Insere o delete faltante. Idempotent: no-op se ja corrigido.
    threading.Thread(target=ensure_shinobi_motionlock_patched, daemon=True).start()

    # Desliga detector_use_motion (deteccao de movimento por pixel): estas arenas
    # gravam por BOTAO, nao por movimento, entao use_motion=1 so decodifica frame a
    # toa e estoura a CPU durante os jogos. Forca '0' nos monitores existentes.
    # Idempotent: no-op se ja desligado; nao afeta a gravacao por botao.
    threading.Thread(target=ensure_shinobi_detector_use_motion_off, daemon=True).start()

    # Audio do corte SIP sempre em AAC (AC3 no mp4 nao toca no app) e, no ffmpeg 7+,
    # probesize maior nos monitores com buffer ac3 (senao o corte sai 0 byte).
    # Idempotent: reaplica o patch se um update do Shinobi sobrescrever o utils.js.
    threading.Thread(target=ensure_shinobi_cut_audio_aac, daemon=True).start()

    # Desliga detector_send_frames onde NAO ha deteccao de movimento/objeto: o Shinobi
    # decode 1080p em software (CPU/calor) sem afetar gravacao por botao. Condicional
    # e idempotente (so mexe onde motion/object=0; restart so quando altera algo).
    threading.Thread(target=ensure_detector_frames_disabled, daemon=True).start()

    # Ultra Watch: retoma o modo observacao se estava ativo antes do restart.
    threading.Thread(target=observation_mode.resume_if_enabled, daemon=True).start()

    # Start coaching review module if configured
    if _coaching_module and _coaching_module.is_configured():
        _coaching_module.start()
        log.info("Coaching module started")



def _sync_crop_mode_code():
    try:
        if _crop_mode().sync_installed_code():
            log.info("CropMode: daemon atualizado para o codigo desta versao do agente")
    except Exception as e:
        log.warning("CropMode sync falhou (nao fatal)", extra={"error": type(e).__name__})


def main():
    log.info(f"Gravae Agent v{VERSION} starting", extra={"port": PORT})

    run_startup_repairs()

    # CropMode ja instalado: alinha o daemon ao crop_mode.py desta versao do
    # agente. Pi que nunca ativou o CropMode: no-op (nada e instalado aqui).
    threading.Thread(target=_sync_crop_mode_code, daemon=True).start()

    server = HTTPServer(('0.0.0.0', PORT), AgentHandler)
    log.info(f"HTTP server listening on 0.0.0.0:{PORT}")
    server.serve_forever()

if __name__ == '__main__':
    main()
