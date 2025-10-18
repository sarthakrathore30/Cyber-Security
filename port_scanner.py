import asyncio
import socket
import csv
import argparse
import json
import time
import sys
from datetime import datetime
from pathlib import Path

# For colored output (optional - works without it)
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False
    # Create dummy color objects if colorama not available
    class Fore:
        RED = GREEN = YELLOW = BLUE = CYAN = MAGENTA = WHITE = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


# =============================================================================
# PORT PRESETS
# =============================================================================

PORT_PRESETS = {
    'common': [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080],
    'web': [80, 443, 8000, 8080, 8443, 8888, 9000, 9090],
    'mail': [25, 110, 143, 465, 587, 993, 995],
    'database': [1433, 1521, 3306, 5432, 27017, 6379],
    'remote': [22, 23, 3389, 5900, 5901],
    'top100': list(range(1, 101)),
    'top1000': list(range(1, 1001)),
    'all': list(range(1, 65536))
}


# =============================================================================
# GLOBAL STATISTICS
# =============================================================================

class ScanStats:
    """Track statistics during scanning"""
    def __init__(self):
        self.total_ports = 0
        self.ports_scanned = 0
        self.open_ports = 0
        self.closed_ports = 0
        self.start_time = None
        self.end_time = None

    def get_progress(self):
        if self.total_ports == 0:
            return 0
        return (self.ports_scanned / self.total_ports) * 100

    def get_elapsed_time(self):
        if self.start_time is None:
            return 0
        end = self.end_time if self.end_time else time.time()
        return end - self.start_time

    def get_scan_rate(self):
        elapsed = self.get_elapsed_time()
        if elapsed == 0:
            return 0
        return self.ports_scanned / elapsed


# Global stats object
stats = ScanStats()


# =============================================================================
# COLOR PRINT FUNCTIONS
# =============================================================================

def print_success(message):
    if COLORS_AVAILABLE:
        print(f"{Fore.GREEN}{message}{Style.RESET_ALL}")
    else:
        print(f"✓ {message}")


def print_error(message):
    if COLORS_AVAILABLE:
        print(f"{Fore.RED}{message}{Style.RESET_ALL}")
    else:
        print(f"✗ {message}")


def print_info(message):
    if COLORS_AVAILABLE:
        print(f"{Fore.CYAN}{message}{Style.RESET_ALL}")
    else:
        print(f"ℹ {message}")


def print_warning(message):
    if COLORS_AVAILABLE:
        print(f"{Fore.YELLOW}{message}{Style.RESET_ALL}")
    else:
        print(f"⚠ {message}")


# =============================================================================
# PROGRESS BAR
# =============================================================================

def show_progress_bar(current, total, prefix='', suffix='', length=50):
    if total == 0:
        return

    percent = 100.0 * (current / float(total))
    filled_length = int(length * current // total)
    bar = '█' * filled_length + '-' * (length - filled_length)

    elapsed = stats.get_elapsed_time()
    rate = stats.get_scan_rate()

    if COLORS_AVAILABLE:
        print(f'\r{Fore.CYAN}{prefix} |{Fore.GREEN}{bar}{Fore.CYAN}| {percent:.1f}% {suffix} [{rate:.0f} ports/sec]{Style.RESET_ALL}', end='\r')
    else:
        print(f'\r{prefix} |{bar}| {percent:.1f}% {suffix} [{rate:.0f} ports/sec]', end='\r')

    if current == total:
        print()


# =============================================================================
# BANNER PROBES
# =============================================================================

COMMON_PROBES = {
    80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    443: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    25: b"HELO example.com\r\n",
    21: b"\r\n",
    110: b"\r\n",
    143: b"\r\n",
}


# =============================================================================
# GRAB BANNER - send small probes for common services
# =============================================================================

async def grab_banner(reader, writer, port, timeout=1.0):
    """
    Try to read a banner. For some services, send a small probe first.
    """
    try:
        # Send a small probe for known ports to elicit a banner
        probe = COMMON_PROBES.get(port)
        if probe:
            try:
                writer.write(probe)
                await writer.drain()
            except Exception:
                # ignore send errors; we'll still try to read
                pass

        banner_data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        banner = banner_data.decode('utf-8', errors='ignore').strip()
        banner = ' '.join(banner.split())
        return banner if banner else "No banner"
    except asyncio.TimeoutError:
        return "No banner"
    except Exception:
        return "No banner"


# =============================================================================
# GET COMMON SERVICE
# =============================================================================

def get_common_service(port):
    common_ports = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        111: 'RPCbind',
        135: 'MSRPC',
        139: 'NetBIOS-SSN',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        465: 'SMTPS',
        587: 'SMTP-Submission',
        993: 'IMAPS',
        995: 'POP3S',
        1433: 'MSSQL',
        1521: 'Oracle',
        1723: 'PPTP',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        6379: 'Redis',
        8000: 'HTTP-Alt',
        8080: 'HTTP-Proxy',
        8443: 'HTTPS-Alt',
        8888: 'HTTP-Alt',
        9000: 'HTTP-Alt',
        9090: 'HTTP-Alt',
        27017: 'MongoDB'
    }
    return common_ports.get(port, 'Unknown')


# =============================================================================
# SCAN SINGLE PORT
# =============================================================================

async def scan_single_port(target_ip, port, results_list, config, display_target=None):
    """
    Scan a single port using the resolved IP (target_ip). display_target is used for printing.
    """
    timeout = config.get('timeout', 2.0)
    verbose = config.get('verbose', False)
    quick_scan = config.get('quick_scan', False)

    try:
        # Open connection to resolved IP to avoid repeated DNS resolves
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=target_ip, port=port),
            timeout=timeout
        )

        if verbose:
            print_success(f"[{display_target or target_ip}] Port {port} is OPEN")

        banner = "Quick scan - banner skipped"
        if not quick_scan:
            banner = await grab_banner(reader, writer, port, timeout=min(1.5, timeout))

        # Close connection safely
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

        results_list.append({
            'port': port,
            'status': 'OPEN',
            'service': get_common_service(port),
            'banner': banner
        })

        stats.open_ports += 1

    except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as e:
        # Port is closed or filtered
        stats.closed_ports += 1
        if verbose:
            print(f"[{display_target or target_ip}] Port {port}: CLOSED ({type(e).__name__})")
    except Exception as e:
        # Catch-all to avoid tasks failing silently
        stats.closed_ports += 1
        if verbose:
            print_error(f"[{display_target or target_ip}] Port {port}: ERROR - {e}")
    finally:
        stats.ports_scanned += 1
        # Update progress bar (only if not in verbose mode)
        if not verbose:
            show_progress_bar(
                stats.ports_scanned,
                stats.total_ports,
                prefix='Scanning',
                suffix='Complete'
            )


# =============================================================================
# SCAN PORTS
# =============================================================================

async def scan_ports(display_target, target_ip, ports, config):
    """
    display_target: original hostname for display
    target_ip: resolved IP used for connections
    """
    print_info(f"\n🔍 Starting scan on {display_target} ({target_ip})")
    print_info(f"📋 Scanning {len(ports)} port(s)")
    print_info(f"⏰ Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print_info(f"⚡ Speed: {config.get('speed_name', 'Normal')}")
    print()

    # Initialize stats
    stats.total_ports = len(ports)
    stats.ports_scanned = 0
    stats.open_ports = 0
    stats.closed_ports = 0
    stats.start_time = time.time()

    results = []

    max_concurrent = config.get('max_concurrent', 100)
    semaphore = asyncio.Semaphore(max_concurrent)

    async def scan_with_semaphore(port):
        async with semaphore:
            await scan_single_port(target_ip, port, results, config, display_target=display_target)

    tasks = [scan_with_semaphore(port) for port in ports]

    # Run all tasks and ensure exceptions bubble in a controlled way
    try:
        await asyncio.gather(*tasks)
    except Exception as e:
        # We catch unexpected errors here, but continue to finalize
        print_error(f"Unexpected error while scanning: {e}")

    stats.end_time = time.time()

    print()
    print_success(f"✅ Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print_info(f"📊 Found {len(results)} open port(s) out of {len(ports)} scanned")
    print_info(f"⏱️  Total time: {stats.get_elapsed_time():.2f} seconds")
    print_info(f"⚡ Scan rate: {stats.get_scan_rate():.2f} ports/second")
    print()

    return results


# =============================================================================
# DISPLAY RESULTS
# =============================================================================

def display_results(results, target):
    if not results:
        print_warning("❌ No open ports found.")
        return

    print()
    print("="*90)
    print(f"SCAN RESULTS FOR: {target}")
    print("="*90)
    print(f"{'PORT':<10} {'STATUS':<10} {'SERVICE':<20} {'BANNER':<45}")
    print("="*90)

    for result in results:
        banner = result['banner'][:45] + '...' if len(result['banner']) > 45 else result['banner']

        if COLORS_AVAILABLE:
            print(f"{Fore.GREEN}{result['port']:<10}{Style.RESET_ALL} "
                  f"{Fore.CYAN}{result['status']:<10}{Style.RESET_ALL} "
                  f"{Fore.YELLOW}{result['service']:<20}{Style.RESET_ALL} "
                  f"{banner:<45}")
        else:
            print(f"{result['port']:<10} {result['status']:<10} {result['service']:<20} {banner:<45}")

    print("="*90)


# =============================================================================
# SAVE OUTPUTS
# =============================================================================

def save_to_csv(results, target, filename=None):
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_{target}_{timestamp}.csv'

    with open(filename, 'w', newline='') as csvfile:
        fieldnames = ['port', 'status', 'service', 'banner']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            writer.writerow(result)

    print_success(f"💾 CSV saved to: {filename}")
    return filename


def save_to_json(results, target, filename=None):
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_{target}_{timestamp}.json'

    scan_data = {
        'target': target,
        'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_ports_scanned': stats.total_ports,
        'open_ports': stats.open_ports,
        'closed_ports': stats.closed_ports,
        'scan_duration': stats.get_elapsed_time(),
        'scan_rate': stats.get_scan_rate(),
        'results': results
    }

    with open(filename, 'w') as jsonfile:
        json.dump(scan_data, jsonfile, indent=2)

    print_success(f"💾 JSON saved to: {filename}")
    return filename


def save_to_html(results, target, filename=None):
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'scan_{target}_{timestamp}.html'

    html_template = """<!DOCTYPE html>
<html>
<head>
    <title>Port Scan Report - {target}</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            max-width: 1200px;
            margin: 40px auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .stat-value {{
            font-size: 2em;
            font-weight: bold;
            color: #667eea;
        }}
        .stat-label {{
            color: #666;
            margin-top: 5px;
        }}
        table {{
            width: 100%;
            background: white;
            border-collapse: collapse;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        th {{
            background: #667eea;
            color: white;
            padding: 15px;
            text-align: left;
        }}
        td {{
            padding: 12px 15px;
            border-bottom: 1px solid #eee;
        }}
        tr:hover {{
            background: #f9f9f9;
        }}
        .open {{
            color: #10b981;
            font-weight: bold;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Port Scan Report</h1>
        <p>Target: <strong>{target}</strong></p>
        <p>Scan Time: {scan_time}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-value">{total_ports}</div>
            <div class="stat-label">Total Ports Scanned</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{open_ports}</div>
            <div class="stat-label">Open Ports Found</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{duration:.2f}s</div>
            <div class="stat-label">Scan Duration</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{rate:.0f}</div>
            <div class="stat-label">Ports/Second</div>
        </div>
    </div>

    <table>
        <thead>
            <tr>
                <th>Port</th>
                <th>Status</th>
                <th>Service</th>
                <th>Banner</th>
            </tr>
        </thead>
        <tbody>
{table_rows}
        </tbody>
    </table>

    <p style="text-align: center; margin-top: 30px; color: #999;">
        Generated by Educational Port Scanner | Use Responsibly & Legally
    </p>
</body>
</html>"""

    table_rows = ""
    for result in results:
        table_rows += f"""            <tr>
                <td>{result['port']}</td>
                <td class=\"open\">{result['status']}</td>
                <td>{result['service']}</td>
                <td>{result['banner']}</td>
            </tr>
"""

    html_content = html_template.format(
        target=target,
        scan_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        total_ports=stats.total_ports,
        open_ports=stats.open_ports,
        duration=stats.get_elapsed_time(),
        rate=stats.get_scan_rate(),
        table_rows=table_rows
    )

    with open(filename, 'w') as htmlfile:
        htmlfile.write(html_content)

    print_success(f"💾 HTML report saved to: {filename}")
    return filename


# =============================================================================
# SAVE / LOAD STATE
# =============================================================================

def save_scan_state(target, ports, results, config):
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'scan_state_{target}_{timestamp}.json'

    state = {
        'target': target,
        'ports': ports,
        'results': results,
        'config': config,
        'saved_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }

    with open(filename, 'w') as f:
        json.dump(state, f, indent=2)

    print_info(f"💾 Scan state saved to: {filename}")
    return filename


def load_scan_state(filename):
    try:
        with open(filename, 'r') as f:
            state = json.load(f)
        print_success(f"✅ Loaded scan state from: {filename}")
        return state
    except FileNotFoundError:
        print_error(f"❌ State file not found: {filename}")
        return None


# =============================================================================
# VALIDATE TARGET
# =============================================================================

def is_valid_target(target):
    try:
        socket.gethostbyname(target)
        return True
    except socket.gaierror:
        return False


# =============================================================================
# PARSE PORT SPECIFICATION
# =============================================================================

def parse_ports(port_spec):
    if port_spec.lower() in PORT_PRESETS:
        return PORT_PRESETS[port_spec.lower()]

    ports = []
    specs = port_spec.split(',')
    for spec in specs:
        spec = spec.strip()
        if '-' in spec:
            try:
                start, end = map(int, spec.split('-'))
                ports.extend(range(start, end + 1))
            except ValueError:
                print_error(f"Invalid port range: {spec}")
                continue
        else:
            try:
                ports.append(int(spec))
            except ValueError:
                print_error(f"Invalid port: {spec}")
                continue

    ports = sorted(list(set(ports)))
    ports = [p for p in ports if 1 <= p <= 65535]
    return ports


# =============================================================================
# SPEED CONFIG
# =============================================================================

def get_speed_config(speed):
    configs = {
        'slow': {
            'timeout': 5.0,
            'max_concurrent': 50,
            'speed_name': 'Slow (Careful)'
        },
        'normal': {
            'timeout': 2.0,
            'max_concurrent': 100,
            'speed_name': 'Normal (Balanced)'
        },
        'fast': {
            'timeout': 1.0,
            'max_concurrent': 200,
            'speed_name': 'Fast (Quick)'
        },
        'aggressive': {
            'timeout': 0.5,
            'max_concurrent': 500,
            'speed_name': 'Aggressive (Maximum)'
        }
    }

    return configs.get(speed, configs['normal'])


# =============================================================================
# MAIN
# =============================================================================

async def main():
    print("\n" + "="*90)
    if COLORS_AVAILABLE:
        print(f"{Fore.CYAN}{Style.BRIGHT}🔍 ENHANCED EDUCATIONAL PORT SCANNER v2.0{Style.RESET_ALL}")
    else:
        print("🔍 ENHANCED EDUCATIONAL PORT SCANNER v2.0")
    print("="*90)

    print("\n" + "!"*90)
    print_warning("⚠️  ETHICAL USE NOTICE ⚠️")
    print("!"*90)
    print("This tool is for EDUCATIONAL PURPOSES ONLY!")
    print("ONLY scan computers and networks you OWN or have PERMISSION to test.")
    print("Unauthorized port scanning may be ILLEGAL in your country.")
    print("The creator is NOT responsible for misuse of this tool.")
    print("!"*90 + "\n")

    parser = argparse.ArgumentParser(
        description='Enhanced Educational Port Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument('-t', '--target', 
                       required=True,
                       help='Target IP or hostname (or comma-separated list)')

    parser.add_argument('-p', '--ports',
                       required=True,
                       help='Ports to scan: range (1-1000), list (80,443), or preset (common/web/mail/database/remote/top100/top1000/all)')

    parser.add_argument('-o', '--output',
                       choices=['csv', 'json', 'html', 'all'],
                       help='Output format (csv/json/html/all)')

    parser.add_argument('--output-file',
                       help='Custom output filename (without extension)')

    parser.add_argument('--speed',
                       choices=['slow', 'normal', 'fast', 'aggressive'],
                       default='normal',
                       help='Scan speed (default: normal)')

    parser.add_argument('-v', '--verbose',
                       action='store_true',
                       help='Verbose output (show each port as scanned)')

    parser.add_argument('-q', '--quick',
                       action='store_true',
                       help='Quick scan (skip banner grabbing for speed)')

    parser.add_argument('--resume',
                       help='Resume from saved scan state file')

    parser.add_argument('--save-state',
                       action='store_true',
                       help='Save scan state for resume capability')

    args = parser.parse_args()

    if args.resume:
        state = load_scan_state(args.resume)
        if state:
            target = state['target']
            ports = state['ports']
            config = state['config']
            print_info(f"Resuming scan from: {state['saved_at']}")
        else:
            return
    else:
        # Parse targets (support multiple)
        targets = [t.strip() for t in args.target.split(',')]

        # Validate all targets and resolve to IP once
        resolved_targets = []  # list of tuples (display_name, ip)
        for target in targets:
            print_info(f"🔎 Validating target: {target}...")
            if not is_valid_target(target):
                print_error(f"❌ Error: '{target}' is not a valid IP address or hostname.")
                return
            try:
                target_ip = socket.gethostbyname(target)
                print_success(f"✅ Validated! Resolved to: {target_ip}")
                resolved_targets.append((target, target_ip))
            except Exception as e:
                print_error(f"Failed to resolve {target}: {e}")
                return

        # Parse ports
        ports = parse_ports(args.ports)
        if not ports:
            print_error("❌ No valid ports to scan!")
            return

        print_info(f"📋 Prepared {len(ports)} port(s) for scanning")

        speed_config = get_speed_config(args.speed)

        config = {
            **speed_config,
            'verbose': args.verbose,
            'quick_scan': args.quick
        }

        all_results = {}

        for display_target, target_ip in resolved_targets:
            print_info(f"\n{'='*90}")
            print_info(f"Starting scan on target: {display_target} ({target_ip})")
            print_info(f"{'='*90}")

            results = await scan_ports(display_target, target_ip, ports, config)
            all_results[display_target] = results

            display_results(results, display_target)

            if args.output:
                base_filename = args.output_file if args.output_file else None

                if args.output == 'csv' or args.output == 'all':
                    save_to_csv(results, display_target, f"{base_filename}.csv" if base_filename else None)

                if args.output == 'json' or args.output == 'all':
                    save_to_json(results, display_target, f"{base_filename}.json" if base_filename else None)

                if args.output == 'html' or args.output == 'all':
                    save_to_html(results, display_target, f"{base_filename}.html" if base_filename else None)

            if args.save_state:
                save_scan_state(display_target, ports, results, config)

        if len(resolved_targets) > 1:
            print("\n" + "="*90)
            print_info("📊 SUMMARY - All Targets")
            print("="*90)
            for target, results in all_results.items():
                print(f"{target}: {len(results)} open port(s)")
            print("="*90)

    print_success("\n👋 Scan complete! Thank you for using this tool responsibly.\n")


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print_warning("\n\n⚠️  Scan interrupted by user!")
        print_info(f"Scanned {stats.ports_scanned}/{stats.total_ports} ports before interruption")
        sys.exit(0)
