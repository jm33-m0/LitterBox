# app/analyzers/dynamic/patriot_analyzer.py
import functools
import os
import re
import struct
from ..base import BaseSubprocessAnalyzer


_MEMORY_PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
    0x100: "PAGE_GUARD",
    0x200: "PAGE_NOCACHE",
    0x400: "PAGE_WRITECOMBINE",
}

# Windows 11 24H2+ maps a kernel-managed executable page at ImageBase + SizeOfImage
# (dynamic-relocation / retpoline / hotpatch thunk) inside MEM_IMAGE allocations
# for stock OS binaries. Patriot checks every +X region against PE section headers
# and flags that trailing page as "does not aligned with section header".
_PE_INTEGRITY_UNALIGNED_MARKER = "does not aligned with section header"
_WINDOWS_OS_MODULE_RE = re.compile(
    r"^(?:\\Device\\[^\\]+|[A-Za-z]:)?\\Windows\\((?:System32|SysWOW64|WinSxS)\\.+)$",
    re.IGNORECASE,
)


def _resolve_windows_system_binary(module_path, system_root=None):
    """Map an NT device or Win32 path under Windows\\{System32,SysWOW64,WinSxS} to a local path."""
    if not module_path or not isinstance(module_path, str):
        return None
    normalized = module_path.strip().replace("/", "\\")
    match = _WINDOWS_OS_MODULE_RE.match(normalized)
    if not match:
        return None
    rel_parts = match.group(1).split("\\")
    if not rel_parts or any(part in ("", ".", "..") for part in rel_parts):
        return None
    root = system_root if system_root is not None else os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, *rel_parts)


@functools.lru_cache(maxsize=512)
def _read_pe_size_of_image_cached(file_path, mtime_ns, file_size):
    """Parse OPTIONAL_HEADER.SizeOfImage from a PE32/PE32+ file on disk."""
    try:
        with open(file_path, "rb") as fh:
            dos = fh.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            fh.seek(pe_offset)
            hdr = fh.read(24 + 60)
            if len(hdr) < 24 + 60 or hdr[:4] != b"PE\x00\x00":
                return None
            opt_size = struct.unpack_from("<H", hdr, 20)[0]
            if opt_size < 60:
                return None
            magic = struct.unpack_from("<H", hdr, 24)[0]
            if magic not in (0x10B, 0x20B):
                return None
            size_of_image = struct.unpack_from("<I", hdr, 24 + 56)[0]
            return size_of_image if size_of_image > 0 else None
    except OSError:
        return None


def _read_pe_size_of_image(file_path):
    try:
        st = os.stat(file_path)
    except OSError:
        return None
    return _read_pe_size_of_image_cached(file_path, st.st_mtime_ns, st.st_size)


def _is_windows_trailing_image_page_fp(finding, system_root=None):
    """Return True iff finding is Patriot's Win11 trailing +X page FP at Base+SizeOfImage."""
    if not isinstance(finding, dict):
        return False
    if finding.get("type") != "peIntegrity":
        return False
    details = finding.get("details") or ""
    if _PE_INTEGRITY_UNALIGNED_MARKER not in details.lower():
        return False

    mod_info = finding.get("module_information")
    if not isinstance(mod_info, dict):
        return False
    local_path = _resolve_windows_system_binary(mod_info.get("Path"), system_root=system_root)
    if not local_path:
        return False

    base_raw = mod_info.get("Base Address")
    parsed = finding.get("parsed_details") or {}
    region_addr = parsed.get("region_decimal")
    if region_addr is None and isinstance(parsed.get("region_address"), str):
        try:
            region_addr = int(parsed["region_address"], 16)
        except ValueError:
            return False
    if not isinstance(base_raw, str) or region_addr is None:
        return False
    try:
        base_addr = int(base_raw.strip(), 16)
    except ValueError:
        return False

    rva = region_addr - base_addr
    if rva <= 0:
        return False

    size_of_image = _read_pe_size_of_image(local_path)
    if size_of_image is None:
        return False
    return rva >= size_of_image


class PatriotAnalyzer(BaseSubprocessAnalyzer):
    tool_section = 'dynamic'
    tool_name = 'patriot'
    target_kwarg = 'pid'

    def _parse_output(self, output):
        sections = {
            'header': {},
            'process_info': {},
            'memory_stats': {},
            'scan_summary': {},
            'findings': [],
        }

        current_finding = None
        collecting_module_info = False

        # Section-header markers that the absorbers don't need to see.
        # The absorbers detect their own field labels; these banner lines
        # are just visual separators in Patriot's stdout.
        SECTION_BANNERS = {
            '=== Process Information ===',
            '=== Memory Statistics ===',
            '=== Scan Summary ===',
            '=== Detailed Findings ===',
        }

        for line in output.splitlines():
            line = line.rstrip()
            if not line:
                continue

            if line.startswith('== Patriot Memory Scanner ==') or line in SECTION_BANNERS:
                continue
            if line.startswith('--- Finding #'):
                if current_finding:
                    sections['findings'].append(current_finding)
                current_finding = {'finding_number': int(re.search(r'#(\d+)', line).group(1))}
                collecting_module_info = False
            else:
                if current_finding is not None:
                    self._absorb_finding_line(line, current_finding)
                    if line.startswith('Module Information:'):
                        collecting_module_info = True
                    elif collecting_module_info and line.startswith('  '):
                        key, value = line.strip().split(':', 1)
                        current_finding.setdefault('module_information', {})
                        current_finding['module_information'][key.strip()] = value.strip()
                else:
                    self._absorb_section_line(line, sections)

        if current_finding:
            sections['findings'].append(current_finding)

        return sections

    def _postprocess_findings(self, findings):
        if not isinstance(findings, dict):
            return findings
        raw_findings = findings.get('findings')
        if not isinstance(raw_findings, list) or not raw_findings:
            return findings

        kept = []
        for item in raw_findings:
            if _is_windows_trailing_image_page_fp(item):
                continue
            item['finding_number'] = len(kept) + 1
            kept.append(item)

        if len(kept) != len(raw_findings):
            findings['findings'] = kept
            scan_summary = findings.setdefault('scan_summary', {})
            scan_summary['total_findings'] = len(kept)

        return findings

    def _absorb_finding_line(self, line, current_finding):
        if line.startswith('Level:'):
            current_finding['level'] = line.split(':')[1].strip()
        elif line.startswith('Type:'):
            current_finding['type'] = line.split(':')[1].strip()
        elif line.startswith('Process:'):
            process_info = line.split(':', 1)[1].strip()
            match = re.search(r'(.+?)\s*\(PID:\s*(\d+)\)', process_info)
            if match:
                current_finding['process_name'] = match.group(1).strip()
                current_finding['pid'] = int(match.group(2))
        elif line.startswith('Details:'):
            details = line.split(':', 1)[1].strip()
            current_finding['details'] = details
            self._parse_finding_details(current_finding, details)
        elif line.startswith('Timestamp:'):
            current_finding['timestamp'] = line.split(':', 1)[1].strip()
        elif line.startswith('Module Information:'):
            current_finding['module_information'] = {}

    def _parse_finding_details(self, current_finding, details):
        finding_type = current_finding.get('type', '')

        if finding_type == 'CONTEXT':
            match = re.search(r'Target:\s*([\da-fA-F]+)', details)
            if match:
                target = match.group(1)
                current_finding['parsed_details'] = {
                    'target': target,
                    'target_decimal': int(target, 16),
                }
        elif finding_type == 'peIntegrity':
            match = re.search(r'Executable\s+region\s+([\da-fA-F]+)', details)
            if match:
                region = match.group(1)
                current_finding['parsed_details'] = {
                    'region_address': region,
                    'region_decimal': int(region, 16),
                }
        elif finding_type == 'elevatedUnbackedExecute':
            try:
                base_match = re.search(r'Base:\s+([\da-fA-F]+)', details)
                protection_match = re.search(r'Protection:\s+([\da-fA-F]+)', details)
                size_match = re.search(r'Size:\s+([\da-fA-F]+)', details)

                if base_match and protection_match and size_match:
                    base = base_match.group(1)
                    protection = protection_match.group(1)
                    size = size_match.group(1)

                    protection_int = int(protection, 16)
                    protection_flags = [
                        flag_name
                        for flag_value, flag_name in _MEMORY_PROTECTION_FLAGS.items()
                        if protection_int & flag_value
                    ]

                    current_finding['parsed_details'] = {
                        'base': base.zfill(16),
                        'base_decimal': int(base, 16),
                        'protection': protection.zfill(8),
                        'protection_decimal': protection_int,
                        'protection_flags': protection_flags or ["UNKNOWN"],
                        'size': size.zfill(16),
                        'size_decimal': int(size, 16),
                    }
            except (AttributeError, ValueError):
                current_finding['parsed_details'] = None

    def _absorb_section_line(self, line, sections):
        if line.startswith('PID:'):
            sections['process_info']['pid'] = int(line.split(':')[1].strip())
        elif line.startswith('Process Name:'):
            sections['process_info']['process_name'] = line.split(':')[1].strip()
        elif line.startswith('Elevation Status:'):
            sections['process_info']['elevation_status'] = line.split(':')[1].strip()
        elif line.startswith('Total Memory Regions:'):
            sections['memory_stats']['total_regions'] = int(line.split(':')[1].strip())
        elif line.startswith('Total Private Memory:'):
            value = line.split(':')[1].strip().replace('MB', '').strip()
            sections['memory_stats']['private_memory'] = float(value)
        elif line.startswith('Total Executable Memory:'):
            value = line.split(':')[1].strip().replace('MB', '').strip()
            sections['memory_stats']['executable_memory'] = float(value)
        elif line.startswith('Scan Duration:'):
            value = line.split(':')[1].strip().replace('seconds', '').strip()
            sections['scan_summary']['duration'] = float(value)
        elif line.startswith('Total Findings:'):
            sections['scan_summary']['total_findings'] = int(line.split(':')[1].strip())
