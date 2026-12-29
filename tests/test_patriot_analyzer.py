"""Unit tests for PatriotAnalyzer parsing and Win11 trailing-page peIntegrity filtering."""

import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from tests._stubs import install_stubs

install_stubs()

from app.analyzers.dynamic.patriot_analyzer import (  # noqa: E402
    PatriotAnalyzer,
    _is_windows_trailing_image_page_fp,
    _read_pe_size_of_image,
    _resolve_windows_system_binary,
)
from app.analyzers.dynamic.result_merger import merge_tool_results  # noqa: E402


def _make_minimal_pe(size_of_image, pe64=True):
    """Build a minimal valid PE32/PE32+ header buffer with the requested SizeOfImage."""
    pe_offset = 0x80
    opt_size = 0xF0 if pe64 else 0xE0
    buf = bytearray(pe_offset + 24 + opt_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_offset + 20, opt_size)
    struct.pack_into("<H", buf, pe_offset + 24, 0x20B if pe64 else 0x10B)
    struct.pack_into("<I", buf, pe_offset + 24 + 56, size_of_image)
    return bytes(buf)


SAMPLE_PATRIOT_STDOUT = """== Patriot Memory Scanner ==
Copyright 2022 Joe Desimone. All rights reserved.
Version: v0.3

=== Process Information ===
PID: 9004
Process Name: sample.exe
Elevation Status: Elevated

=== Memory Statistics ===
Total Memory Regions: 180
Total Private Memory: 6.20 MB
Total Executable Memory: 14.10 MB

=== Scan Summary ===
Scan Duration: 0.12 seconds

=== Detailed Findings ===
Total Findings: 4

Detailed Findings:

--- Finding #1 ---
Level: suspect
Type: elevatedUnbackedExecute
Process: sample.exe (PID: 9004)
Details: Elevated unbacked execute at Base: 000001dad3450000, Protection: 00000020, Size: 00000000000b8000
Timestamp: 2026-12-28 14:17:35

--- Finding #2 ---
Level: suspect
Type: peIntegrity
Process: sample.exe (PID: 9004)
Details: Executable region 00007fff495bd000 does not aligned with section header
Module Information:
  Path: \\Device\\HarddiskVolume3\\Windows\\System32\\amsi.dll
  Base Address: 0x7fff495a0000
  Size: 0.12 MB
Timestamp: 2026-12-28 14:17:35

--- Finding #3 ---
Level: suspect
Type: peIntegrity
Process: sample.exe (PID: 9004)
Details: Executable region 00007fff495af000 does not aligned with section header
Module Information:
  Path: \\Device\\HarddiskVolume3\\Windows\\System32\\amsi.dll
  Base Address: 0x7fff495a0000
  Size: 0.12 MB
Timestamp: 2026-12-28 14:17:35

--- Finding #4 ---
Level: suspect
Type: peIntegrity
Process: sample.exe (PID: 9004)
Details: Executable region 00007fff5e6a7000 does not aligned with section header
Module Information:
  Path: \\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll
  Base Address: 0x7fff5e440000
  Size: 2.41 MB
Timestamp: 2026-12-28 14:17:35
"""


class TestPatriotAnalyzer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.win_root = os.path.join(self.tmp.name, "Windows")
        os.makedirs(os.path.join(self.win_root, "System32"), exist_ok=True)
        os.makedirs(os.path.join(self.win_root, "SysWOW64"), exist_ok=True)
        os.makedirs(os.path.join(self.win_root, "WinSxS", "pkg"), exist_ok=True)

        self.amsi_path = os.path.join(self.win_root, "System32", "amsi.dll")
        with open(self.amsi_path, "wb") as fh:
            fh.write(_make_minimal_pe(0x1D000, pe64=True))

        self.ntdll_path = os.path.join(self.win_root, "System32", "ntdll.dll")
        with open(self.ntdll_path, "wb") as fh:
            fh.write(_make_minimal_pe(0x267000, pe64=True))

        self.wow_path = os.path.join(self.win_root, "SysWOW64", "kernel32.dll")
        with open(self.wow_path, "wb") as fh:
            fh.write(_make_minimal_pe(0xC9000, pe64=False))

    def tearDown(self):
        self.tmp.cleanup()

    def test_resolve_windows_system_binary_and_reject_traversal(self):
        self.assertEqual(
            _resolve_windows_system_binary(
                r"\Device\HarddiskVolume3\Windows\System32\amsi.dll",
                system_root=self.win_root,
            ),
            self.amsi_path,
        )
        self.assertEqual(
            _resolve_windows_system_binary(
                r"C:\Windows\SysWOW64\kernel32.dll",
                system_root=self.win_root,
            ),
            self.wow_path,
        )
        self.assertIsNotNone(
            _resolve_windows_system_binary(
                r"\Device\HarddiskVolume3\Windows\WinSxS\pkg\comctl32.dll",
                system_root=self.win_root,
            )
        )
        # Non-Windows path and traversal attempts must never resolve.
        self.assertIsNone(
            _resolve_windows_system_binary(
                r"\Device\HarddiskVolume3\LitterBox\Uploads\sample.exe",
                system_root=self.win_root,
            )
        )
        self.assertIsNone(
            _resolve_windows_system_binary(
                r"\Device\HarddiskVolume3\Windows\System32\..\..\LitterBox\sample.exe",
                system_root=self.win_root,
            )
        )

    def test_read_pe_size_of_image_supports_pe32_and_pe64(self):
        self.assertEqual(_read_pe_size_of_image(self.amsi_path), 0x1D000)
        self.assertEqual(_read_pe_size_of_image(self.wow_path), 0xC9000)
        self.assertIsNone(_read_pe_size_of_image(os.path.join(self.win_root, "System32", "missing.dll")))

    def test_filters_only_os_trailing_page_at_or_past_size_of_image(self):
        # Trailing page at exact Base + SizeOfImage -> suppressed.
        fp_exact = {
            "type": "peIntegrity",
            "details": "Executable region 00007fff495bd000 does not aligned with section header",
            "parsed_details": {"region_address": "00007fff495bd000", "region_decimal": 0x7FFF495BD000},
            "module_information": {
                "Path": r"\Device\HarddiskVolume3\Windows\System32\amsi.dll",
                "Base Address": "0x7fff495a0000",
            },
        }
        self.assertTrue(_is_windows_trailing_image_page_fp(fp_exact, system_root=self.win_root))

        # In-image region (RVA 0xf000 < SizeOfImage 0x1d000) -> real tampering, keep.
        in_image = {
            **fp_exact,
            "details": "Executable region 00007fff495af000 does not aligned with section header",
            "parsed_details": {"region_address": "00007fff495af000", "region_decimal": 0x7FFF495AF000},
        }
        self.assertFalse(_is_windows_trailing_image_page_fp(in_image, system_root=self.win_root))

        # Code modification / header tampering on System32 DLL -> keep.
        modified_code = {
            **fp_exact,
            "details": "Executable region 00007fff495a1000 likely modified",
            "parsed_details": {"region_address": "00007fff495a1000", "region_decimal": 0x7FFF495A1000},
        }
        self.assertFalse(_is_windows_trailing_image_page_fp(modified_code, system_root=self.win_root))

        header_tampered = {
            **fp_exact,
            "details": "PE Header tampered in memory",
            "parsed_details": {},
        }
        self.assertFalse(_is_windows_trailing_image_page_fp(header_tampered, system_root=self.win_root))

        # Non-OS binary -> keep even at Base + SizeOfImage.
        non_os = {
            **fp_exact,
            "module_information": {
                "Path": r"\Device\HarddiskVolume3\LitterBox\Uploads\sample.exe",
                "Base Address": "0x7fff495a0000",
            },
        }
        self.assertFalse(_is_windows_trailing_image_page_fp(non_os, system_root=self.win_root))

        # Missing file on disk -> fail closed (keep).
        missing = {
            **fp_exact,
            "module_information": {
                "Path": r"\Device\HarddiskVolume3\Windows\System32\nonexistent.dll",
                "Base Address": "0x7fff495a0000",
            },
        }
        self.assertFalse(_is_windows_trailing_image_page_fp(missing, system_root=self.win_root))

    def test_analyze_filters_fps_renumbers_and_updates_summary(self):
        cfg = {
            "analysis": {
                "dynamic": {
                    "patriot": {
                        "tool_path": "Patriot.exe",
                        "command": "{tool_path} -p {pid}",
                        "timeout": 30,
                    }
                }
            }
        }
        analyzer = PatriotAnalyzer(cfg)
        with patch.dict(os.environ, {"SystemRoot": self.win_root}):
            with patch.object(analyzer, "_run_subprocess", return_value=(SAMPLE_PATRIOT_STDOUT, "", 0)):
                analyzer.analyze(9004)

        res = analyzer.get_results()
        self.assertEqual(res["status"], "completed")
        findings = res["findings"]["findings"]
        # #2 (amsi.dll at SizeOfImage) and #4 (ntdll.dll at SizeOfImage) filtered;
        # #1 (elevatedUnbackedExecute) and #3 (amsi.dll in-image RVA 0xf000) kept.
        self.assertEqual(len(findings), 2)
        self.assertEqual(res["findings"]["scan_summary"]["total_findings"], 2)
        self.assertEqual([f["finding_number"] for f in findings], [1, 2])
        self.assertEqual(findings[0]["type"], "elevatedUnbackedExecute")
        self.assertEqual(findings[1]["type"], "peIntegrity")
        self.assertEqual(findings[1]["parsed_details"]["region_address"], "00007fff495af000")

        merged = merge_tool_results("patriot", [({"pid": 9004, "ppid": 1, "name": "sample.exe", "is_root": True}, res)])
        self.assertEqual(merged["findings"]["scan_summary"]["total_findings"], 2)
        self.assertEqual(
            merged["findings"]["scan_summary"]["findings_by_type"],
            {"elevatedUnbackedExecute": 1, "peIntegrity": 1},
        )

    def test_all_fps_yields_clean_zero_findings(self):
        only_fp_stdout = """== Patriot Memory Scanner ==
=== Process Information ===
PID: 1234
Process Name: python.exe
Elevation Status: Elevated
=== Scan Summary ===
Scan Duration: 0.01 seconds
=== Detailed Findings ===
Total Findings: 1
--- Finding #1 ---
Level: suspect
Type: peIntegrity
Process: python.exe (PID: 1234)
Details: Executable region 00007fff495bd000 does not aligned with section header
Module Information:
  Path: \\Device\\HarddiskVolume3\\Windows\\System32\\amsi.dll
  Base Address: 0x7fff495a0000
  Size: 0.12 MB
Timestamp: 2026-12-28 14:17:35
"""
        cfg = {
            "analysis": {
                "dynamic": {
                    "patriot": {
                        "tool_path": "Patriot.exe",
                        "command": "{tool_path} -p {pid}",
                        "timeout": 30,
                    }
                }
            }
        }
        analyzer = PatriotAnalyzer(cfg)
        with patch.dict(os.environ, {"SystemRoot": self.win_root}):
            with patch.object(analyzer, "_run_subprocess", return_value=(only_fp_stdout, "", 0)):
                analyzer.analyze(1234)

        res = analyzer.get_results()
        self.assertEqual(res["findings"]["findings"], [])
        self.assertEqual(res["findings"]["scan_summary"]["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
