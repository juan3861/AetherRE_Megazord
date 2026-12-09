"""Verification Suite for v25.0 Maximum-Stress Industrial Torture, Bottleneck Elimination & JVM/ISO/FLIRT Gears."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from aether_re.mcp_server import AetherMcpDispatcher, TOOLS

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v25_mcp_tools_jvm_flirt_and_iso_modes() -> None:
    names = {t["name"] for t in TOOLS}
    assert "aether_jvm_android_decompile" in names
    assert "aether_flirt_b2s_scan" in names
    dfir_tool = next(t for t in TOOLS if t["name"] == "aether_dfir_sota_dissect")
    assert "iso" in dfir_tool["inputSchema"]["properties"]["mode"]["enum"]


def test_v25_maximum_stress_industrial_torture_campaign() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools" / "stress_v25_industrial_torture.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # Verify Unicorn/VEH faulthandler spam is 100% eliminated from stderr!
    assert "Windows fatal exception: access violation" not in proc.stderr

    rep = json.loads(proc.stdout)
    mb = rep["megabyte_system_binaries"]
    if not mb.get("skipped"):
        assert mb["kernel32_exports_total"] >= 1000
        assert mb["yarax_25x_throughput_mb_s"] >= 20.0
        assert mb["pkcs7_der_warnings"] == 0

    mc = rep["multicore_16_thread_torture"]
    assert mc["all_passed"] is True and mc["jobs_completed"] == 64

    fz = rep["adversarial_fuzz_120"]
    assert fz["fuzz_cases_executed"] == 120 and fz["unhandled_exceptions"] == 0

    jif = rep["jvm_iso_flirt_sota"]
    assert jif["jvm_decompiler"] == "leibnitz27/cfr-0.152"
    assert jif["android_decompiler"] == "skylot/jadx-1.5.1"
    assert jif["iso_forensic_files"] == 1
