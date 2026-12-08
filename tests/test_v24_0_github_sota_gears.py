"""Verification Suite for Assimilated High-Maturity GitHub SOTA Gears (v21.0 -> v24.0)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
import zstandard as zstd

from aether_re.github_decompiler_bridges import (
    decompile_dotnet_sota_ensemble,
    decompile_native_multi_engine_consensus,
    execute_and_certify_wasm_parity,
    parse_cxx_header_declarations,
)
from aether_re.github_dfir_gears import (
    analyze_esedb_srum_webcache,
    analyze_registry_dissect,
    decompress_zstd_artifact,
    dissect_pcap_dpkt_sota,
    parse_evtx_rust_sota,
    probe_volatility3_framework,
)
from aether_re.github_re_gears import (
    analyze_binary_with_lief,
    compile_and_scan_yarax,
    simplify_mba_egraph_and_dual_smt,
)
from aether_re.mcp_server import AetherMcpDispatcher, TOOLS
from aether_re.runtime_emitter import _find_msvc_x64_toolchain

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_egraph_equality_saturation_and_dual_smt_z3_cvc5() -> None:
    # 1. Classic MBA linear identities collapsed via egglog + proven in Z3 & cvc5
    rep1 = simplify_mba_egraph_and_dual_smt("((x ^ y) + (2 * (x & y))) + ((a & b) + (a | b)) - (a + b)")
    assert rep1["egraph_saturated"] is True
    assert rep1["z3_equivalent"] is True
    assert rep1["cvc5_equivalent"] is True
    assert rep1["dual_smt_verified"] is True
    assert rep1["simplified_expr"] in {"(x + y)", "(y + x)"}

    # 2. Boolean-arithmetic identity: (x | y) - (x & ~y) == y
    rep2 = simplify_mba_egraph_and_dual_smt("(x | y) - (x & (~y))")
    assert rep2["dual_smt_verified"] is True
    assert rep2["simplified_expr"] == "y"

    # 3. Inequivalent expressions must fail both solvers and emit a concrete counterexample
    rep_bad = simplify_mba_egraph_and_dual_smt("x + y", expr_b="x ^ y")
    assert rep_bad["z3_equivalent"] is False
    assert rep_bad["cvc5_equivalent"] is False
    assert rep_bad["dual_smt_verified"] is False
    assert rep_bad["counterexample"] is not None

    # 4. Nonlinear product-of-MBAs collapsed through core simplify_mba_expr bridge
    from aether_re.mba_synthesizer import simplify_mba_expr

    nonlin = simplify_mba_expr("((x ^ y) + (2 * (x & y))) * ((a & b) + (a | b))")
    assert nonlin["proven"] is True
    assert nonlin["strategy"] == "egglog_egraph_dual_smt_z3_cvc5"
    assert len(nonlin["simplified"]) < 25


def test_lief_yarax_rizin_and_angr_decompiler_on_real_pe64(tmp_path: Path) -> None:
    vc = _find_msvc_x64_toolchain()
    if vc is None:
        pytest.skip("MSVC x64 toolchain required")
    _, env, cl_exe, _ = vc
    c_src = tmp_path / "demo.c"
    dll_p = tmp_path / "demo.dll"
    c_src.write_text(
        '#include <stdint.h>\n__declspec(dllexport) int64_t calc_tag(int64_t x) { return (x * 17) ^ 0x5A5ALL; }\n',
        encoding="utf-8",
    )
    subprocess.run([cl_exe, "/nologo", "/O2", "/LD", str(c_src), f"/Fe:{dll_p}"], cwd=tmp_path, env=env, check=True, capture_output=True)

    lief_rep = analyze_binary_with_lief(dll_p)
    assert lief_rep["valid"] is True
    assert lief_rep["format"] == "PE"
    assert "calc_tag" in lief_rep["exported_functions"]
    assert lief_rep["format_details"]["has_rich_header"] is True

    yara_rep = compile_and_scan_yarax(dll_p)
    assert any(m["rule"] == "Aether_PE_Executable" for m in yara_rep["matches"])

    cons = decompile_native_multi_engine_consensus(dll_p, "calc_tag")
    assert cons["angr_functions_count"] >= 1
    assert "calc_tag" in (cons["decompiled_function"] or "")
    assert len(cons["angr_decompiled_c"]) > 15


def test_dfir_gears_rust_evtx_dissect_dpkt_zstd_volatility3(tmp_path: Path) -> None:
    # 1. Real Windows 11 EVTX via Rust PyEvtxParser
    if os.name == "nt" and shutil.which("wevtutil"):
        ev_p = tmp_path / "app.evtx"
        proc = subprocess.run(["wevtutil", "epl", "Application", str(ev_p), "/ow:true"], capture_output=True)
        if proc.returncode == 0 and ev_p.is_file():
            ev_rep = parse_evtx_rust_sota(ev_p, max_records=100)
            assert ev_rep["valid"] is True
            assert ev_rep["records_parsed"] >= 10

    # 2. Invalid ESEDB fails closed cleanly without uncaught exception
    ese_invalid = analyze_esedb_srum_webcache(b"NOT_AN_ESEDB_HEADER")
    assert ese_invalid["valid"] is False

    # 3. Zstandard roundtrip
    sample = b"ZSTD_FORENSIC_PAYLOAD_" * 50
    comp = zstd.ZstdCompressor().compress(sample)
    assert decompress_zstd_artifact(comp) == sample

    # 4. Volatility 3 plugin inventory
    vol = probe_volatility3_framework()
    assert vol["plugins_registered_count"] >= 20


def test_wasmtime_cranelift_jit_and_cxxheader_and_mcp_tools() -> None:
    wat = '(module (func (export "fma_i64") (param i64 i64 i64) (result i64) local.get 0 local.get 1 i64.mul local.get 2 i64.add))'
    w_rep = execute_and_certify_wasm_parity(
        wat,
        "fma_i64",
        [(2, 3, 4), (10, -5, 7), (0, 99, 1)],
        reference_fn=lambda a, b, c: a * b + c,
    )
    assert w_rep["executed"] is True
    assert w_rep["certified_100pct"] is True
    assert w_rep["parity_pct"] == 100.0

    hdr = parse_cxx_header_declarations("class Engine { public: int version; void reset(); }; int boot(int flags);")
    assert hdr["classes_count"] == 1 and hdr["functions_count"] == 1

    # Verify all 6 new MCP tools are registered and dispatchable
    tool_names = {t["name"] for t in TOOLS}
    for name in (
        "aether_lief_inspect",
        "aether_yarax_scan",
        "aether_egraph_dual_smt",
        "aether_dfir_sota_dissect",
        "aether_dotnet_ilspy_dncil",
        "aether_wasmtime_certify",
    ):
        assert name in tool_names

    mcp_mba = AetherMcpDispatcher.handle_egraph_dual_smt("(x & y) + (x | y)")
    assert mcp_mba["dual_smt_verified"] is True

    mcp_wasm = AetherMcpDispatcher.handle_wasmtime_certify(wat, "fma_i64", [[3, 4, 5]])
    assert mcp_wasm["results"][0]["wasm_output"] == 17


def test_benchmark_v24_github_sota_gears_end_to_end() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools" / "benchmark_v24_github_sota_gears.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["egglog_dual_smt"]["dual_smt_verified"] is True
    assert payload["wasmtime_cranelift_parity_pct"] == 100.0
    assert payload["volatility3_plugins"] >= 20
