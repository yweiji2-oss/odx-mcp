"""odx-mcp 核心解析、编解码往返、数据库体检与 MCP 工具注册测试。"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from odx_mcp import __version__
from odx_mcp.auditor import lint_odx_database
from odx_mcp.extractor import (
    decode_uds_payload,
    export_whitelist,
    get_service_contract,
    list_diag_layers,
    load_database,
    search_services_and_dids,
)
from odx_mcp.server import create_server, main


def _resolve_sample_pdx() -> Path:
    """兼容 Monorepo 与独立发布目录定位公开示例 somersault.pdx。"""
    env_pdx = os.environ.get("ODX_MCP_SAMPLE_PDX")
    if env_pdx:
        env_path = Path(env_pdx)
        if env_path.is_file():
            return env_path

    fixture_path = Path(__file__).resolve().parent / "fixtures" / "somersault.pdx"
    if fixture_path.is_file():
        return fixture_path

    parents = Path(__file__).resolve().parents
    if len(parents) > 3:
        repo_sample = parents[3] / "samples" / "pdx" / "somersault.pdx"
        if repo_sample.is_file():
            return repo_sample

    raise FileNotFoundError(
        "未找到示例数据库 somersault.pdx。"
        "-> 修复建议: 在独立目录运行测试时，请设置环境变量 ODX_MCP_SAMPLE_PDX 指向有效 .pdx 文件。"
    )


SAMPLE_PDX = _resolve_sample_pdx()


def test_list_diag_layers_and_search() -> None:
    layers = list_diag_layers(SAMPLE_PDX)
    names = {layer.short_name for layer in layers}
    assert "LL_Gateway_UDS" in names
    assert "SomersaultECU_Base" in names

    # 按 DID 十六进制和关键字分别搜索
    vin_hits = search_services_and_dids(SAMPLE_PDX, "LL_Gateway_UDS", "F190")
    assert len(vin_hits) == 1
    assert vin_hits[0]["short_name"] == "RQ_ReadDataByIdentifier_VIN"

    routine_hits = search_services_and_dids(SAMPLE_PDX, "LL_Gateway_UDS", "SelfTest")
    assert [item["short_name"] for item in routine_hits] == ["RoutineControl_SelfTest_F001"]


def test_get_service_contract_compu_methods() -> None:
    # 线性换算服务
    volt_contract = get_service_contract(SAMPLE_PDX, "LL_Gateway_UDS", "ReadBatteryVoltage_F1A0")
    assert volt_contract.request_prefix_hex == "22 F1 A0"
    volt_params = {p.short_name: p for p in volt_contract.positive_responses[0].parameters}
    assert "voltage_v" in volt_params
    v_param = volt_params["voltage_v"]
    assert v_param.unit == "V"
    assert v_param.compu_method is not None
    assert v_param.compu_method.category == "LINEAR"
    assert v_param.compu_method.scale_factor == pytest.approx(0.01)

    # 文本表服务
    routine_contract = get_service_contract(SAMPLE_PDX, "LL_Gateway_UDS", "RoutineControl_SelfTest_F001")
    r_params = {p.short_name: p for p in routine_contract.positive_responses[0].parameters}
    state_param = r_params["systemState"]
    assert state_param.compu_method is not None
    assert state_param.compu_method.category == "TEXTTABLE"
    assert state_param.compu_method.text_table["1"] == "ACTIVE"


def test_encode_and_decode_uds_payload_roundtrip() -> None:
    db = load_database(SAMPLE_PDX)
    ecu = db.ecus.LL_Gateway_UDS

    # 1. 编码并解码请求报文
    req_bytes = ecu.services.RQ_ReadDataByIdentifier_VIN.encode_request()
    decoded_req = decode_uds_payload(SAMPLE_PDX, "LL_Gateway_UDS", req_bytes.hex(" "))
    assert decoded_req.matched is True
    assert decoded_req.message_kind == "request"
    assert decoded_req.service_shortname == "RQ_ReadDataByIdentifier_VIN"

    # 2. 编码并解码正响应报文 (12.45 V -> 0x04DD)
    resp_bytes = ecu.services.ReadBatteryVoltage_F1A0.encode_positive_response(
        b"\x22\xf1\xa0",
        voltage_v=12.45,
    )
    decoded_resp = decode_uds_payload(SAMPLE_PDX, "LL_Gateway_UDS", f"0x{resp_bytes.hex()}")
    assert decoded_resp.matched is True
    assert decoded_resp.message_kind == "positive_response"
    assert decoded_resp.service_shortname == "ReadBatteryVoltage_F1A0"
    assert decoded_resp.decoded_params["voltage_v"] == pytest.approx(12.45)


def test_export_whitelist_json_and_auditor() -> None:
    whitelist = export_whitelist(SAMPLE_PDX)
    payload = json.loads(whitelist.model_dump_json())
    assert payload["database_short_name"] == "somersault"
    assert len(payload["ecus"]) == 1
    assert payload["ecus"][0]["logical_link"] == "LL_Gateway_UDS"
    service_names = {s["short_name"] for s in payload["ecus"][0]["services"]}
    assert {
        "DiagnosticSessionControl",
        "RQ_ReadDataByIdentifier_VIN",
        "ReadBatteryVoltage_F1A0",
        "RoutineControl_SelfTest_F001",
    }.issubset(service_names)

    report = lint_odx_database(SAMPLE_PDX)
    assert report.passed is True
    assert report.error_count == 0


def test_mcp_server_registers_all_five_tools() -> None:
    server = create_server()
    tools = asyncio.run(server.list_tools())
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "list_diag_layers",
        "search_services_and_dids",
        "get_service_contract",
        "decode_uds_payload",
        "lint_odx_database",
    }


def test_mcp_stdio_end_to_end_five_tools(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"odx-mcp {__version__}" in captured.out

    async def _run_stdio_roundtrip() -> None:
        params = StdioServerParameters(command=sys.executable, args=["-m", "odx_mcp.server"])
        pdx_str = str(SAMPLE_PDX)
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                init = await session.initialize()
                assert init.server_info.name == "odx-mcp"
                assert init.server_info.version == __version__

                tools_resp = await session.list_tools()
                assert {t.name for t in tools_resp.tools} == {
                    "list_diag_layers",
                    "search_services_and_dids",
                    "get_service_contract",
                    "decode_uds_payload",
                    "lint_odx_database",
                }

                r1 = await session.call_tool("list_diag_layers", {"pdx_path": pdx_str})
                assert r1.is_error is False
                layers_payload = [json.loads(c.text) for c in r1.content]
                assert {"LL_Gateway_UDS", "SomersaultECU_Base"}.issubset(
                    {item["short_name"] for item in layers_payload}
                )

                r2 = await session.call_tool(
                    "search_services_and_dids",
                    {"pdx_path": pdx_str, "ecu": "LL_Gateway_UDS", "query": "F190"},
                )
                assert r2.is_error is False
                search_payload = [json.loads(c.text) for c in r2.content]
                assert len(search_payload) == 1
                assert search_payload[0]["short_name"] == "RQ_ReadDataByIdentifier_VIN"

                r3 = await session.call_tool(
                    "get_service_contract",
                    {
                        "pdx_path": pdx_str,
                        "ecu": "LL_Gateway_UDS",
                        "service_shortname": "ReadBatteryVoltage_F1A0",
                    },
                )
                assert r3.is_error is False
                contract_payload = json.loads(r3.content[0].text)
                assert contract_payload["request_prefix_hex"] == "22 F1 A0"
                pos_params = {
                    p["short_name"]: p for p in contract_payload["positive_responses"][0]["parameters"]
                }
                assert pos_params["voltage_v"]["compu_method"]["category"] == "LINEAR"

                r4 = await session.call_tool(
                    "decode_uds_payload",
                    {"pdx_path": pdx_str, "ecu": "LL_Gateway_UDS", "raw_hex": "62 F1 A0 04 DD"},
                )
                assert r4.is_error is False
                decoded_payload = json.loads(r4.content[0].text)
                assert decoded_payload["matched"] is True
                assert decoded_payload["message_kind"] == "positive_response"
                assert decoded_payload["decoded_params"]["voltage_v"] == pytest.approx(12.45)

                r5 = await session.call_tool("lint_odx_database", {"pdx_path": pdx_str})
                assert r5.is_error is False
                audit_payload = json.loads(r5.content[0].text)
                assert audit_payload["passed"] is True
                assert audit_payload["error_count"] == 0

    asyncio.run(_run_stdio_roundtrip())
