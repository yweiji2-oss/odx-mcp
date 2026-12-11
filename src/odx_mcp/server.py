"""odx-mcp MCP Server 入口（基于官方 mcp 2.x MCPServer 暴露 5 大只读诊断工具）。"""

from __future__ import annotations

import argparse
from typing import Any

from mcp.server.mcpserver import MCPServer

from . import __version__

from .auditor import lint_odx_database as _lint_odx_database
from .extractor import (
    decode_uds_payload as _decode_uds_payload,
    get_service_contract as _get_service_contract,
    list_diag_layers as _list_diag_layers,
    search_services_and_dids as _search_services_and_dids,
)


def create_server() -> MCPServer:
    """创建并注册全部 5 个只读 ODX/PDX MCP 工具的服务器实例。"""
    server = MCPServer(
        name="odx-mcp",
        title="odx-mcp",
        version=__version__,
        description="100% Local-First ASAM ODX/PDX read-only inspection, UDS decoding and linting MCP Server",
        instructions="100% 本地离线的 ASAM ODX/PDX 只读解析、服务检索、报文反解与质量体检工具集。",
    )

    @server.tool(
        name="list_diag_layers",
        description="列出指定 .pdx 或 .odx 文件中的所有 ECU 变体及诊断层名称与 LogicalLink。",
    )
    def list_diag_layers(pdx_path: str) -> list[dict[str, Any]]:
        return [item.model_dump() for item in _list_diag_layers(pdx_path)]

    @server.tool(
        name="search_services_and_dids",
        description="在指定 ECU 内按服务名、描述、语义或十六进制 DID（如 F190）模糊搜索诊断服务。",
    )
    def search_services_and_dids(pdx_path: str, ecu: str, query: str) -> list[dict[str, Any]]:
        return _search_services_and_dids(pdx_path, ecu, query)

    @server.tool(
        name="get_service_contract",
        description="返回目标服务的请求参数表、数据类型、物理换算公式 (CompuMethod) 及正/负响应字段。",
    )
    def get_service_contract(pdx_path: str, ecu: str, service_shortname: str) -> dict[str, Any]:
        return _get_service_contract(pdx_path, ecu, service_shortname).model_dump()

    @server.tool(
        name="decode_uds_payload",
        description="按指定 ECU 的 ODX 定义将原始十六进制 UDS 报文解码为物理参数与服务名。",
    )
    def decode_uds_payload(pdx_path: str, ecu: str, raw_hex: str) -> dict[str, Any]:
        return _decode_uds_payload(pdx_path, ecu, raw_hex).model_dump()

    @server.tool(
        name="lint_odx_database",
        description="体检 .pdx/.odx 数据库是否存在空诊断层、重复服务名或缺失 DOP 引用等缺陷。",
    )
    def lint_odx_database(pdx_path: str) -> dict[str, Any]:
        return _lint_odx_database(pdx_path).model_dump()

    return server


mcp = create_server()


def main(argv: list[str] | None = None) -> None:
    """解析命令行参数并按指定传输协议启动 odx-mcp Server。"""
    parser = argparse.ArgumentParser(
        prog="odx-mcp",
        description="100% Local-First ASAM ODX/PDX read-only inspection MCP Server",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"odx-mcp {__version__}",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "sse", "streamable-http"),
        default="stdio",
        help="MCP 传输方式（默认 stdio）。",
    )
    args = parser.parse_args(argv)
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
