"""odx-mcp 强类型数据契约模型与跨模块共享辅助函数。"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

_HEX_CLEAN_RE = re.compile(r"[\s,:\-_]+")


def normalize_hex_string(raw_hex: str) -> bytes:
    """将各种常见写法的十六进制字符串（如 '0x22 F1 90'、'62-F1-90'）规范化为 bytes。"""
    if not isinstance(raw_hex, str) or not raw_hex.strip():
        raise ValueError("原始报文不能为空。-> 修复建议: 请提供有效的十六进制字节串，例如 '22 F1 90'。")

    cleaned = _HEX_CLEAN_RE.sub("", raw_hex.strip())
    # 支持每字节或整串带 0x/0X 前缀的写法
    cleaned = cleaned.replace("0x", "").replace("0X", "")
    if not cleaned:
        raise ValueError(f"报文 '{raw_hex}' 不包含有效十六进制字符。-> 修复建议: 移除非法符号并传入偶数字节十六进制串。")
    if len(cleaned) % 2 != 0:
        raise ValueError(
            f"报文 '{raw_hex}' 规范化后长度 ({len(cleaned)}) 为奇数，无法构成完整字节。"
            "-> 修复建议: 为单字符半字节补前导 0（例如 'A' -> '0A'）。"
        )
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"报文 '{raw_hex}' 含有非十六进制字符: {exc}。"
            "-> 修复建议: 仅允许 0-9、A-F 及空格/分隔符。"
        ) from exc


def format_hex_bytes(data: bytes | bytearray) -> str:
    """将字节序列格式化为大写空格分隔十六进制串。"""
    return bytes(data).hex(" ").upper()


def make_json_safe(value: Any) -> Any:
    """将 odxtools 解码返回值递归转换为可 JSON 序列化的基础类型。"""
    if isinstance(value, (bytes, bytearray)):
        return format_hex_bytes(value)
    if isinstance(value, dict):
        return {str(k): make_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [make_json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def real_class_name(obj: Any) -> str:
    """返回对象真实类名（穿透 odxtools 内部 weakref.ProxyType 代理）。"""
    return obj.__class__.__name__


class DiagLayerSummary(BaseModel):
    """单个诊断层 / ECU 变体的基础摘要信息。"""

    short_name: str
    long_name: str | None = None
    layer_type: str
    service_count: int
    is_ecu_variant: bool = False
    logical_link: str


class CompuScaleSummary(BaseModel):
    """CompuMethod 单条分段缩放或枚举条目摘要。"""

    lower_limit: str | None = None
    upper_limit: str | None = None
    scale_factor: float | None = None
    offset: float | None = None
    const_value: str | None = None


class CompuMethodSummary(BaseModel):
    """DOP 物理换算规则摘要（线性系数、多段缩放、文本表等）。"""

    category: str
    internal_type: str | None = None
    physical_type: str | None = None
    scale_factor: float | None = None
    offset: float | None = None
    text_table: dict[str, str] = Field(default_factory=dict)
    scales: list[CompuScaleSummary] = Field(default_factory=list)


class TableRowContract(BaseModel):
    """TableKey / TableStruct 表中单个行条目的完整契约。"""

    short_name: str
    long_name: str | None = None
    key: str | None = None
    key_hex: str | None = None
    structure_name: str | None = None
    parameters: list[ParameterContract] = Field(default_factory=list)


class MuxCaseContract(BaseModel):
    """Multiplexer 多路复用单个分支的契约定义。"""

    short_name: str
    lower_limit: str | None = None
    upper_limit: str | None = None
    is_default: bool = False
    structure_name: str | None = None
    parameters: list[ParameterContract] = Field(default_factory=list)


class ParameterContract(BaseModel):
    """UDS 请求或响应中的单个参数契约（支持嵌套结构、表驱动与多路复用）。"""

    short_name: str
    long_name: str | None = None
    param_type: str
    semantic: str | None = None
    byte_position: int | None = None
    bit_position: int | None = None
    bit_length: int | None = None
    coded_value: str | None = None
    physical_default: str | None = None
    dop_name: str | None = None
    dop_type: str | None = None
    data_type: str | None = None
    length_type: str | None = None
    min_length: int | None = None
    max_length: int | None = None
    unit: str | None = None
    compu_method: CompuMethodSummary | None = None
    sub_parameters: list[ParameterContract] = Field(default_factory=list)
    table_name: str | None = None
    table_key_param: str | None = None
    table_rows: list[TableRowContract] = Field(default_factory=list)
    mux_switch_key: str | None = None
    mux_cases: list[MuxCaseContract] = Field(default_factory=list)
    dtc_count: int | None = None
    env_data_param_ref: str | None = None
    env_data_count: int | None = None


ParameterContract.model_rebuild()
TableRowContract.model_rebuild()
MuxCaseContract.model_rebuild()


class ResponseContract(BaseModel):
    """正响应或负响应结构契约。"""

    short_name: str
    response_type: str
    parameters: list[ParameterContract] = Field(default_factory=list)


class ServiceContract(BaseModel):
    """单个诊断服务的完整契约（请求 + 正/负响应 + 物理换算）。"""

    ecu: str
    short_name: str
    long_name: str | None = None
    semantic: str | None = None
    request_prefix_hex: str | None = None
    pos_response_suppressible: bool = False
    request_parameters: list[ParameterContract] = Field(default_factory=list)
    positive_responses: list[ResponseContract] = Field(default_factory=list)
    negative_responses: list[ResponseContract] = Field(default_factory=list)


class EcuWhitelist(BaseModel):
    """单个 ECU 导出的确定性白名单切片。"""

    ecu_name: str
    logical_link: str
    layer_type: str
    services: list[ServiceContract] = Field(default_factory=list)


class OdxWhitelist(BaseModel):
    """从 PDX/ODX 导出的全库白名单快照（供下游编译与校验零幻觉锁死）。"""

    source_file: str
    database_short_name: str
    ecus: list[EcuWhitelist] = Field(default_factory=list)


class DecodedMessage(BaseModel):
    """UDS 原始报文解码结果。"""

    ecu: str
    raw_hex: str
    matched: bool
    service_shortname: str | None = None
    coding_object_name: str | None = None
    message_kind: Literal["request", "positive_response", "negative_response", "unknown"] = "unknown"
    decoded_params: dict[str, Any] = Field(default_factory=dict)
    hint: str | None = None
    candidates: list[dict[str, Any]] = Field(default_factory=list)


class AuditFinding(BaseModel):
    """ODX 数据库体检单条缺陷记录（强制附带可执行 hint）。"""

    code: str
    severity: Literal["ERROR", "WARNING", "INFO"]
    location: str
    message: str
    hint: str


class AuditReport(BaseModel):
    """ODX 数据库体检汇总报告。"""

    source_file: str
    database_short_name: str
    layer_count: int
    ecu_count: int
    total_services: int
    error_count: int
    warning_count: int
    passed: bool
    findings: list[AuditFinding] = Field(default_factory=list)
