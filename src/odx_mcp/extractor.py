"""基于开源库 odxtools 的只读 ASAM ODX/PDX 解析与白名单导出核心。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import odxtools
from odxtools.database import Database
from odxtools.request import Request

from .models import (
    CompuMethodSummary,
    DecodedMessage,
    DiagLayerSummary,
    EcuWhitelist,
    OdxWhitelist,
    ParameterContract,
    ResponseContract,
    ServiceContract,
    format_hex_bytes,
    make_json_safe,
    normalize_hex_string,
)


def load_database(pdx_path: str | Path) -> Database:
    """安全加载本地 .pdx 或 .odx* 文件为 odxtools Database 对象。"""
    path = Path(pdx_path)
    if not path.exists():
        raise FileNotFoundError(
            f"未找到诊断数据库文件: '{path}'。"
            "-> 修复建议: 请确认 .pdx / .odx 文件路径正确且位于本地磁盘。"
        )
    if not path.is_file():
        raise ValueError(
            f"路径 '{path}' 不是有效文件。"
            "-> 修复建议: 请传入具体的 .pdx 或 .odx-d 文件路径。"
        )
    try:
        return odxtools.load_file(path)
    except Exception as exc:
        raise ValueError(
            f"解析诊断数据库 '{path}' 失败: {exc}。"
            "-> 修复建议: 请核实该文件为完整的 ASAM ODX 2.x 或 PDX 归档包。"
        ) from exc


def _resolve_layer(db: Database, ecu: str) -> Any:
    """优先从 ecus 解析目标 ECU，若未命中则回退匹配 diag_layers 并附可选项提示。"""
    for layer in db.ecus:
        if layer.short_name == ecu:
            return layer
    for layer in db.diag_layers:
        if layer.short_name == ecu:
            return layer

    available_ecus = [layer.short_name for layer in db.ecus]
    available_layers = [layer.short_name for layer in db.diag_layers]
    hint_pool = available_ecus or available_layers
    raise KeyError(
        f"在数据库 '{db.short_name}' 中未找到 ECU 或诊断层 '{ecu}'。"
        f"-> 修复建议: 请从以下可用对象中选择: {hint_pool}"
    )


def _enum_name(val: Any) -> str | None:
    if val is None:
        return None
    return getattr(val, "name", None) or str(val)


def _extract_compu_summary(dop: Any) -> CompuMethodSummary | None:
    """安全提取 DataObjectProperty 中的物理换算规则，复杂结构 DOP 优雅降级。"""
    if dop is None:
        return None
    compu = getattr(dop, "compu_method", None)
    if compu is None:
        return None

    category = _enum_name(getattr(compu, "category", None)) or type(compu).__name__
    internal_type = _enum_name(getattr(compu, "internal_type", None))
    physical_type = _enum_name(getattr(compu, "physical_type", None))

    scale_factor: float | None = None
    offset: float | None = None
    text_table: dict[str, str] = {}

    i2p = getattr(compu, "compu_internal_to_phys", None)
    scales = getattr(i2p, "compu_scales", None) if i2p is not None else None
    if scales:
        for scale in scales:
            coeffs = getattr(scale, "compu_rational_coeffs", None)
            if coeffs is not None and scale_factor is None:
                numerators = list(getattr(coeffs, "numerators", []) or [])
                denominators = list(getattr(coeffs, "denominators", []) or [])
                denom = float(denominators[0]) if denominators else 1.0
                if denom != 0.0:
                    offset = float(numerators[0]) / denom if len(numerators) >= 1 else 0.0
                    scale_factor = float(numerators[1]) / denom if len(numerators) >= 2 else 0.0

            compu_const = getattr(scale, "compu_const", None)
            if compu_const is not None:
                label = getattr(compu_const, "vt", None)
                if label is None:
                    label = getattr(compu_const, "v", None)
                lower = getattr(scale, "lower_limit", None)
                upper = getattr(scale, "upper_limit", None)
                low_val = getattr(lower, "value_raw", None)
                high_val = getattr(upper, "value_raw", None)
                if label is not None and low_val is not None:
                    key = str(low_val) if high_val is None or high_val == low_val else f"{low_val}..{high_val}"
                    text_table[key] = str(label)

    return CompuMethodSummary(
        category=str(category),
        internal_type=internal_type,
        physical_type=physical_type,
        scale_factor=scale_factor,
        offset=offset,
        text_table=text_table,
    )


def _extract_param_contract(param: Any) -> ParameterContract:
    """将 odxtools 参数对象转换为强类型 ParameterContract。"""
    param_type = type(param).__name__
    coded_val_raw = getattr(param, "coded_value_raw", None)
    if coded_val_raw is None and hasattr(param, "coded_value"):
        coded_val_raw = getattr(param, "coded_value", None)

    bit_length: int | None = None
    data_type: str | None = None
    dop_name: str | None = None
    unit_display: str | None = None
    compu_summary: CompuMethodSummary | None = None

    dct = getattr(param, "diag_coded_type", None)
    if dct is not None:
        bit_length = getattr(dct, "bit_length", None)
        data_type = _enum_name(getattr(dct, "base_data_type", None))

    dop = getattr(param, "dop", None)
    if dop is not None:
        dop_name = getattr(dop, "short_name", None)
        dop_dct = getattr(dop, "diag_coded_type", None)
        if bit_length is None and dop_dct is not None:
            bit_length = getattr(dop_dct, "bit_length", None)
        phys_type = getattr(dop, "physical_type", None)
        if phys_type is not None:
            data_type = _enum_name(getattr(phys_type, "base_data_type", None)) or data_type
        elif dop_dct is not None and data_type is None:
            data_type = _enum_name(getattr(dop_dct, "base_data_type", None))

        unit = getattr(dop, "unit", None)
        if unit is not None:
            unit_display = getattr(unit, "display_name", None) or getattr(unit, "short_name", None)
        compu_summary = _extract_compu_summary(dop)
    elif hasattr(param, "byte_length"):
        byte_len = getattr(param, "byte_length", None)
        if isinstance(byte_len, int):
            bit_length = byte_len * 8

    phys_default = getattr(param, "physical_default_value_raw", None)

    return ParameterContract(
        short_name=param.short_name,
        long_name=getattr(param, "long_name", None),
        param_type=param_type,
        semantic=getattr(param, "semantic", None),
        byte_position=getattr(param, "byte_position", None),
        bit_position=getattr(param, "bit_position", None),
        bit_length=bit_length,
        coded_value=str(coded_val_raw) if coded_val_raw is not None else None,
        physical_default=str(phys_default) if phys_default is not None else None,
        dop_name=dop_name,
        data_type=data_type,
        unit=unit_display,
        compu_method=compu_summary,
    )


def _extract_request_prefix_hex(service: Any) -> str | None:
    """尽可能提取诊断服务的静态请求前缀字节（如 '22 F1 90' / '10'）。"""
    req = getattr(service, "request", None)
    if req is None:
        return None
    params = list(getattr(req, "parameters", []) or [])
    if not params:
        return None

    # 优先对无自由参数的请求直接编码
    free_params = list(getattr(service, "free_parameters", []) or [])
    if not free_params:
        try:
            encoded = service.encode_request()
            return format_hex_bytes(encoded)
        except Exception:
            pass

    # 若含自由参数，收集开头连续 CodedConstParameter 形成前缀字节
    prefix_chunks: list[str] = []
    sorted_params = sorted(params, key=lambda p: getattr(p, "byte_position", 0) or 0)
    for param in sorted_params:
        if type(param).__name__ != "CodedConstParameter":
            break
        coded = getattr(param, "coded_value", None)
        if coded is None:
            raw = getattr(param, "coded_value_raw", None)
            if raw is None:
                break
            try:
                coded = int(str(raw), 0)
            except ValueError:
                break
        dct = getattr(param, "diag_coded_type", None)
        bit_len = getattr(dct, "bit_length", None) or 8
        byte_len = max(1, (bit_len + 7) // 8)
        if isinstance(coded, int):
            try:
                chunk = coded.to_bytes(byte_len, byteorder="big")
                prefix_chunks.append(format_hex_bytes(chunk))
            except OverflowError:
                break
        else:
            break
    return " ".join(prefix_chunks) if prefix_chunks else None


def _build_service_contract(ecu_name: str, service: Any) -> ServiceContract:
    """将单个 DiagService 构建为强类型 ServiceContract。"""
    req = getattr(service, "request", None)
    req_params = [_extract_param_contract(p) for p in getattr(req, "parameters", [])] if req is not None else []

    pos_resps = [
        ResponseContract(
            short_name=resp.short_name,
            response_type=_enum_name(getattr(resp, "response_type", None)) or "POSITIVE",
            parameters=[_extract_param_contract(p) for p in getattr(resp, "parameters", [])],
        )
        for resp in list(getattr(service, "positive_responses", []) or [])
    ]

    neg_resps = [
        ResponseContract(
            short_name=resp.short_name,
            response_type=_enum_name(getattr(resp, "response_type", None)) or "NEGATIVE",
            parameters=[_extract_param_contract(p) for p in getattr(resp, "parameters", [])],
        )
        for resp in list(getattr(service, "negative_responses", []) or [])
    ]

    return ServiceContract(
        ecu=ecu_name,
        short_name=service.short_name,
        long_name=getattr(service, "long_name", None),
        semantic=getattr(service, "semantic", None),
        request_prefix_hex=_extract_request_prefix_hex(service),
        pos_response_suppressible=bool(getattr(service, "pos_response_suppressible", False)),
        request_parameters=req_params,
        positive_responses=pos_resps,
        negative_responses=neg_resps,
    )


def list_diag_layers(pdx_path: str | Path) -> list[DiagLayerSummary]:
    """列出 PDX/ODX 文件中的所有诊断层及 ECU 变体信息。"""
    db = load_database(pdx_path)
    ecu_names = {ecu.short_name for ecu in db.ecus}
    summaries: list[DiagLayerSummary] = []

    for layer in db.diag_layers:
        layer_type = _enum_name(getattr(layer, "variant_type", None)) or "UNKNOWN"
        services = list(getattr(layer, "services", []) or [])
        summaries.append(
            DiagLayerSummary(
                short_name=layer.short_name,
                long_name=getattr(layer, "long_name", None),
                layer_type=str(layer_type),
                service_count=len(services),
                is_ecu_variant=layer.short_name in ecu_names,
                logical_link=layer.short_name,
            )
        )
    return summaries


def search_services_and_dids(
    pdx_path: str | Path,
    ecu: str,
    query: str,
) -> list[dict[str, Any]]:
    """在指定 ECU 内按服务名、长名、语义或请求十六进制前缀（如 'F190' / '22 F1 90'）模糊搜索。"""
    db = load_database(pdx_path)
    layer = _resolve_layer(db, ecu)
    q_raw = query.strip()
    q_lower = q_raw.lower()
    q_compact_hex = q_lower.replace("0x", "").replace(" ", "").replace("-", "")

    matches: list[dict[str, Any]] = []
    for svc in list(getattr(layer, "services", []) or []):
        short_name = svc.short_name
        long_name = getattr(svc, "long_name", None) or ""
        semantic = getattr(svc, "semantic", None) or ""
        prefix_hex = _extract_request_prefix_hex(svc) or ""
        prefix_compact = prefix_hex.lower().replace(" ", "")

        hit = (
            not q_lower
            or q_lower in short_name.lower()
            or q_lower in long_name.lower()
            or q_lower in semantic.lower()
            or (q_compact_hex and q_compact_hex in prefix_compact)
        )
        if hit:
            matches.append(
                {
                    "ecu": layer.short_name,
                    "short_name": short_name,
                    "long_name": long_name or None,
                    "semantic": semantic or None,
                    "request_prefix_hex": prefix_hex or None,
                }
            )
    return matches


def get_service_contract(
    pdx_path: str | Path,
    ecu: str,
    service_shortname: str,
) -> ServiceContract:
    """获取指定 ECU 下目标服务的完整请求/响应契约与物理换算规则。"""
    db = load_database(pdx_path)
    layer = _resolve_layer(db, ecu)
    for svc in list(getattr(layer, "services", []) or []):
        if svc.short_name == service_shortname:
            return _build_service_contract(layer.short_name, svc)

    available = [svc.short_name for svc in list(getattr(layer, "services", []) or [])]
    raise KeyError(
        f"ECU '{layer.short_name}' 中不存在服务 '{service_shortname}'。"
        f"-> 修复建议: 请从以下有效服务 ShortName 中选择: {available}"
    )


def export_whitelist(
    pdx_path: str | Path,
    ecu: str | None = None,
) -> OdxWhitelist:
    """从 PDX/ODX 导出供确定性编译器锁死服务名与逻辑链路的 JSON 白名单。"""
    db = load_database(pdx_path)
    if ecu is not None:
        target_layers = [_resolve_layer(db, ecu)]
    else:
        target_layers = list(db.ecus) if len(db.ecus) > 0 else list(db.base_variants)

    ecu_entries: list[EcuWhitelist] = []
    for layer in target_layers:
        layer_type = _enum_name(getattr(layer, "variant_type", None)) or "UNKNOWN"
        services = [_build_service_contract(layer.short_name, svc) for svc in list(getattr(layer, "services", []) or [])]
        ecu_entries.append(
            EcuWhitelist(
                ecu_name=layer.short_name,
                logical_link=layer.short_name,
                layer_type=str(layer_type),
                services=services,
            )
        )

    return OdxWhitelist(
        source_file=str(Path(pdx_path)),
        database_short_name=db.short_name,
        ecus=ecu_entries,
    )


def decode_uds_payload(
    pdx_path: str | Path,
    ecu: str,
    raw_hex: str,
) -> DecodedMessage:
    """按照指定 ECU 的 ODX 定义将原始十六进制 UDS 报文解码为物理参数。"""
    payload = normalize_hex_string(raw_hex)
    normalized_hex = format_hex_bytes(payload)
    db = load_database(pdx_path)
    layer = _resolve_layer(db, ecu)

    try:
        decoded_list = layer.decode(payload)
    except Exception as exc:
        return DecodedMessage(
            ecu=layer.short_name,
            raw_hex=normalized_hex,
            matched=False,
            hint=f"报文解码未命中任何服务 ({exc})。-> 修复建议: 确认十六进制字节顺序及目标 ECU 是否正确。",
        )

    if not decoded_list:
        return DecodedMessage(
            ecu=layer.short_name,
            raw_hex=normalized_hex,
            matched=False,
            hint="未匹配到任何已定义的诊断请求或响应。-> 修复建议: 检查 SID/DID 是否在当前 ECU 白名单内。",
        )

    msg = decoded_list[0]
    svc = getattr(msg, "service", None)
    coding_obj = getattr(msg, "coding_object", None)
    resp_type = _enum_name(getattr(coding_obj, "response_type", None)) if coding_obj is not None else None

    if coding_obj is not None and isinstance(coding_obj, Request):
        msg_kind: Any = "request"
    elif resp_type and "NEGATIVE" in resp_type:
        msg_kind = "negative_response"
    elif resp_type and "POSITIVE" in resp_type:
        msg_kind = "positive_response"
    else:
        msg_kind = "unknown"

    params_safe = make_json_safe(dict(getattr(msg, "param_dict", {}) or {}))

    return DecodedMessage(
        ecu=layer.short_name,
        raw_hex=normalized_hex,
        matched=True,
        service_shortname=getattr(svc, "short_name", None) if svc is not None else None,
        coding_object_name=getattr(coding_obj, "short_name", None) if coding_obj is not None else None,
        message_kind=msg_kind,
        decoded_params=params_safe,
    )
