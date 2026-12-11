"""基于开源库 odxtools 的只读 ASAM ODX/PDX 解析、层感知 SNREF 与白名单导出核心。"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import logging
from pathlib import Path
import threading
from typing import Any, Literal
import warnings

import odxtools
from odxtools.database import Database
import odxtools.exceptions
from odxtools.exceptions import DecodeError, OdxError
from odxtools.globals import logger as odx_logger
from odxtools.request import Request

from .models import (
    CompuMethodSummary,
    CompuScaleSummary,
    DecodedMessage,
    DiagLayerSummary,
    EcuWhitelist,
    MuxCaseContract,
    OdxWhitelist,
    ParameterContract,
    ResponseContract,
    ServiceContract,
    TableRowContract,
    format_hex_bytes,
    make_json_safe,
    normalize_hex_string,
    real_class_name,
)

_MAX_DOP_DEPTH = 6
_DB_CACHE_MAX_SIZE = 8
_MAX_SEARCH_TABLE_ROWS = 30

_ODX_LOAD_LOCK = threading.RLock()
_ODX_SNREF_LOCK = threading.RLock()


@dataclass(frozen=True)
class DatabaseLoadDiagnostics:
    """数据库加载结果及捕获的严格模式降级诊断信息。"""

    db: Database
    strict_fallback: bool = False
    warnings: tuple[str, ...] = ()


_DB_CACHE: OrderedDict[tuple[str, int, int], DatabaseLoadDiagnostics] = OrderedDict()


class _OdxtLogCapture(logging.Handler):
    """临时静默捕获 odxtools 内部解析警告，避免污染 MCP stdio。"""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage()
        if msg:
            self.messages.append(msg)


def clear_database_cache() -> None:
    """清空进程内已缓存的 PDX/ODX 解析对象（用于测试或磁盘变更重置）。"""
    with _ODX_LOAD_LOCK:
        _DB_CACHE.clear()


def _load_odx_with_capture(path: Path) -> tuple[Database, list[str]]:
    capture = _OdxtLogCapture()
    prev_handlers = list(odx_logger.handlers)
    prev_propagate = odx_logger.propagate
    prev_level = odx_logger.level
    odx_logger.handlers = [capture]
    odx_logger.propagate = False
    if prev_level == logging.NOTSET or prev_level > logging.WARNING:
        odx_logger.setLevel(logging.WARNING)
    try:
        with warnings.catch_warnings(record=True) as caught_warnings:
            warnings.simplefilter("always")
            db = odxtools.load_file(path)
        for item in caught_warnings:
            msg = str(item.message).strip()
            if msg:
                capture.messages.append(msg)
        return db, capture.messages
    finally:
        odx_logger.handlers = prev_handlers
        odx_logger.propagate = prev_propagate
        odx_logger.setLevel(prev_level)


def load_database_diagnostics(pdx_path: str | Path) -> DatabaseLoadDiagnostics:
    """安全加载本地 .pdx/.odx* 文件：带线程安全缓存与严格模式自动降级保护。"""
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

    resolved = path.resolve()
    stat = resolved.stat()
    cache_key = (str(resolved), stat.st_mtime_ns, stat.st_size)

    with _ODX_LOAD_LOCK:
        cached = _DB_CACHE.get(cache_key)
        if cached is not None:
            _DB_CACHE.move_to_end(cache_key)
            return cached

        prev_strict = odxtools.exceptions.strict_mode
        collected_warnings: list[str] = []
        strict_fallback = False

        try:
            odxtools.exceptions.strict_mode = True
            try:
                db, msgs = _load_odx_with_capture(resolved)
                collected_warnings.extend(msgs)
            except OdxError as strict_exc:
                strict_fallback = True
                collected_warnings.append(str(strict_exc))
                odxtools.exceptions.strict_mode = False
                db, msgs = _load_odx_with_capture(resolved)
                collected_warnings.extend(msgs)
        except Exception as exc:
            raise ValueError(
                f"解析诊断数据库 '{path}' 失败: {exc}。"
                "-> 修复建议: 请核实该文件为完整的 ASAM ODX 2.x 或 PDX 归档包。"
            ) from exc
        finally:
            # 无条件恢复严格模式，防止非严格标志泄漏到后续 decode() 调用
            odxtools.exceptions.strict_mode = prev_strict

        dedup_warnings = tuple(dict.fromkeys(w.strip() for w in collected_warnings if w and w.strip()))
        result = DatabaseLoadDiagnostics(
            db=db,
            strict_fallback=strict_fallback,
            warnings=dedup_warnings,
        )
        _DB_CACHE[cache_key] = result
        while len(_DB_CACHE) > _DB_CACHE_MAX_SIZE:
            _DB_CACHE.popitem(last=False)
        return result


def load_database(pdx_path: str | Path) -> Database:
    """安全加载本地 .pdx 或 .odx* 文件为 odxtools Database 对象。"""
    return load_database_diagnostics(pdx_path).db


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


def _limit_to_str(limit: Any) -> str | None:
    if limit is None:
        return None
    raw = getattr(limit, "value_raw", None)
    if raw is not None:
        return str(raw)
    val = getattr(limit, "value", None)
    return str(val) if val is not None else None


def resolve_layer_dop(param: Any, layer: Any | None) -> Any | None:
    """按目标诊断层上下文解析参数关联的 DOP（修复共享层继承后的 DOP-SNREF 失配）。"""
    dsn = getattr(param, "dop_snref", None)
    if dsn and layer is not None:
        dld = getattr(layer, "diag_data_dictionary_spec", None)
        adops = getattr(dld, "all_data_object_properties", None) if dld is not None else None
        if adops is not None:
            resolved = adops.get(dsn)
            if resolved is not None:
                return resolved
    return getattr(param, "dop", None)


def resolve_layer_table(param: Any, layer: Any | None) -> Any | None:
    """按目标诊断层上下文解析 TableKeyParameter 关联的表（修复 TABLE-SNREF 失配）。"""
    tsn = getattr(param, "table_snref", None)
    if tsn and layer is not None:
        dld = getattr(layer, "diag_data_dictionary_spec", None)
        tables = getattr(dld, "tables", None) if dld is not None else None
        if tables is not None:
            resolved = tables.get(tsn)
            if resolved is not None:
                return resolved
    return getattr(param, "table", None)


def resolve_row_structure_or_dop(row: Any, layer: Any | None) -> tuple[Any | None, Any | None]:
    """按目标诊断层上下文解析 TableRow 关联的 Structure 或 DOP。"""
    dld = getattr(layer, "diag_data_dictionary_spec", None) if layer is not None else None
    struct_obj = None
    dop_obj = None

    st_snref = getattr(row, "structure_snref", None)
    if st_snref and dld is not None:
        structs = getattr(dld, "structures", None)
        if structs is not None:
            struct_obj = structs.get(st_snref)
        if struct_obj is None:
            adops = getattr(dld, "all_data_object_properties", None)
            if adops is not None:
                struct_obj = adops.get(st_snref)
    if struct_obj is None:
        struct_obj = getattr(row, "structure", None)

    dop_snref = getattr(row, "dop_snref", None)
    if dop_snref and dld is not None:
        adops = getattr(dld, "all_data_object_properties", None)
        if adops is not None:
            dop_obj = adops.get(dop_snref)
    if dop_obj is None:
        dop_obj = getattr(row, "dop", None)

    return struct_obj, dop_obj


def _resolve_field_structure(field_obj: Any, layer: Any | None) -> Any | None:
    st_snref = getattr(field_obj, "structure_snref", None)
    if st_snref and layer is not None:
        dld = getattr(layer, "diag_data_dictionary_spec", None)
        structs = getattr(dld, "structures", None) if dld is not None else None
        if structs is not None:
            resolved = structs.get(st_snref)
            if resolved is not None:
                return resolved
    return getattr(field_obj, "structure", None)


@contextmanager
def layer_snref_scope(layer: Any | None, services: Iterable[Any]) -> Iterator[None]:
    """在指定诊断层作用域内临时对齐继承服务的 TABLE-SNREF/DOP-SNREF，退出时原样恢复。"""
    if layer is None:
        yield
        return
    dld = getattr(layer, "diag_data_dictionary_spec", None)
    if dld is None:
        yield
        return

    with _ODX_SNREF_LOCK:
        saved: list[tuple[Any, str, Any]] = []
        visited_objs: set[int] = set()
        tables = getattr(dld, "tables", None)
        adops = getattr(dld, "all_data_object_properties", None)
        structs = getattr(dld, "structures", None)
        edds = getattr(dld, "env_data_descs", None)

        def _patch_attr(obj: Any, attr: str, target: Any) -> None:
            if target is None:
                return
            cur = getattr(obj, attr, None)
            cur_id = getattr(cur, "odx_id", None)
            tgt_id = getattr(target, "odx_id", None)
            if cur is None or (cur_id is not None and tgt_id is not None and cur_id != tgt_id) or cur is not target:
                if cur is None or cur_id != tgt_id:
                    saved.append((obj, attr, cur))
                    setattr(obj, attr, target)

        def _patch_dop(dop: Any, depth: int) -> None:
            if dop is None or depth > _MAX_DOP_DEPTH or id(dop) in visited_objs:
                return
            visited_objs.add(id(dop))

            st_snref = getattr(dop, "structure_snref", None)
            if st_snref and structs is not None:
                _patch_attr(dop, "_structure", structs.get(st_snref))

            edd_snref = getattr(dop, "env_data_desc_snref", None)
            if edd_snref and edds is not None:
                _patch_attr(dop, "_env_data_desc", edds.get(edd_snref))

            sub_params = getattr(dop, "parameters", None)
            if sub_params is not None:
                _patch_params(list(sub_params), depth + 1)

            st = getattr(dop, "structure", None)
            if st is not None:
                _patch_dop(st, depth + 1)

            for case in list(getattr(dop, "cases", []) or []):
                c_snref = getattr(case, "structure_snref", None)
                if c_snref and structs is not None:
                    _patch_attr(case, "_structure", structs.get(c_snref))
                _patch_dop(getattr(case, "structure", None), depth + 1)

            default_case = getattr(dop, "default_case", None)
            if default_case is not None:
                dc_snref = getattr(default_case, "structure_snref", None)
                if dc_snref and structs is not None:
                    _patch_attr(default_case, "_structure", structs.get(dc_snref))
                _patch_dop(getattr(default_case, "structure", None), depth + 1)

            for ed in list(getattr(dop, "env_datas", []) or []):
                _patch_dop(ed, depth + 1)

        def _patch_params(params: list[Any], depth: int = 0) -> None:
            if depth > _MAX_DOP_DEPTH:
                return
            by_name = {getattr(p, "short_name", ""): p for p in params if getattr(p, "short_name", None)}
            for p in params:
                pid = id(p)
                if pid in visited_objs:
                    continue
                visited_objs.add(pid)

                tsn = getattr(p, "table_snref", None)
                if tsn and tables is not None:
                    lt = tables.get(tsn)
                    if lt is not None:
                        _patch_attr(p, "_table", lt)
                        for row in list(getattr(lt, "table_rows", []) or []):
                            if id(row) in visited_objs:
                                continue
                            visited_objs.add(id(row))
                            r_st_snref = getattr(row, "structure_snref", None)
                            if r_st_snref and structs is not None:
                                _patch_attr(row, "_structure", structs.get(r_st_snref))
                            r_dop_snref = getattr(row, "dop_snref", None)
                            if r_dop_snref and adops is not None:
                                _patch_attr(row, "_dop", adops.get(r_dop_snref))
                            _patch_dop(getattr(row, "structure", None), depth + 1)
                            _patch_dop(getattr(row, "dop", None), depth + 1)

                tk_snref = getattr(p, "table_key_snref", None)
                if tk_snref and tk_snref in by_name:
                    _patch_attr(p, "_table_key", by_name[tk_snref])

                dsn = getattr(p, "dop_snref", None)
                if dsn and adops is not None:
                    _patch_attr(p, "_dop", adops.get(dsn))

                _patch_dop(getattr(p, "dop", None), depth + 1)

        for svc in services:
            req = getattr(svc, "request", None)
            if req is not None:
                _patch_params(list(getattr(req, "parameters", []) or []))
            for pr in list(getattr(svc, "positive_responses", []) or []):
                _patch_params(list(getattr(pr, "parameters", []) or []))
            for nr in list(getattr(svc, "negative_responses", []) or []):
                _patch_params(list(getattr(nr, "parameters", []) or []))

        try:
            yield
        finally:
            for obj, attr, orig in reversed(saved):
                setattr(obj, attr, orig)


def _extract_compu_summary(dop: Any) -> CompuMethodSummary | None:
    """安全提取 DataObjectProperty 中的物理换算规则（含多段 SCALE_LINEAR/TAB_INTP）。"""
    if dop is None:
        return None
    compu = getattr(dop, "compu_method", None)
    if compu is None:
        return None

    category = _enum_name(getattr(compu, "category", None)) or real_class_name(compu)
    internal_type = _enum_name(getattr(compu, "internal_type", None))
    physical_type = _enum_name(getattr(compu, "physical_type", None))

    scale_factor: float | None = None
    offset: float | None = None
    text_table: dict[str, str] = {}
    scale_entries: list[CompuScaleSummary] = []

    i2p = getattr(compu, "compu_internal_to_phys", None)
    scales = getattr(i2p, "compu_scales", None) if i2p is not None else None
    if scales:
        for scale in scales:
            low_str = _limit_to_str(getattr(scale, "lower_limit", None))
            high_str = _limit_to_str(getattr(scale, "upper_limit", None))
            seg_scale: float | None = None
            seg_offset: float | None = None
            const_str: str | None = None

            coeffs = getattr(scale, "compu_rational_coeffs", None)
            if coeffs is not None:
                numerators = list(getattr(coeffs, "numerators", []) or [])
                denominators = list(getattr(coeffs, "denominators", []) or [])
                denom = float(denominators[0]) if denominators else 1.0
                if denom != 0.0:
                    seg_offset = float(numerators[0]) / denom if len(numerators) >= 1 else 0.0
                    seg_scale = float(numerators[1]) / denom if len(numerators) >= 2 else 0.0
                    if scale_factor is None:
                        offset = seg_offset
                        scale_factor = seg_scale

            compu_const = getattr(scale, "compu_const", None)
            if compu_const is not None:
                label = getattr(compu_const, "vt", None)
                if label is None:
                    label = getattr(compu_const, "v", None)
                if label is not None:
                    const_str = str(label)
                    if low_str is not None:
                        key = low_str if high_str is None or high_str == low_str else f"{low_str}..{high_str}"
                        text_table[key] = const_str

            scale_entries.append(
                CompuScaleSummary(
                    lower_limit=low_str,
                    upper_limit=high_str,
                    scale_factor=seg_scale,
                    offset=seg_offset,
                    const_value=const_str,
                )
            )

    return CompuMethodSummary(
        category=str(category),
        internal_type=internal_type,
        physical_type=physical_type,
        scale_factor=scale_factor,
        offset=offset,
        text_table=text_table,
        scales=scale_entries,
    )


def _format_table_row_key_hex(table: Any, row: Any) -> str | None:
    """将 TableRow 的键物理值换算为大写空格分隔十六进制编码串。"""
    key_dop = getattr(table, "key_dop", None)
    key_val = getattr(row, "key", None)
    if key_val is None:
        key_val = getattr(row, "key_raw", None)
    if key_val is None:
        return None

    bit_len: int | None = None
    coded: Any = None
    if key_dop is not None:
        dct = getattr(key_dop, "diag_coded_type", None)
        bit_len = getattr(dct, "bit_length", None)
        cm = getattr(key_dop, "compu_method", None)
        if cm is not None and hasattr(cm, "convert_physical_to_internal"):
            try:
                coded = cm.convert_physical_to_internal(key_val)
            except Exception:
                coded = None
    if coded is None and isinstance(key_val, int) and not isinstance(key_val, bool):
        coded = key_val

    if isinstance(coded, (bytes, bytearray)):
        return format_hex_bytes(coded)
    if isinstance(coded, int) and not isinstance(coded, bool) and coded >= 0:
        if bit_len is not None and bit_len > 0:
            byte_len = max(1, (bit_len + 7) // 8)
        else:
            byte_len = max(1, (coded.bit_length() + 7) // 8)
        try:
            return format_hex_bytes(coded.to_bytes(byte_len, byteorder="big"))
        except OverflowError:
            return None
    return None


def _build_table_rows(
    table: Any,
    *,
    layer: Any | None,
    include_params: bool,
    depth: int,
    visited_dops: set[tuple[str, str]],
) -> list[TableRowContract]:
    if table is None:
        return []
    rows_out: list[TableRowContract] = []
    for row in list(getattr(table, "table_rows", []) or []):
        struct_obj, dop_obj = resolve_row_structure_or_dop(row, layer)
        struct_name = getattr(struct_obj, "short_name", None) if struct_obj is not None else None
        if struct_name is None and dop_obj is not None:
            struct_name = getattr(dop_obj, "short_name", None)

        row_params: list[ParameterContract] = []
        if include_params:
            if struct_obj is not None:
                raw_sub = list(getattr(struct_obj, "parameters", []) or [])
                row_params = [
                    _extract_param_contract(
                        sp,
                        layer=layer,
                        sibling_params=raw_sub,
                        depth=depth + 1,
                        visited_dops=visited_dops,
                    )
                    for sp in raw_sub
                ]
            elif dop_obj is not None:
                row_params = _extract_dop_embedded_params(
                    dop_obj,
                    fallback_name=row.short_name,
                    layer=layer,
                    depth=depth + 1,
                    visited_dops=visited_dops,
                )

        raw_key = getattr(row, "key", None)
        if raw_key is None:
            raw_key = getattr(row, "key_raw", None)
        rows_out.append(
            TableRowContract(
                short_name=row.short_name,
                long_name=getattr(row, "long_name", None),
                key=str(raw_key) if raw_key is not None else None,
                key_hex=_format_table_row_key_hex(table, row),
                structure_name=struct_name,
                parameters=row_params,
            )
        )
    return rows_out


def _extract_dop_embedded_params(
    dop: Any,
    *,
    fallback_name: str,
    layer: Any | None,
    depth: int,
    visited_dops: set[tuple[str, str]],
) -> list[ParameterContract]:
    """当 TableRow 直接挂载单 DOP（非 Structure）时，提取单字段契约列表。"""
    if hasattr(dop, "parameters"):
        raw_sub = list(getattr(dop, "parameters", []) or [])
        return [
            _extract_param_contract(
                sp,
                layer=layer,
                sibling_params=raw_sub,
                depth=depth + 1,
                visited_dops=visited_dops,
            )
            for sp in raw_sub
        ]
    bit_length = None
    data_type = None
    dct = getattr(dop, "diag_coded_type", None)
    if dct is not None:
        bit_length = getattr(dct, "bit_length", None)
        data_type = _enum_name(getattr(dct, "base_data_type", None))
    phys_type = getattr(dop, "physical_type", None)
    if phys_type is not None:
        data_type = _enum_name(getattr(phys_type, "base_data_type", None)) or data_type
    unit = getattr(dop, "unit", None)
    unit_display = (
        (getattr(unit, "display_name", None) or getattr(unit, "short_name", None)) if unit is not None else None
    )
    return [
        ParameterContract(
            short_name=getattr(dop, "short_name", None) or fallback_name,
            long_name=getattr(dop, "long_name", None),
            param_type="ValueParameter",
            bit_length=bit_length,
            dop_name=getattr(dop, "short_name", None),
            dop_type=real_class_name(dop),
            data_type=data_type,
            unit=unit_display,
            compu_method=_extract_compu_summary(dop),
        )
    ]


def _extract_param_contract(
    param: Any,
    *,
    layer: Any | None = None,
    sibling_params: list[Any] | None = None,
    depth: int = 0,
    visited_dops: set[tuple[str, str]] | None = None,
) -> ParameterContract:
    """将 odxtools 参数对象转换为强类型 ParameterContract（支持嵌套、表驱动与多路复用）。"""
    if visited_dops is None:
        visited_dops = set()

    param_type = real_class_name(param)
    coded_val_raw = getattr(param, "coded_value_raw", None)
    if coded_val_raw is None and hasattr(param, "coded_value"):
        coded_val_raw = getattr(param, "coded_value", None)

    bit_length: int | None = None
    data_type: str | None = None
    length_type: str | None = None
    min_length: int | None = None
    max_length: int | None = None
    dop_name: str | None = None
    dop_type: str | None = None
    unit_display: str | None = None
    compu_summary: CompuMethodSummary | None = None
    sub_parameters: list[ParameterContract] = []
    table_name: str | None = None
    table_key_param: str | None = None
    table_rows: list[TableRowContract] = []
    mux_switch_key: str | None = None
    mux_cases: list[MuxCaseContract] = []
    dtc_count: int | None = None
    env_data_param_ref: str | None = None
    env_data_count: int | None = None

    def _apply_dct(dct_obj: Any) -> None:
        nonlocal bit_length, data_type, length_type, min_length, max_length
        if dct_obj is None:
            return
        if length_type is None:
            length_type = real_class_name(dct_obj)
        if bit_length is None:
            bit_length = getattr(dct_obj, "bit_length", None)
        if min_length is None:
            min_length = getattr(dct_obj, "min_length", None)
        if max_length is None:
            max_length = getattr(dct_obj, "max_length", None)
        if data_type is None:
            data_type = _enum_name(getattr(dct_obj, "base_data_type", None))

    _apply_dct(getattr(param, "diag_coded_type", None))

    dop = resolve_layer_dop(param, layer)
    if dop is not None:
        dop_name = getattr(dop, "short_name", None)
        dop_type = real_class_name(dop)
        dop_key = (dop_type, str(getattr(dop, "odx_id", None) or dop_name or id(dop)))

        dop_dct = getattr(dop, "diag_coded_type", None)
        _apply_dct(dop_dct)
        phys_type = getattr(dop, "physical_type", None)
        if phys_type is not None:
            data_type = _enum_name(getattr(phys_type, "base_data_type", None)) or data_type

        unit = getattr(dop, "unit", None)
        if unit is not None:
            unit_display = getattr(unit, "display_name", None) or getattr(unit, "short_name", None)
        compu_summary = _extract_compu_summary(dop)

        if depth < _MAX_DOP_DEPTH and dop_key not in visited_dops:
            next_visited = visited_dops | {dop_key}
            if dop_type in {"Structure", "EnvironmentData"}:
                raw_sub = list(getattr(dop, "parameters", []) or [])
                sub_parameters = [
                    _extract_param_contract(
                        sp,
                        layer=layer,
                        sibling_params=raw_sub,
                        depth=depth + 1,
                        visited_dops=next_visited,
                    )
                    for sp in raw_sub
                ]
            elif dop_type in {"EndOfPduField", "StaticField", "DynamicLengthField"}:
                min_items = getattr(dop, "min_number_of_items", None)
                if min_items is None:
                    min_items = getattr(dop, "fixed_number_of_items", None)
                max_items = getattr(dop, "max_number_of_items", None)
                if max_items is None:
                    max_items = getattr(dop, "fixed_number_of_items", None)
                if min_length is None:
                    min_length = min_items
                if max_length is None:
                    max_length = max_items
                field_struct = _resolve_field_structure(dop, layer)
                if field_struct is not None:
                    raw_sub = list(getattr(field_struct, "parameters", []) or [])
                    sub_parameters = [
                        _extract_param_contract(
                            sp,
                            layer=layer,
                            sibling_params=raw_sub,
                            depth=depth + 1,
                            visited_dops=next_visited,
                        )
                        for sp in raw_sub
                    ]
            elif dop_type == "Multiplexer":
                sk = getattr(dop, "switch_key", None)
                if sk is not None:
                    sk_dop = getattr(sk, "dop", None)
                    mux_switch_key = getattr(sk, "short_name", None) or (
                        getattr(sk_dop, "short_name", None) if sk_dop is not None else f"byte_{sk.byte_position}"
                    )
                for case in list(getattr(dop, "cases", []) or []):
                    case_struct = _resolve_field_structure(case, layer)
                    raw_sub = list(getattr(case_struct, "parameters", []) or []) if case_struct is not None else []
                    mux_cases.append(
                        MuxCaseContract(
                            short_name=case.short_name,
                            lower_limit=_limit_to_str(getattr(case, "lower_limit", None)),
                            upper_limit=_limit_to_str(getattr(case, "upper_limit", None)),
                            is_default=False,
                            structure_name=getattr(case_struct, "short_name", None) if case_struct else None,
                            parameters=[
                                _extract_param_contract(
                                    sp,
                                    layer=layer,
                                    sibling_params=raw_sub,
                                    depth=depth + 1,
                                    visited_dops=next_visited,
                                )
                                for sp in raw_sub
                            ],
                        )
                    )
                default_case = getattr(dop, "default_case", None)
                if default_case is not None:
                    dc_struct = _resolve_field_structure(default_case, layer)
                    raw_sub = list(getattr(dc_struct, "parameters", []) or []) if dc_struct is not None else []
                    mux_cases.append(
                        MuxCaseContract(
                            short_name=default_case.short_name,
                            is_default=True,
                            structure_name=getattr(dc_struct, "short_name", None) if dc_struct else None,
                            parameters=[
                                _extract_param_contract(
                                    sp,
                                    layer=layer,
                                    sibling_params=raw_sub,
                                    depth=depth + 1,
                                    visited_dops=next_visited,
                                )
                                for sp in raw_sub
                            ],
                        )
                    )
            elif dop_type == "DtcDop":
                dtc_count = len(list(getattr(dop, "dtcs", []) or []))
            elif dop_type == "EnvironmentDataDescription":
                env_data_param_ref = getattr(dop, "param_snref", None)
                env_datas = list(getattr(dop, "env_datas", []) or [])
                env_data_count = len(env_datas)
                seen_sub_names: set[str] = set()
                for ed in env_datas:
                    raw_sub = list(getattr(ed, "parameters", []) or [])
                    for sp in raw_sub:
                        if sp.short_name in seen_sub_names:
                            continue
                        seen_sub_names.add(sp.short_name)
                        sub_parameters.append(
                            _extract_param_contract(
                                sp,
                                layer=layer,
                                sibling_params=raw_sub,
                                depth=depth + 1,
                                visited_dops=next_visited,
                            )
                        )
    elif hasattr(param, "byte_length"):
        byte_len = getattr(param, "byte_length", None)
        if isinstance(byte_len, int):
            bit_length = byte_len * 8

    if param_type == "TableKeyParameter":
        tbl = resolve_layer_table(param, layer)
        if tbl is not None:
            table_name = getattr(tbl, "short_name", None)
            kdop = getattr(tbl, "key_dop", None)
            if kdop is not None:
                dop_name = dop_name or getattr(kdop, "short_name", None)
                dop_type = dop_type or real_class_name(kdop)
                _apply_dct(getattr(kdop, "diag_coded_type", None))
                phys_type = getattr(kdop, "physical_type", None)
                if phys_type is not None:
                    data_type = _enum_name(getattr(phys_type, "base_data_type", None)) or data_type
                if compu_summary is None:
                    compu_summary = _extract_compu_summary(kdop)
            table_rows = _build_table_rows(
                tbl,
                layer=layer,
                include_params=False,
                depth=depth,
                visited_dops=visited_dops,
            )

    elif param_type == "TableStructParameter":
        tk_param = None
        tk_snref = getattr(param, "table_key_snref", None)
        if tk_snref and sibling_params:
            for cand in sibling_params:
                if getattr(cand, "short_name", None) == tk_snref and real_class_name(cand) == "TableKeyParameter":
                    tk_param = cand
                    break
        if tk_param is None:
            tk_param = getattr(param, "table_key", None)
        if tk_param is not None:
            table_key_param = getattr(tk_param, "short_name", None) or tk_snref
            tbl = resolve_layer_table(tk_param, layer)
            if tbl is not None:
                table_name = getattr(tbl, "short_name", None)
                table_rows = _build_table_rows(
                    tbl,
                    layer=layer,
                    include_params=True,
                    depth=depth,
                    visited_dops=visited_dops,
                )
        elif tk_snref:
            table_key_param = tk_snref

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
        dop_type=dop_type,
        data_type=data_type,
        length_type=length_type,
        min_length=min_length,
        max_length=max_length,
        unit=unit_display,
        compu_method=compu_summary,
        sub_parameters=sub_parameters,
        table_name=table_name,
        table_key_param=table_key_param,
        table_rows=table_rows,
        mux_switch_key=mux_switch_key,
        mux_cases=mux_cases,
        dtc_count=dtc_count,
        env_data_param_ref=env_data_param_ref,
        env_data_count=env_data_count,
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
        if real_class_name(param) != "CodedConstParameter":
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


def _build_service_contract(
    ecu_name: str,
    service: Any,
    *,
    layer: Any | None = None,
) -> ServiceContract:
    """将单个 DiagService 构建为强类型 ServiceContract。"""
    req = getattr(service, "request", None)
    raw_req_params = list(getattr(req, "parameters", []) or []) if req is not None else []
    req_params = [
        _extract_param_contract(p, layer=layer, sibling_params=raw_req_params)
        for p in raw_req_params
    ]

    pos_resps = []
    for resp in list(getattr(service, "positive_responses", []) or []):
        raw_pos_params = list(getattr(resp, "parameters", []) or [])
        pos_resps.append(
            ResponseContract(
                short_name=resp.short_name,
                response_type=_enum_name(getattr(resp, "response_type", None)) or "POSITIVE",
                parameters=[
                    _extract_param_contract(p, layer=layer, sibling_params=raw_pos_params)
                    for p in raw_pos_params
                ],
            )
        )

    neg_resps = []
    for resp in list(getattr(service, "negative_responses", []) or []):
        raw_neg_params = list(getattr(resp, "parameters", []) or [])
        neg_resps.append(
            ResponseContract(
                short_name=resp.short_name,
                response_type=_enum_name(getattr(resp, "response_type", None)) or "NEGATIVE",
                parameters=[
                    _extract_param_contract(p, layer=layer, sibling_params=raw_neg_params)
                    for p in raw_neg_params
                ],
            )
        )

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


def _match_service_table_rows(
    service: Any,
    layer: Any,
    prefix_compact: str,
    q_lower: str,
    q_compact_hex: str,
) -> list[dict[str, Any]]:
    """按目标诊断层检索服务请求/正响应中关联 Table 的匹配行。"""
    if not q_lower:
        return []

    objs: list[Any] = []
    if getattr(service, "request", None) is not None:
        objs.append(service.request)
    objs.extend(list(getattr(service, "positive_responses", []) or []))

    matched_rows: list[dict[str, Any]] = []
    seen_row_keys: set[str] = set()

    for obj in objs:
        for param in list(getattr(obj, "parameters", []) or []):
            if real_class_name(param) != "TableKeyParameter":
                continue
            tbl = resolve_layer_table(param, layer)
            if tbl is None:
                continue
            table_name = getattr(tbl, "short_name", None)
            for row in list(getattr(tbl, "table_rows", []) or []):
                row_sn = row.short_name
                if row_sn in seen_row_keys:
                    continue
                row_ln = getattr(row, "long_name", None) or ""
                key_val = getattr(row, "key", None)
                if key_val is None:
                    key_val = getattr(row, "key_raw", None)
                key_str = str(key_val) if key_val is not None else ""
                key_hex = _format_table_row_key_hex(tbl, row) or ""
                key_hex_compact = key_hex.lower().replace(" ", "")
                combined_hex = f"{prefix_compact}{key_hex_compact}"

                struct_obj, dop_obj = resolve_row_structure_or_dop(row, layer)
                struct_name = getattr(struct_obj, "short_name", None) if struct_obj is not None else None
                if struct_name is None and dop_obj is not None:
                    struct_name = getattr(dop_obj, "short_name", None)
                sub_names = [sp.short_name for sp in list(getattr(struct_obj, "parameters", []) or [])] if struct_obj else []

                hit = (
                    q_lower in row_sn.lower()
                    or q_lower in row_ln.lower()
                    or q_lower in key_str.lower()
                    or (struct_name is not None and q_lower in struct_name.lower())
                    or any(q_lower in sub.lower() for sub in sub_names)
                    or (q_compact_hex and (q_compact_hex in key_hex_compact or q_compact_hex in combined_hex))
                )
                if hit:
                    seen_row_keys.add(row_sn)
                    matched_rows.append(
                        {
                            "table_name": table_name,
                            "param_name": param.short_name,
                            "short_name": row_sn,
                            "long_name": row_ln or None,
                            "key": key_str or None,
                            "key_hex": key_hex or None,
                            "structure_name": struct_name,
                        }
                    )
    return matched_rows


def search_services_and_dids(
    pdx_path: str | Path,
    ecu: str,
    query: str,
) -> list[dict[str, Any]]:
    """在指定 ECU 内按服务名、长名、语义、前缀或表驱动 DID/RID 模糊搜索。"""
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

        svc_hit = (
            not q_lower
            or q_lower in short_name.lower()
            or q_lower in long_name.lower()
            or q_lower in semantic.lower()
            or (q_compact_hex and q_compact_hex in prefix_compact)
        )
        matched_rows = _match_service_table_rows(svc, layer, prefix_compact, q_lower, q_compact_hex)

        if svc_hit or matched_rows:
            entry: dict[str, Any] = {
                "ecu": layer.short_name,
                "short_name": short_name,
                "long_name": long_name or None,
                "semantic": semantic or None,
                "request_prefix_hex": prefix_hex or None,
            }
            if matched_rows:
                entry["matched_table_rows"] = matched_rows[:_MAX_SEARCH_TABLE_ROWS]
                entry["total_matched_rows"] = len(matched_rows)
            matches.append(entry)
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
            return _build_service_contract(layer.short_name, svc, layer=layer)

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
        services = [
            _build_service_contract(layer.short_name, svc, layer=layer)
            for svc in list(getattr(layer, "services", []) or [])
        ]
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


def _classify_coding_object(coding_obj: Any) -> Literal["request", "positive_response", "negative_response", "unknown"]:
    if coding_obj is not None and isinstance(coding_obj, Request):
        return "request"
    resp_type = _enum_name(getattr(coding_obj, "response_type", None)) if coding_obj is not None else None
    if resp_type and "NEGATIVE" in resp_type:
        return "negative_response"
    if resp_type and "POSITIVE" in resp_type:
        return "positive_response"
    return "unknown"


def _coding_object_prefix_len(svc: Any, coding_obj: Any) -> int:
    if coding_obj is None:
        return 0
    try:
        req = getattr(svc, "request", None) if svc is not None else None
        req_prefix = bytes(req.coded_const_prefix()) if req is not None else b""
        if isinstance(coding_obj, Request):
            return len(bytes(coding_obj.coded_const_prefix()))
        return len(bytes(coding_obj.coded_const_prefix(request_prefix=req_prefix)))
    except Exception:
        return 0


def decode_payload_for_layer(
    layer: Any,
    payload: bytes,
    *,
    ecu_name: str | None = None,
    raw_hex: str | None = None,
) -> DecodedMessage:
    """在目标层 SNREF 作用域内安全解码原始 UDS 字节，隔离单服务失败并排序多候选。"""
    target_ecu = ecu_name or getattr(layer, "short_name", "UNKNOWN")
    normalized_hex = raw_hex or format_hex_bytes(payload)
    services = list(getattr(layer, "services", []) or [])

    # (kind_rank, -prefix_len, -param_count, svc_name, coding_obj_name, msg_kind, params_safe)
    raw_candidates: list[tuple[int, int, int, str, str | None, Literal["request", "positive_response", "negative_response", "unknown"], dict[str, Any]]] = []

    with layer_snref_scope(layer, services):
        for svc in services:
            try:
                msg = svc.decode_message(payload)
                coding_obj = getattr(msg, "coding_object", None)
                if coding_obj is None:
                    continue
                msg_kind = _classify_coding_object(coding_obj)
                kind_rank = 0 if msg_kind in ("request", "positive_response") else 1
                prefix_len = _coding_object_prefix_len(svc, coding_obj)
                params_safe = make_json_safe(dict(getattr(msg, "param_dict", {}) or {}))
                raw_candidates.append(
                    (
                        kind_rank,
                        -prefix_len,
                        -len(params_safe),
                        svc.short_name,
                        getattr(coding_obj, "short_name", None),
                        msg_kind,
                        params_safe,
                    )
                )
            except (DecodeError, OdxError, ValueError, KeyError, IndexError):
                continue

        if not raw_candidates:
            for gnr in list(getattr(layer, "global_negative_responses", []) or []):
                try:
                    decoded_gnr = gnr.decode(payload)
                except (DecodeError, OdxError, ValueError, KeyError, IndexError):
                    continue
                if not isinstance(decoded_gnr, dict):
                    continue
                params_safe = make_json_safe(decoded_gnr)
                rsid = decoded_gnr.get("RSID") or decoded_gnr.get("SID") or decoded_gnr.get("rejectedSID")
                matched_svc_name: str | None = None
                if isinstance(rsid, int):
                    for svc in services:
                        req = getattr(svc, "request", None)
                        if req is None:
                            continue
                        try:
                            pref = bytes(req.coded_const_prefix())
                            if pref and pref[0] == rsid:
                                matched_svc_name = svc.short_name
                                break
                        except Exception:
                            continue
                prefix_len = _coding_object_prefix_len(None, gnr)
                raw_candidates.append(
                    (
                        2,
                        -prefix_len,
                        -len(params_safe),
                        matched_svc_name or "",
                        getattr(gnr, "short_name", None),
                        "negative_response",
                        params_safe,
                    )
                )

    if not raw_candidates:
        return DecodedMessage(
            ecu=target_ecu,
            raw_hex=normalized_hex,
            matched=False,
            hint="未匹配到任何已定义的诊断请求或响应。-> 修复建议: 检查 SID/DID 是否在当前 ECU 白名单内。",
        )

    raw_candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    deduped: list[tuple[str | None, str | None, Literal["request", "positive_response", "negative_response", "unknown"], dict[str, Any]]] = []
    seen_keys: set[tuple[str | None, str | None, str]] = set()
    for _, _, _, svc_name, co_name, msg_kind, params_safe in raw_candidates:
        norm_svc = svc_name or None
        key = (norm_svc, co_name, msg_kind)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append((norm_svc, co_name, msg_kind, params_safe))

    best_svc, best_co, best_kind, best_params = deduped[0]
    candidates_payload: list[dict[str, Any]] = []
    if len(deduped) > 1:
        candidates_payload = [
            {
                "service_shortname": s_name,
                "coding_object_name": c_name,
                "message_kind": m_kind,
                "decoded_params": p_dict,
            }
            for s_name, c_name, m_kind, p_dict in deduped
        ]

    return DecodedMessage(
        ecu=target_ecu,
        raw_hex=normalized_hex,
        matched=True,
        service_shortname=best_svc,
        coding_object_name=best_co,
        message_kind=best_kind,
        decoded_params=best_params,
        candidates=candidates_payload,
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
    return decode_payload_for_layer(
        layer,
        payload,
        ecu_name=layer.short_name,
        raw_hex=normalized_hex,
    )
