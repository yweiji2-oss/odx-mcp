"""ODX/PDX 数据库质量体检器：集成降级告警、层感知 DOP/Table 校验与嵌套结构深检。"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from .extractor import (
    load_database_diagnostics,
    resolve_layer_dop,
    resolve_layer_table,
)
from .models import AuditFinding, AuditReport, real_class_name


def _classify_load_warning(msg: str) -> tuple[str, str]:
    """将 odxtools 加载期告警归类为结构化 AuditFinding 错误码与修复建议。"""
    lower = msg.lower()
    if "inheritance conflict" in lower:
        return (
            "ODX_INHERITANCE_CONFLICT",
            "检查多协议父层（如 CAN 与 DoIP）中重复的 DIAG-COMM/JOB，并在子层配置 NOT-INHERITED 显式消歧。",
        )
    if "auxiliary file" in lower:
        return (
            "ODX_AUX_FILE_UNRESOLVED",
            "确认 PDX 归档根目录及相对路径下是否附带所需辅助文件（或清理无效 AUXILIARY-FILE 引用）。",
        )
    if "cannot resolve short name reference" in lower:
        return (
            "ODX_UNRESOLVED_SNREF",
            "核对 ODX-LINK / SNREF 目标对象是否在当前诊断层或父层 DATA-DICTIONARY-SPEC 中已定义。",
        )
    return (
        "ODX_STRICT_LOAD_WARNING",
        "建议在 ODX 作者工具中执行标准合规检查并修复该加载警告。",
    )


def _check_parameters(
    params: list[Any],
    context_loc: str,
    findings: list[AuditFinding],
    *,
    layer: Any | None = None,
    visited_dops: set[str] | None = None,
) -> None:
    """递归检查参数集合中 DOP 缺失、Table 断链及空表缺陷（按目标层作用域解析）。"""
    if visited_dops is None:
        visited_dops = set()

    for param in params:
        ptype = real_class_name(param)
        if ptype == "ValueParameter":
            dop = resolve_layer_dop(param, layer)
            if dop is None:
                findings.append(
                    AuditFinding(
                        code="ODX_MISSING_DOP",
                        severity="ERROR",
                        location=f"{context_loc}.{param.short_name}",
                        message=f"值参数 '{param.short_name}' 未能解析到有效的 DOP 定义。",
                        hint="在 ODX 源数据中为该 VALUE 参数补充有效的 DOP-REF 或 DOP-SNREF。",
                    )
                )
                continue

            dop_type = real_class_name(dop)
            dop_id = f"{dop_type}:{getattr(dop, 'odx_id', None) or getattr(dop, 'short_name', None) or id(dop)}"
            if dop_id in visited_dops:
                continue
            visited_dops.add(dop_id)

            if dop_type in {"Structure", "EnvironmentData"}:
                _check_parameters(
                    list(getattr(dop, "parameters", []) or []),
                    f"{context_loc}.{param.short_name}({getattr(dop, 'short_name', '')})",
                    findings,
                    layer=layer,
                    visited_dops=visited_dops,
                )
            elif dop_type in {"EndOfPduField", "StaticField", "DynamicLengthField"}:
                sub_struct = getattr(dop, "structure", None)
                if sub_struct is not None:
                    _check_parameters(
                        list(getattr(sub_struct, "parameters", []) or []),
                        f"{context_loc}.{param.short_name}->{getattr(sub_struct, 'short_name', '')}",
                        findings,
                        layer=layer,
                        visited_dops=visited_dops,
                    )
            elif dop_type == "Multiplexer":
                for case in list(getattr(dop, "cases", []) or []):
                    case_st = getattr(case, "structure", None)
                    if case_st is not None:
                        _check_parameters(
                            list(getattr(case_st, "parameters", []) or []),
                            f"{context_loc}.{param.short_name}[{case.short_name}]",
                            findings,
                            layer=layer,
                            visited_dops=visited_dops,
                        )
                default_case = getattr(dop, "default_case", None)
                if default_case is not None and getattr(default_case, "structure", None) is not None:
                    dc_st = default_case.structure
                    _check_parameters(
                        list(getattr(dc_st, "parameters", []) or []),
                        f"{context_loc}.{param.short_name}[{default_case.short_name}]",
                        findings,
                        layer=layer,
                        visited_dops=visited_dops,
                    )

        elif ptype == "TableKeyParameter":
            tbl = resolve_layer_table(param, layer)
            if tbl is None:
                findings.append(
                    AuditFinding(
                        code="ODX_MISSING_TABLE",
                        severity="ERROR",
                        location=f"{context_loc}.{param.short_name}",
                        message=f"表键参数 '{param.short_name}' 未能解析到有效的 TABLE 定义。",
                        hint="在 ODX 源数据中为该 TABLE-KEY 参数补充有效的 TABLE-REF 或 TABLE-SNREF。",
                    )
                )
            elif len(list(getattr(tbl, "table_rows", []) or [])) == 0:
                findings.append(
                    AuditFinding(
                        code="ODX_EMPTY_TABLE",
                        severity="WARNING",
                        location=f"{context_loc}.{param.short_name}",
                        message=f"表键参数 '{param.short_name}' 关联的表 '{tbl.short_name}' 未包含任何表行 (TABLE-ROW)。",
                        hint="在目标诊断层为该 TABLE 补充至少一条有效表行映射（如 DID/RID 条目）。",
                    )
                )


def lint_odx_database(pdx_path: str | Path) -> AuditReport:
    """对 .pdx/.odx 数据库执行只读健康体检并输出带 hint 的结构化报告。"""
    diag = load_database_diagnostics(pdx_path)
    db = diag.db
    findings: list[AuditFinding] = []

    for warn_msg in diag.warnings:
        code, hint = _classify_load_warning(warn_msg)
        findings.append(
            AuditFinding(
                code=code,
                severity="WARNING",
                location=db.short_name,
                message=warn_msg,
                hint=hint,
            )
        )

    layers = list(db.diag_layers)
    ecus = list(db.ecus)
    total_services = 0

    if not layers:
        findings.append(
            AuditFinding(
                code="ODX_EMPTY_DATABASE",
                severity="ERROR",
                location=db.short_name,
                message="数据库未包含任何诊断层 (DIAG-LAYER)。",
                hint="核实输入的 .pdx/.odx 文件是否包含有效的 BASE-VARIANT 或 ECU-VARIANT。",
            )
        )

    if layers and not ecus:
        findings.append(
            AuditFinding(
                code="ODX_NO_ECU_VARIANT",
                severity="WARNING",
                location=db.short_name,
                message="数据库包含诊断层，但未定义具体的 ECU-VARIANT 变体。",
                hint="若用于实车诊断连接，建议派生具体 ECU-VARIANT 作为 LogicalLink。",
            )
        )

    for layer in layers:
        services = list(getattr(layer, "services", []) or [])
        total_services += len(services)
        variant_type = getattr(layer, "variant_type", None)
        variant_name = getattr(variant_type, "name", None) or str(variant_type or "")

        if not services:
            # 纯字典层 ECU_SHARED_DATA（如公共 DOP/Unit 字典）无服务属 ODX 规范常态
            if variant_name == "ECU_SHARED_DATA":
                continue
            findings.append(
                AuditFinding(
                    code="ODX_LAYER_NO_SERVICES",
                    severity="WARNING",
                    location=layer.short_name,
                    message=f"诊断层 '{layer.short_name}' 不包含任何诊断服务。",
                    hint="检查该层是否正确配置了 DIAG-COMMS 或继承了父层服务。",
                )
            )
            continue

        name_counts = Counter(svc.short_name for svc in services)
        for dup_name, count in name_counts.items():
            if count > 1:
                findings.append(
                    AuditFinding(
                        code="ODX_DUPLICATE_SERVICE",
                        severity="ERROR",
                        location=f"{layer.short_name}.{dup_name}",
                        message=f"服务名称 '{dup_name}' 在层 '{layer.short_name}' 中重复出现 {count} 次。",
                        hint="确保同一诊断层内每个 DIAG-SERVICE 拥有全局唯一的 SHORT-NAME。",
                    )
                )

        layer_visited_dops: set[str] = set()
        for svc in services:
            svc_loc = f"{layer.short_name}.{svc.short_name}"
            req = getattr(svc, "request", None)
            if req is None:
                findings.append(
                    AuditFinding(
                        code="ODX_SERVICE_NO_REQUEST",
                        severity="ERROR",
                        location=svc_loc,
                        message=f"诊断服务 '{svc.short_name}' 缺少请求定义 (REQUEST-REF)。",
                        hint="为该 DIAG-SERVICE 绑定有效的 REQUEST 对象后再导出白名单。",
                    )
                )
            else:
                _check_parameters(
                    list(getattr(req, "parameters", []) or []),
                    f"{svc_loc}.req",
                    findings,
                    layer=layer,
                    visited_dops=layer_visited_dops,
                )

            for resp in list(getattr(svc, "positive_responses", []) or []):
                _check_parameters(
                    list(getattr(resp, "parameters", []) or []),
                    f"{svc_loc}.pos[{resp.short_name}]",
                    findings,
                    layer=layer,
                    visited_dops=layer_visited_dops,
                )

    error_count = sum(1 for item in findings if item.severity == "ERROR")
    warning_count = sum(1 for item in findings if item.severity == "WARNING")

    return AuditReport(
        source_file=str(Path(pdx_path)),
        database_short_name=db.short_name,
        layer_count=len(layers),
        ecu_count=len(ecus),
        total_services=total_services,
        error_count=error_count,
        warning_count=warning_count,
        passed=error_count == 0,
        findings=findings,
    )
