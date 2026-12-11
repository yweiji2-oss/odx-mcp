"""ODX/PDX 数据库质量体检器：检查断链、重复服务、缺少请求或 DOP 的参数定义。"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from .extractor import load_database
from .models import AuditFinding, AuditReport


def _check_parameters(
    params: list[Any],
    context_loc: str,
    findings: list[AuditFinding],
) -> None:
    """检查参数集合中是否存在 ValueParameter 缺失 DOP 的情况。"""
    for param in params:
        if type(param).__name__ == "ValueParameter":
            dop = getattr(param, "dop", None)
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


def lint_odx_database(pdx_path: str | Path) -> AuditReport:
    """对 .pdx/.odx 数据库执行只读健康体检并输出带 hint 的结构化报告。"""
    db = load_database(pdx_path)
    findings: list[AuditFinding] = []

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

        if not services:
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
                _check_parameters(list(getattr(req, "parameters", []) or []), f"{svc_loc}.req", findings)

            for resp in list(getattr(svc, "positive_responses", []) or []):
                _check_parameters(
                    list(getattr(resp, "parameters", []) or []),
                    f"{svc_loc}.pos[{resp.short_name}]",
                    findings,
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
