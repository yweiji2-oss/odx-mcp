# odx-mcp

**100% Local-First ASAM ODX / PDX Model Context Protocol (MCP) Server**

基于公开开源库 [`odxtools`](https://github.com/mercedes-benz/odxtools)（MIT）构建的汽车诊断数据库只读解析、UDS 报文反解与质量体检 MCP 服务。所有计算均在本地离线执行，车型 `.pdx` / `.odx` 数据库**绝不上传至任何外部服务**，并且 **100% 独立开源（MIT）**，不包含或依赖任何闭源组件。

An open-source (MIT), 100% offline MCP server built on `odxtools` to inspect ASAM `.pdx` / `.odx` databases, search UDS services and DIDs, extract scaling contracts, decode raw hex frames, and audit database integrity inside AI coding assistants.

---

## 核心特性 / Key Features

- **100% Local-First 离线执行**：仅通过本地文件系统读取 `.pdx` / `.odx*` 归档，无任何网络上报或外部 API 调用。
- **MIT 独立开源包**：仅依赖 `odxtools`、`mcp` 与 `pydantic`，可脱离主仓库独立打包、安装与分发。
- **量产级 ODX/PDX 加固（v0.2.0+）**：
  - 支持多父层继承冲突自动降级加载与线程安全 LRU 缓存（无条件恢复 `strict_mode`，无 stdio 日志污染）；
  - 层感知 `TABLE-SNREF`/`DOP-SNREF` 作用域解析，精准提取 `TableKey`/`TableStruct` 表驱动 DID/RID、嵌套 `Structure`、`SCALE_LINEAR` 多段缩放、`MinMaxLengthType`、`Multiplexer`、`EndOfPduField`、`DtcDop` 与 `EnvironmentDataDescription`；
  - 同 SID 多服务安全解码与多候选排序，避免单分支 `TEXTTABLE` 异常中断整帧解码。
- **5 大只读 MCP 工具**：覆盖 ECU 变体发现、服务/表行 DID 检索、复杂参数契约提取、UDS 十六进制报文解码、数据库缺陷体检。
- **白名单契约导出**：提供 Python API `export_whitelist()` 输出确定性服务白名单 JSON，供下游工程与编译工具消费。

---

## 核心 MCP 工具 / Available MCP Tools

| Tool Name | 参数签名 / Arguments | 中文说明 & 典型输出要点 | Description |
| :--- | :--- | :--- | :--- |
| `list_diag_layers` | `pdx_path: str` | 列出所有 ECU 变体与诊断层（含 `short_name`、`layer_type`、`service_count`、`is_ecu_variant`、`logical_link`） | List all ECU variants and diagnostic layers in a `.pdx`/`.odx` file |
| `search_services_and_dids` | `pdx_path: str, ecu: str, query: str` | 按服务短名、长名、语义、十六进制 DID（如 `F190` / `22 F1 90`）或表驱动 `TableKey`/`TableRow` 检索，返回匹配服务摘要、`request_prefix_hex` 与 `matched_table_rows` | Search services and table-driven DIDs/RIDs by name, semantic, or hex prefix |
| `get_service_contract` | `pdx_path: str, ecu: str, service_shortname: str` | 提取请求参数、字节/位偏移、嵌套 `Structure`/`TableRow`/`Multiplexer`/`EndOfPduField`/`DtcDop` 及多段 `CompuMethod`（`LINEAR` / `SCALE_LINEAR` / `TEXTTABLE`） | Extract full parameter trees, table rows, multiplexer cases, and CompuMethod scaling |
| `decode_uds_payload` | `pdx_path: str, ecu: str, raw_hex: str` | 支持 `0x` / 空格 / `-` / `:` 等写法，跨层作用域安全反解原始 UDS 报文为物理值、服务短名、`message_kind` 及多候选摘要 `candidates` | Safely decode raw UDS hex frames with layer-aware SNREF and multi-candidate ranking |
| `lint_odx_database` | `pdx_path: str` | 体检加载期继承冲突/断链告警、缺失 `ECU-VARIANT`、重名服务、缺失请求、`ValueParameter` 缺失 DOP 及 `TableKey` 空表/断链等缺陷，附带修复 `hint` | Audit load warnings, missing DOP/Table links, empty tables, and duplicates with hints |

---

## 安装与验证 / Installation & Verification

环境要求：**Python >= 3.11**。

### 从 PyPI / uvx 安装（发布上线后）

```powershell
# 一键安装为 Python 包与 CLI
pip install odx-mcp

# 或使用 uvx 直接免安装运行（推荐给 MCP 客户端）
uvx odx-mcp --version
```

### 从源码安装（Windows PowerShell）

```powershell
# 1. 进入 odx-mcp 包目录并创建独立虚拟环境
python -m venv .venv

# 2. 安装当前包（独立运行，无需任何闭源包）
.\.venv\Scripts\python.exe -m pip install .

# 3. 验证命令行入口与版本
.\.venv\Scripts\odx-mcp.exe --version
```

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/odx-mcp --version
```

> 若在 Monorepo 根目录安装，可执行 `pip install ./packages/odx-mcp`。

### 命令行参数 / CLI Options

```text
odx-mcp [--version] [--transport {stdio,sse,streamable-http}]
```

默认使用 `--transport stdio`（作为 MCP 客户端子进程运行，不会向 `stdout` 打印多余文本污染 JSON-RPC 流）。

---

## MCP 客户端配置示例 / Client Configuration

请将下方示例中的占位路径替换为您本机实际安装好的 `odx-mcp` 可执行文件路径（Windows 建议使用正斜杠 `/` 或双反斜杠 `\\`）。

### 1. Cursor

在项目根目录创建 `.cursor/mcp.json`（或全局 `~/.cursor/mcp.json`）：

```json
{
  "mcpServers": {
    "odx-mcp": {
      "command": "C:/path/to/odx-mcp/.venv/Scripts/odx-mcp.exe",
      "args": []
    }
  }
}
```

macOS / Linux 可将 `command` 设为 `"/path/to/odx-mcp/.venv/bin/odx-mcp"`。

### 2. Claude Code

方式 A — 在项目根目录创建 `.mcp.json`：

```json
{
  "mcpServers": {
    "odx-mcp": {
      "type": "stdio",
      "command": "C:/path/to/odx-mcp/.venv/Scripts/odx-mcp.exe",
      "args": []
    }
  }
}
```

方式 B — 通过 Claude Code CLI 注册：

```powershell
claude mcp add odx-mcp -- C:/path/to/odx-mcp/.venv/Scripts/odx-mcp.exe
```

### 3. Antigravity

在 Antigravity 的 `mcp_config.json` 中注册本地 stdio 服务：

```json
{
  "mcpServers": {
    "odx-mcp": {
      "command": "C:/path/to/odx-mcp/.venv/Scripts/odx-mcp.exe",
      "args": []
    }
  }
}
```

> **Windows 路径提示**：若 `odx-mcp.exe` 所在目录尚未加入系统 `PATH`，推荐使用完整绝对路径；或改用 `command: "C:/path/to/odx-mcp/.venv/Scripts/python.exe"` 搭配 `args: ["-m", "odx_mcp.server"]`。

---

## 基于 `somersault.pdx` 的实操演示 / Walkthrough with `samples/pdx/somersault.pdx`

仓库自带完全净室合成的标准 ASAM ODX 2.2 示例库 `samples/pdx/somersault.pdx`（由 `samples/pdx/generate_sample_pdx.py` 生成），包含基础变体 `SomersaultECU_Base` 与派生 ECU 变体 `LL_Gateway_UDS`，内置 4 个典型 UDS 服务：

- `DiagnosticSessionControl`（`0x10`）
- `RQ_ReadDataByIdentifier_VIN`（`22 F1 90`，17 字节 ASCII VIN）
- `ReadBatteryVoltage_F1A0`（`22 F1 A0`，`LINEAR` 换算 `0.01 V`）
- `RoutineControl_SelfTest_F001`（`31 01 F0 01`，`TEXTTABLE` 状态 `0=IDLE, 1=ACTIVE, 2=FAULT`）

连接客户端后，可按以下 5 步快速体验（将 `<PDX_PATH>` 替换为本地 `somersault.pdx` 绝对路径）：

### Step 1：列出所有诊断层与 ECU 变体

> **提问示例**：“列出 `<PDX_PATH>` 中的所有 ECU 变体与服务数量。”

调用 `list_diag_layers(pdx_path="<PDX_PATH>")`，返回：

```json
[
  {
    "short_name": "SomersaultECU_Base",
    "layer_type": "BASE_VARIANT",
    "service_count": 4,
    "is_ecu_variant": false,
    "logical_link": "SomersaultECU_Base"
  },
  {
    "short_name": "LL_Gateway_UDS",
    "layer_type": "ECU_VARIANT",
    "service_count": 4,
    "is_ecu_variant": true,
    "logical_link": "LL_Gateway_UDS"
  }
]
```

### Step 2：按十六进制 DID 或关键字搜索服务

> **提问示例**：“在 `LL_Gateway_UDS` 中查找 DID `F190` 对应的诊断服务。”

调用 `search_services_and_dids(pdx_path="<PDX_PATH>", ecu="LL_Gateway_UDS", query="F190")`，返回：

```json
[
  {
    "ecu": "LL_Gateway_UDS",
    "short_name": "RQ_ReadDataByIdentifier_VIN",
    "long_name": "Read Vehicle Identification Number DID F190",
    "semantic": "IDENTIFICATION",
    "request_prefix_hex": "22 F1 90"
  }
]
```

### Step 3：提取服务契约与物理换算规则

> **提问示例**：“查看 `ReadBatteryVoltage_F1A0` 和 `RoutineControl_SelfTest_F001` 的响应参数与物理换算规则。”

调用 `get_service_contract(pdx_path="<PDX_PATH>", ecu="LL_Gateway_UDS", service_shortname="ReadBatteryVoltage_F1A0")`，正响应参数核心字段如下：

```json
{
  "short_name": "voltage_v",
  "byte_position": 3,
  "bit_length": 16,
  "data_type": "A_FLOAT64",
  "unit": "V",
  "compu_method": {
    "category": "LINEAR",
    "scale_factor": 0.01,
    "offset": 0.0
  }
}
```

同理查询 `RoutineControl_SelfTest_F001` 可见 `systemState` 的 `TEXTTABLE` 映射：`{"0": "IDLE", "1": "ACTIVE", "2": "FAULT"}`。

### Step 4：解码原始 UDS 十六进制报文

> **提问示例**：“请按 `LL_Gateway_UDS` 解码正响应报文 `62 F1 A0 04 DD` 与请求报文 `22 F1 90`。”

调用 `decode_uds_payload(pdx_path="<PDX_PATH>", ecu="LL_Gateway_UDS", raw_hex="62 F1 A0 04 DD")`，返回：

```json
{
  "ecu": "LL_Gateway_UDS",
  "raw_hex": "62 F1 A0 04 DD",
  "matched": true,
  "service_shortname": "ReadBatteryVoltage_F1A0",
  "coding_object_name": "PR_ReadBatteryVoltage",
  "message_kind": "positive_response",
  "decoded_params": {
    "SID_PR": 98,
    "DID_Echo": 61856,
    "voltage_v": 12.450000000000001
  },
  "hint": null
}
```

### Step 5：执行 PDX 数据库健康体检

> **提问示例**：“检查 `<PDX_PATH>` 是否存在缺失 DOP、缺少请求定义或重名服务。”

调用 `lint_odx_database(pdx_path="<PDX_PATH>")`，返回：

```json
{
  "database_short_name": "somersault",
  "layer_count": 2,
  "ecu_count": 1,
  "total_services": 8,
  "error_count": 0,
  "warning_count": 0,
  "passed": true,
  "findings": []
}
```

---

## Python 库调用与独立单测 / Python API & Standalone Tests

除 MCP Server 模式外，`odx-mcp` 也可作为普通 Python 库调用：

```python
from odx_mcp import export_whitelist, decode_uds_payload, lint_odx_database

whitelist = export_whitelist("samples/pdx/somersault.pdx")
decoded = decode_uds_payload("samples/pdx/somersault.pdx", "LL_Gateway_UDS", "62 F1 A0 04 DD")
report = lint_odx_database("samples/pdx/somersault.pdx")
```

若将 `packages/odx-mcp/` 复制到独立目录运行单元测试，先安装测试可选依赖并通过环境变量指定示例 PDX 路径：

```powershell
.\.venv\Scripts\python.exe -m pip install ".[dev]"
$env:ODX_MCP_SAMPLE_PDX = "C:\path\to\somersault.pdx"
.\.venv\Scripts\pytest.exe -v tests
```

---

## 许可与生态进阶 / License & Ecosystem

- **开源协议**：`odx-mcp` 采用 [MIT License](./LICENSE) 开源发布。
- **数据安全**：100% 本地只读解析，不修改源 `.pdx`/`.odx` 文件，不发送遥测或诊断数据。
- **生态进阶 / Looking for Deterministic OTX Generation?**
  同生态商业编译引擎 `OTX-Forge Pro` 可直接消费 `odx-mcp` 导出的白名单契约，将受控 `OTX-IR` 确定性编译为 ISO 13209 标准 `.otx` 工程，并通过官方 XSD、ODX 引用、控制流静态分析与 Mock 沙盒四道校验铁闸。
