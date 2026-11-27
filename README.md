# chrome-ext-audit

Chrome / Edge 扩展安全审计 skill。**下载 → 反混淆 → 静态扫描 → LLM source-to-sink 深度审计** 一条龙。

---

## 触发场景

当用户提出以下任一意图时，主 agent 应自动调用本 skill：

- 提供 32 位扩展 ID（如 `okngcalljddikhljpfhgmikklmmmdkkd`）并要求审计
- 提供 Chrome Web Store 链接（含 `/detail/<name>/<id>`）
- 要求做 Chrome 插件 漏洞挖掘 / source-to-sink 分析
- 要求审计 Bridge 类（Native Messaging / MCP / loopback WS / HTTP）插件

---

## 目录结构

```
chrome-ext-audit/
├── SKILL.md                  # 触发器 + 调度指令
├── README.md                 # 本文件
└── workflow/
    ├── ext.sh                # 一键入口
    ├── ext-down.py           # 下载 / 反混淆 / 美化
    ├── audit_extension.py    # 静态规则扫描 + prompt 拼装
    └── agent_prompt.md       # LLM 审计指令模板（含占位符）
```

---

## 工作流（三阶段）

```
       ┌──────────────────────┐
       │  用户给出 ext-id     │
       └──────────┬───────────┘
                  │
   ┌──────────────▼───────────────┐
   │ 阶段 1：ext-down.py          │
   │  · 从 Chrome Web Store 拉 CRX │
   │  · 解压                       │
   │  · 优先用 .map 还原源码       │
   │  · classify_js 6 维打分       │
   │  · webcrack 反混淆 / 拆包     │
   │  · jsbeautifier 美化（兜底） │
   │  · 输出 <cwd>/ext/<id>_after/
   └──────────────┬───────────────┘
                  │
   ┌──────────────▼───────────────┐
   │ 阶段 2：audit_extension.py   │
   │  · 解析 manifest（5 类入口） │
   │  · 路径 A/B/C/D/E grep 扫描  │
   │  · Sink 危害分级（debugger / │
   │    scripting / cookies /     │
   │    nativeMsg / dnr / ...）   │
   │  · 输出 scan_report.json     │
   │  · 把 JSON 注入 agent_prompt │
   │    模板 → agent_prompt_full.md
   └──────────────┬───────────────┘
                  │
   ┌──────────────▼───────────────┐
   │ 阶段 3：LLM 深度审计         │
   │  · agent 加载 agent_prompt_  │
   │    full.md 作为工作指令      │
   │  · 沿 source-to-sink 追踪    │
   │  · 应用威胁模型 + Severity   │
   │    矩阵评级                  │
   │  · 输出 final_report.md +    │
   │    poc_*.html / poc_*.py     │
   └──────────────────────────────┘
```

---

## 使用方法

### 给 LLM 用（推荐）

直接对 agent 说：

```
审计这个扩展 okngcalljddikhljpfhgmikklmmmdkkd
```

agent 会自动：
1. 触发本 skill
2. 跑 `bash workflow/ext.sh okngcalljddikhljpfhgmikklmmmdkkd`
3. 读取 `<cwd>/ext/okngcalljddikhljpfhgmikklmmmdkkd_after/agent_prompt_full.md`
4. 在该目录下产出 `final_report.md` 与 POC

### 命令行手跑

```bash
cd <workflow 所在目录>
bash workflow/ext.sh okngcalljddikhljpfhgmikklmmmdkkd

# 或本地已有解压目录
python3 workflow/ext-down.py ~/Library/Application\ Support/Google/Chrome/Default/Extensions/abc.../1.0_0/
python3 workflow/audit_extension.py ./<id>_after
```

---

## 输出物

默认落在 `<cwd>/ext/<ext-id>_after/`（可用环境变量 `EXT_AUDIT_DIR` 覆盖根目录）：

| 文件 | 来源 | 内容 |
|---|---|---|
| `manifest.json` 等 | ext-down.py | 解压后的扩展原始文件（已美化） |
| `*.unpacked/` | ext-down.py | webcrack 拆包后的模块化源码 |
| `*.deobfuscated/` | ext-down.py | webcrack 反混淆后的源码 |
| `*.restored/` | ext-down.py | SourceMap 还原后的原始源码（最高质量） |
| `scan_report.json` | audit_extension.py | 结构化静态扫描结果 |
| `agent_prompt_full.md` | audit_extension.py | LLM 审计指令（已注入 scan_report） |
| `final_report.md` | LLM 阶段产出 | 人类可读审计报告 |
| `poc_*.html` / `poc_*.py` | LLM 阶段产出 | 可复现 POC |

---

## 路径定义

来自 `agent_prompt.md`，由 `audit_extension.py` 各自扫描收集证据：

| 路径 | 名称 | 触发者 | 关键 source |
|---|---|---|---|
| **A** | externally_connectable 外部消息 | T1 / T2 网页 | `onMessageExternal`、`onConnectExternal` |
| **B** | Content Script Bridge 消息桥 | T1 / T2 网页 | content script 内 `addEventListener('message')` + `chrome.runtime.sendMessage` |
| **C** | WAR HTML iframe | T1 / T2 网页 | `web_accessible_resources` 中暴露的 HTML 内的 postMessage 桥 |
| **D** | Tool-Call → Sink 透传 | T-PI / T1 / T2 | LLM 工具分发，参数可控且透传到高危 sink |
| **E** | Bridge Channel Authentication | T0 / T1 / T2 | E-1 ext↔node 通道（loopback WS / HTTP / native messaging）；E-2 AI↔node（代码不可见时跳过） |

`storage` 投毒不再单列路径，作为 A/B/C/D 的 `persistence:true` 附加标签。

---

## 威胁模型

来自 `agent_prompt.md`：

| 等级 | 定义 | 例子 |
|---|---|---|
| **T0** | 远程 0-click（含同 LAN / 远程网络） | 端口绑 0.0.0.0 + 无校验 |
| **T1** | 恶意网页 1-click（任意网站） | externally_connectable: `<all_urls>` |
| **T2** | 恶意网页 1-click（特定域名/子域可被攻击者控制） | `*.example.com` 子域接管 |
| **T-PI** | Prompt Injection（间接诱导 AI 调高危 tool） | RAG / 浏览页面被污染 |
| **T3** | 本机攻击者 | 已落地的恶意进程 |

Severity = Impact × Trigger - 缓解项（详见 `agent_prompt.md` §4 矩阵）。

---

## 依赖

| 必需 | 安装 |
|---|---|
| Python 3.8+ | 系统自带 |
| `requests` | `pip install requests` |
| `jsbeautifier` | `pip install jsbeautifier` |

| 可选（强烈推荐） | 安装 |
|---|---|
| `webcrack`（反混淆 / bundle 拆包） | `npm i -g webcrack` |

缺 webcrack 时仅退化美化，混淆代码可读性会大幅下降。

---

## 维护说明

- **改 prompt** → 直接改 `workflow/agent_prompt.md`，无需动 SKILL.md
- **加 sink 规则** → 改 `workflow/audit_extension.py` 的 `*_SINK_DEFS`
- **加路径** → 改 `agent_prompt.md` §2 + `audit_extension.py` 增加 `path_X` 扫描
- **触发条件不准** → 改 SKILL.md 的 `description`（≤200 字符）

---

## 已知限制

- CRX 下载源（`clients2.google.com`）偶发 403，跑失败重试或换网络
- 静态扫描无法判定数据流归属，最终 source→sink 关系由 LLM 阶段确认
- 路径 E-2（AI↔node 通信）通常不在扩展安装包内 → prompt 已规定"代码不可见时跳过并标注由作者确认"
- 强混淆插件即使 webcrack 反混淆后变量名仍是无意义的，会影响 LLM 判断质量
# chrome-ext-audit-skill
