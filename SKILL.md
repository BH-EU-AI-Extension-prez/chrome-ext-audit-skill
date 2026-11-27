---
name: chrome-ext-audit
description: "Chrome/Edge 扩展安全审计。当用户提供扩展 ID 并要求做 Chrome 插件审计 / 漏洞挖掘 / source-to-sink 分析 / Bridge 类（Native Messaging、MCP、loopback WS）插件审计时使用。"
---

# Chrome Extension Security Audit

## 工作流

1. **解析扩展 ID**：从用户消息中提取 32 位小写字母的 ext-id（如 `okngcalljddikhljpfhgmikklmmmdkkd`），或 Chrome Web Store 链接里的同段 ID。

2. **定位脚本**：按下面顺序找到 `ext.sh`：
   - 优先：`<skill_dir>/workflow/ext.sh`（即本 SKILL.md 同目录下的 workflow/）
   - 其次：当前 cwd 下的 `workflow/ext.sh`
   - 都不存在则报错并提示用户："未找到 workflow/ 目录，请将 ext.sh / ext-down.py / audit_extension.py / agent_prompt.md 放入 skill 同级或当前 cwd 的 workflow/ 目录"。

3. **执行审计 pipeline**：
   ```bash
   bash <定位到的 workflow 路径>/ext.sh <ext-id>
   ```
   该脚本会依次：
   - `ext-down.py`：下载 CRX → 解压 → SourceMap 还原 → 反混淆 / jsbeautifier 美化，产出 `<cwd>/ext/<ext-id>_after/`（可用环境变量 `EXT_AUDIT_DIR` 覆盖根目录）
   - `audit_extension.py`：静态规则扫描，在 `<ext-id>_after/` 下生成 `scan_report.json` 与 `agent_prompt_full.md`

4. **加载并执行 prompt**：完整阅读 `<cwd>/ext/<ext-id>_after/agent_prompt_full.md`，将其作为接下来的工作指令严格执行。该 prompt 已包含：威胁模型 / 路径定义 / Sink 清单 / Severity 矩阵 / 输出格式 / POC 规范 / 自检清单。

## 依赖

如脚本运行失败，按需安装：

- `python3 -m pip install requests jsbeautifier`
- `npm i -g webcrack`（反混淆，可选；缺失时退化为仅 jsbeautifier 美化）
