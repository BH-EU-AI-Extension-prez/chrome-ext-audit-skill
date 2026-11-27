#!/usr/bin/env python3
"""
Chrome 扩展安全静态审计脚本（阶段1）

用法：
    python3 audit_extension.py ./extension_dir

输出：
    1. 终端输出：人类可读的审计摘要
    2. <extension_dir>/scan_report.json：结构化报告
    3. <extension_dir>/agent_prompt_full.md：完整 Agent 提示词（已填充报告）

前置要求：
    - 目标目录为已解压+美化后的扩展代码
    - 目录中包含 manifest.json
    - 当前目录下存在 agent_prompt.md 模板文件（含 {{{静态规则审计报告}}} 占位符）
"""

import json
import os
import re
import sys


# ============================================================
# 工具函数
# ============================================================

def load_manifest(ext_dir: str) -> dict:
    """加载并解析 manifest.json"""
    manifest_path = os.path.join(ext_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        print(f"[ERROR] 未找到 manifest.json: {manifest_path}")
        sys.exit(1)
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


def find_js_files(ext_dir: str) -> list[str]:
    """递归找到所有 .js / .ts 文件（相对路径）"""
    results = []
    for root, _, files in os.walk(ext_dir):
        for fname in files:
            if fname.endswith((".js", ".ts", ".mjs", ".cjs")):
                results.append(os.path.join(root, fname))
    return results


MATCH_TRUNCATE_LEN = 200
CONTEXT_TRUNCATE_LEN = 1000


def _truncate(s: str, n: int) -> str:
    """截断超长字符串，避免压缩成单行的混淆 JS 污染输出"""
    if len(s) <= n:
        return s
    return s[:n] + f"...[truncated, total {len(s)} chars]"


def grep_in_files(pattern: str, files: list[str], context_lines: int = 3) -> list[dict]:
    """
    在指定文件列表中搜索正则，返回匹配结果。
    返回格式：[{"file": "xxx.js", "line": 42, "match": "匹配行内容", "context": "上下文"}]
    注：match/context 会被截断（防混淆单行污染输出）。
    """
    regex = re.compile(pattern)
    results = []
    for fpath in files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            continue
        for i, line in enumerate(lines):
            if regex.search(line):
                start = max(0, i - context_lines)
                end = min(len(lines), i + context_lines + 1)
                context = "".join(lines[start:end])
                results.append({
                    "file": fpath,
                    "line": i + 1,
                    "match": _truncate(line.strip(), MATCH_TRUNCATE_LEN),
                    "context": _truncate(context.strip(), CONTEXT_TRUNCATE_LEN),
                })
    return results


# ============================================================
# externally_connectable match pattern 解析
# ============================================================

def parse_match_pattern(pattern: str) -> dict:
    """
    解析 Chrome match pattern 格式：<scheme>://<host>/<path>
    返回 {"pattern": ..., "scheme": ..., "host": ..., "risk_level": ...}
    
    风险等级：
    - "all":                *://*/* 全域匹配
    - "scheme_all":         https://*/* 协议限定但 host 全通配
    - "broad_wildcard":     *.com / *.dev / *.io 等 TLD 级通配（host 去掉 *. 后只剩 TLD）
    - "subdomain_wildcard": *.example.com 子域名通配（host 去掉 *. 后是完整的二级域名）
    - "exact":              specific.example.com 精确域名
    """
    if pattern == '<all_urls>':
        return {"pattern": pattern, "scheme": "*", "host": "*", "path": "/*", "risk_level": "all"}
    
    m = re.match(r'^(\*|https?|ftp)://(.*?)(/.*)?$', pattern)
    if not m:
        return {"pattern": pattern, "risk_level": "unknown"}
    
    scheme = m.group(1)
    host = m.group(2) or ""
    path = m.group(3) or "/*"
    
    if host == "*":
        risk = "all" if scheme == "*" else "scheme_all"
    elif host.startswith("*."):
        domain_part = host[2:]
        TLDS = {"com", "net", "org", "io", "dev", "app", "cn", "uk", "jp", "de", 
                "fr", "ru", "in", "me", "co", "us", "info", "biz", "xyz", "top"}
        CCTLD_COMBOS = {"co.uk", "com.cn", "com.au", "co.jp", "com.br", "co.kr", 
                        "org.uk", "net.cn", "com.hk", "com.tw", "co.in"}
        
        if domain_part in TLDS:
            risk = "broad_wildcard"
        elif domain_part in CCTLD_COMBOS:
            risk = "broad_wildcard"
        else:
            risk = "subdomain_wildcard"
    elif "*" in host:
        risk = "broad_wildcard"
    else:
        risk = "exact"
    
    return {
        "pattern": pattern,
        "scheme": scheme,
        "host": host,
        "path": path,
        "risk_level": risk,
    }


def assess_ec_risk(matches: list[str]) -> tuple[str, str]:
    """
    评估 externally_connectable 整体风险（基于 manifest 配置）。
    返回 (risk_level, description)
    """
    if not matches:
        return ("closed", "未声明 externally_connectable 或 matches 为空")
    
    parsed = [parse_match_pattern(m) for m in matches]
    risk_levels = [p["risk_level"] for p in parsed]
    
    if "all" in risk_levels or "scheme_all" in risk_levels:
        return ("critical", "全域匹配，任意网页可发送外部消息")
    elif "broad_wildcard" in risk_levels:
        return ("high", "TLD级通配符，大量域名可发送外部消息")
    elif "subdomain_wildcard" in risk_levels:
        hosts = [p["host"] for p in parsed if p["risk_level"] == "subdomain_wildcard"]
        return ("medium", f"子域名通配: {', '.join(hosts)}，需评估子域名是否可控")
    elif "exact" in risk_levels:
        hosts = [p["host"] for p in parsed if p["risk_level"] == "exact"]
        return ("low", f"精确域名: {', '.join(hosts)}，需域名被攻破才可利用")
    else:
        return ("unknown", f"无法解析的 match pattern: {matches}")


def assess_cs_scope(matches_list: list[list[str]]) -> tuple[str, str]:
    """
    评估 content_scripts 的 matches 范围。
    返回 (scope, description)
    """
    all_matches = []
    for ms in matches_list:
        all_matches.extend(ms)
    
    if not all_matches:
        return ("none", "无 content_scripts")
    
    for m in all_matches:
        parsed = parse_match_pattern(m)
        if parsed["risk_level"] in ("all", "scheme_all"):
            return ("all_urls", "匹配所有页面，攻击者可在任意页面触发桥接")
    
    has_broad = any(parse_match_pattern(m)["risk_level"] == "broad_wildcard" for m in all_matches)
    if has_broad:
        return ("broad", f"匹配范围较广: {all_matches[:3]}...")
    
    return ("specific", f"仅匹配特定域名: {all_matches[:3]}...")


# ============================================================
# 正则表达式定义（全部带注释）
# ============================================================

# --- 路径 A：externally_connectable 外部消息 ---

RE_ON_MESSAGE_EXTERNAL = r'onMessageExternal\.addListener'
RE_ON_CONNECT_EXTERNAL = r'onConnectExternal\.addListener'
RE_ORIGIN_CHECK = r'(sender|origin|url)\s*[\.\[]?\s*(includes|match|test|indexOf|startsWith|endsWith)\s*\('
RE_INCLUDES_CHECK = r'\.\s*includes\s*\(\s*["\x27]'


# --- 路径 B：Content Script 桥接 ---

RE_ADD_EVENT_LISTENER = r'\.\s*addEventListener\s*\('
RE_CS_FORWARD = r'chrome\.runtime\.(sendMessage|connect)\s*\('
RE_WINDOW_FUNC_INJECT = r'window\.\w+\s*=\s*(function\s*\(|(\([\w,\s]*\)|\w+)\s*=>)'
RE_EVENT_ORIGIN_CHECK = r'(event|e|evt|msg)\s*\.\s*origin'
RE_MESSAGE_LISTENER = r'addEventListener\s*\(\s*["\x27]message["\x27]'


# --- 路径 C：WAR HTML ---

RE_SCRIPT_SRC = r'<script[^>]+src\s*=\s*["\x27]([^"\']+)["\x27]'


# --- 路径 D：Prompt Injection / LLM tool_call ---

RE_TOOL_DEF = r'["\x27](tools|functions)["\x27]\s*:'
RE_TOOL_DISPATCH = r'(tool_call|function_call|tool\.name|call\.name|toolName|functionName|tool_choice)'
RE_DANGEROUS_TOOL_NAMES = r'["\x27](execute_code|execute_script|run_code|run_javascript|eval_code|run_js|browser_action|page_evaluate|get_cookies|navigate_to|download_file|send_native_message)["\x27]'
RE_PUPPETEER = r'(puppeteer|puppeteer-core|require\s*\(\s*["\x27]puppeteer|from\s+["\x27]puppeteer)'
RE_CDP_TRANSPARENT_FORWARD = r'chrome\.debugger\.sendCommand\s*\([^,]+,\s*(?!["\'`])\w+'


# --- 路径 E：Bridge Channel Authentication ---
# E-1：扩展侧 → 本地 node（loopback / WS / Native Messaging）
RE_WS_LOOPBACK = r'new\s+WebSocket\s*\(\s*[`"\x27](wss?://(?:127\.0\.0\.1|localhost|\[::1\]))'
RE_FETCH_LOOPBACK = r'(?:fetch|XMLHttpRequest)\s*\(\s*[`"\x27]?https?://(?:127\.0\.0\.1|localhost|\[::1\])'
RE_NATIVE_HOST_NAME = r'(?:connectNative|sendNativeMessage)\s*\(\s*["\x27]([^"\']+)["\x27]'
# E-2 / 反向：扩展若起本地 server（少见但 audit 提示）
RE_BIND_ALL_INTERFACES = r'(?:listen|bind)\s*\(\s*\d+\s*,\s*[`"\x27](?:0\.0\.0\.0|::)[`"\x27]'
# Origin 头校验（在 fetch/WS 选项中显式塞 Origin 通常意味着伪装/与 node 协商）
RE_ORIGIN_HEADER_SET = r'[`"\x27]Origin[`"\x27]\s*:\s*[`"\x27]chrome-extension://'


# --- Sink 层：debugger 相关 ---

RE_DEBUGGER_ATTACH = r'chrome\.debugger\.attach\s*\('
RE_DEBUGGER_SEND_COMMAND = r'chrome\.debugger\.sendCommand\s*\('
RE_CDP_RUNTIME_EVAL = r'["\x27]Runtime\.evaluate["\x27]'
RE_CDP_COOKIES = r'["\x27]Network\.(getCookies|getAllCookies)["\x27]'
RE_CDP_FETCH = r'["\x27]Fetch\.(enable|continueRequest|fulfillRequest|failRequest)["\x27]'
RE_CDP_NAVIGATE = r'["\x27]Page\.(navigate|reload)["\x27]'
RE_CDP_DOM = r'["\x27]DOM\.(getDocument|querySelector|getOuterHTML)["\x27]'
RE_CDP_INPUT = r'["\x27]Input\.dispatch(KeyEvent|MouseEvent|TouchEvent)["\x27]'
RE_CDP_RESPONSE = r'["\x27]Network\.getResponseBody["\x27]'
RE_DEBUGGER_EVENT = r'chrome\.debugger\.(onEvent|onDetach)\.addListener'


# --- Sink 层：scripting 相关 ---

RE_SCRIPTING_EXEC = r'chrome\.scripting\.executeScript\s*\('
RE_EVAL_PATTERN = r'(\beval\s*\(|\(0\s*,\s*eval\)\s*\(|new\s+Function\s*\()'
RE_WORLD_MAIN = r'world\s*:\s*["\x27]MAIN["\x27]'
RE_REGISTER_CONTENT_SCRIPTS = r'chrome\.scripting\.registerContentScripts\s*\('


# --- Sink 层：cookies 相关 ---

RE_COOKIES_GETALL = r'chrome\.cookies\.(getAll|get)\s*\('
RE_COOKIES_SET = r'chrome\.cookies\.set\s*\('
RE_COOKIES_REMOVE = r'chrome\.cookies\.remove\s*\('


# --- Sink 层：nativeMessaging 相关 ---

RE_NATIVE_SEND_MESSAGE = r'chrome\.runtime\.sendNativeMessage\s*\('
RE_NATIVE_CONNECT = r'chrome\.runtime\.connectNative\s*\('


# --- Sink 层：downloads 相关 ---

RE_DOWNLOADS_DOWNLOAD = r'chrome\.downloads\.download\s*\('
RE_DOWNLOADS_OPEN = r'chrome\.downloads\.open\s*\('


# --- Sink 层：tabs navigation ---

RE_TABS_CREATE = r'chrome\.tabs\.create\s*\('
RE_TABS_UPDATE = r'chrome\.tabs\.update\s*\('
RE_WINDOWS_CREATE = r'chrome\.windows\.create\s*\('


# --- Sink 层：background fetch (SSRF / 数据外传) ---

RE_BG_FETCH = r'\bfetch\s*\('
RE_BG_XHR = r'new\s+XMLHttpRequest\s*\('
RE_BG_XHR_OPEN = r'\.open\s*\(\s*["\x27](GET|POST|PUT|DELETE|PATCH)["\x27]'


# --- Sink 层：storage 投毒 ---

RE_STORAGE_SET = r'chrome\.storage\.(local|sync|session)\.set\s*\('
RE_STORAGE_GET = r'chrome\.storage\.(local|sync|session)\.get\s*\('


# --- Sink 层：declarativeNetRequest ---

RE_DNR_UPDATE_RULES = r'chrome\.declarativeNetRequest\.updateDynamicRules\s*\('
RE_DNR_UPDATE_SESSION = r'chrome\.declarativeNetRequest\.updateSessionRules\s*\('


# --- Sink 层：identity ---

RE_IDENTITY_GET_AUTH_TOKEN = r'chrome\.identity\.getAuthToken\s*\('
RE_IDENTITY_LAUNCH_WEB_AUTH = r'chrome\.identity\.launchWebAuthFlow\s*\('


# --- Background Handler ---

RE_BG_ON_MESSAGE = r'chrome\.runtime\.onMessage\.addListener'
RE_BG_ON_CONNECT = r'chrome\.runtime\.onConnect\.addListener'


# ============================================================
# Sink 危害等级定义
# ============================================================

DEBUGGER_SINK_DEFS = [
    ("Runtime.evaluate",        RE_CDP_RUNTIME_EVAL,  1, "🔴 严重", "任意JS执行，绕过所有CSP"),
    ("Network.getCookies",      RE_CDP_COOKIES,       1, "🔴 严重", "HttpOnly Cookie窃取"),
    ("Network.getResponseBody", RE_CDP_RESPONSE,      2, "🟠 高危", "响应体读取，可能含敏感数据"),
    ("Fetch.*",                 RE_CDP_FETCH,          2, "🟠 高危", "请求拦截/中间人"),
    ("chrome.debugger.sendCommand", RE_DEBUGGER_SEND_COMMAND, 2, "🟠 高危", "CDP命令执行入口"),
    ("chrome.debugger.attach",  RE_DEBUGGER_ATTACH,   2, "🟠 高危", "建立CDP连接"),
    ("Page.navigate",           RE_CDP_NAVIGATE,      3, "🟡 中危", "页面劫持/钓鱼"),
    ("DOM.*",                   RE_CDP_DOM,           3, "🟡 中危", "DOM信息窃取"),
    ("Input.dispatch*",         RE_CDP_INPUT,         3, "🟡 中危", "模拟用户操作"),
]

SCRIPTING_SINK_DEFS = [
    ("chrome.scripting.executeScript",      RE_SCRIPTING_EXEC,            2, "🟠 高危", "脚本注入"),
    ("eval/new Function",                   RE_EVAL_PATTERN,              2, "🟠 高危", "动态代码执行"),
    ("chrome.scripting.registerContentScripts", RE_REGISTER_CONTENT_SCRIPTS, 2, "🟠 高危", "动态注册内容脚本（可控 matches/js）"),
    ("world:'MAIN'",                        RE_WORLD_MAIN,                3, "🟡 注意", "MAIN world，eval受目标页面CSP约束"),
]

COOKIES_SINK_DEFS = [
    ("chrome.cookies.getAll/get", RE_COOKIES_GETALL,  1, "🔴 严重", "读取任意域Cookie（含HttpOnly）"),
    ("chrome.cookies.set",        RE_COOKIES_SET,     2, "🟠 高危", "写入/篡改Cookie（Session Fixation）"),
    ("chrome.cookies.remove",     RE_COOKIES_REMOVE,  3, "🟡 中危", "删除Cookie（DoS/迫使重新认证）"),
]

NATIVE_MESSAGING_SINK_DEFS = [
    ("chrome.runtime.sendNativeMessage", RE_NATIVE_SEND_MESSAGE, 1, "🔴 严重", "向本地进程发送消息（可能命令注入/RCE）"),
    ("chrome.runtime.connectNative",     RE_NATIVE_CONNECT,      1, "🔴 严重", "建立Native长连接（持续通信通道）"),
]

DOWNLOADS_SINK_DEFS = [
    ("chrome.downloads.download", RE_DOWNLOADS_DOWNLOAD, 2, "🟠 高危", "下载任意URL文件（路径穿越/覆盖/恶意文件）"),
    ("chrome.downloads.open",     RE_DOWNLOADS_OPEN,     2, "🟠 高危", "打开已下载文件（可能执行恶意程序）"),
]

TABS_SINK_DEFS = [
    ("chrome.tabs.create",    RE_TABS_CREATE,    3, "🟡 中危", "创建新标签页（钓鱼/重定向）"),
    ("chrome.tabs.update",    RE_TABS_UPDATE,    3, "🟡 中危", "修改标签页URL（Tabnabbing）"),
    ("chrome.windows.create", RE_WINDOWS_CREATE, 3, "🟡 中危", "创建新窗口（钓鱼辅助）"),
]

FETCH_SINK_DEFS = [
    ("fetch()",          RE_BG_FETCH,    2, "🟠 高危", "Background fetch（SSRF/数据外传，不受CORS限制）"),
    ("XMLHttpRequest",   RE_BG_XHR,     2, "🟠 高危", "Background XHR（SSRF/数据外传）"),
]

STORAGE_SINK_DEFS = [
    ("chrome.storage.*.set", RE_STORAGE_SET, 3, "🟡 中危", "Storage写入（投毒入口：外部数据持久化→SW唤醒执行）"),
    ("chrome.storage.*.get", RE_STORAGE_GET, 4, "ℹ️  信息", "Storage读取（配合set构成投毒链路的执行端）"),
]

DNR_SINK_DEFS = [
    ("declarativeNetRequest.updateDynamicRules",  RE_DNR_UPDATE_RULES,   2, "🟠 高危", "动态修改网络请求规则（重定向/拦截/注入Header）"),
    ("declarativeNetRequest.updateSessionRules",  RE_DNR_UPDATE_SESSION, 2, "🟠 高危", "修改Session级网络规则"),
]

IDENTITY_SINK_DEFS = [
    ("chrome.identity.getAuthToken",      RE_IDENTITY_GET_AUTH_TOKEN,    2, "🟠 高危", "获取OAuth Token（Token窃取）"),
    ("chrome.identity.launchWebAuthFlow", RE_IDENTITY_LAUNCH_WEB_AUTH,  3, "🟡 中危", "发起OAuth流程（可能重定向到攻击者）"),
]


# ============================================================
# 主审计逻辑
# ============================================================

def run_audit(ext_dir: str) -> tuple[dict, str]:
    """执行完整审计，返回 (report_dict, terminal_output_str)"""
    
    manifest = load_manifest(ext_dir)
    all_js_files = find_js_files(ext_dir)
    
    # ========== Step 1: 解析 manifest ==========
    
    permissions = manifest.get("permissions", [])
    optional_permissions = manifest.get("optional_permissions", [])
    host_permissions = manifest.get("host_permissions", [])
    all_perms = permissions + optional_permissions
    
    mv = manifest.get("manifest_version", 2)
    has_debugger = "debugger" in all_perms
    has_scripting = "scripting" in all_perms
    has_activeTab = "activeTab" in all_perms
    has_cookies = "cookies" in all_perms
    has_nativeMessaging = "nativeMessaging" in all_perms
    has_downloads = "downloads" in all_perms
    has_tabs = "tabs" in all_perms
    has_storage = "storage" in all_perms
    has_dnr = "declarativeNetRequest" in all_perms
    has_identity = "identity" in all_perms
    
    # 路径 A: externally_connectable
    ec = manifest.get("externally_connectable", {})
    ec_matches = ec.get("matches", [])
    ec_risk, ec_desc = assess_ec_risk(ec_matches)
    
    # 路径 B: content_scripts
    cs_entries = manifest.get("content_scripts", [])
    cs_files_rel = []
    cs_matches_list = []
    for entry in cs_entries:
        cs_files_rel.extend(entry.get("js", []))
        cs_matches_list.append(entry.get("matches", []))
    cs_files = [os.path.join(ext_dir, f) for f in cs_files_rel]
    cs_files = [f for f in cs_files if os.path.exists(f)]
    cs_scope, cs_scope_desc = assess_cs_scope(cs_matches_list)
    
    # 路径 C: web_accessible_resources
    war_entries = manifest.get("web_accessible_resources", [])
    war_html_files = []
    war_all_resources = []
    for entry in war_entries:
        if isinstance(entry, dict):
            resources = entry.get("resources", [])
            matches = entry.get("matches", [])
        else:
            resources = [entry]
            matches = ["<all_urls>"]
        for r in resources:
            full_path = os.path.join(ext_dir, r)
            is_html = r.endswith((".html", ".htm"))
            war_all_resources.append({"file": r, "is_html": is_html, "matches": matches})
            if is_html and os.path.exists(full_path):
                war_html_files.append(full_path)
    
    # Background 脚本
    bg = manifest.get("background", {})
    bg_files_rel = []
    if bg.get("service_worker"):
        bg_files_rel.append(bg["service_worker"])
    if bg.get("scripts"):
        bg_files_rel.extend(bg["scripts"])
    if bg.get("page"):
        bg_files_rel.append(bg["page"])
    bg_files = [os.path.join(ext_dir, f) for f in bg_files_rel]
    bg_files = [f for f in bg_files if os.path.exists(f)]
    bg_files_missing = not bg_files
    if bg_files_missing:
        # 不再静默回退到 all_js_files——前台脚本会污染 background fetch/listener 扫描
        print(f"[WARN] manifest 未声明 background 入口或文件不存在；以下 background-only 扫描将跳过：")
        print(f"       fetch/XHR、onMessage/onConnect、onMessageExternal、onConnectExternal")
    
    # UI 页面
    ui_pages = []
    if manifest.get("action", {}).get("default_popup"):
        ui_pages.append(manifest["action"]["default_popup"])
    if manifest.get("browser_action", {}).get("default_popup"):
        ui_pages.append(manifest["browser_action"]["default_popup"])
    if manifest.get("side_panel", {}).get("default_path"):
        ui_pages.append(manifest["side_panel"]["default_path"])
    if manifest.get("options_page"):
        ui_pages.append(manifest["options_page"])
    if manifest.get("options_ui", {}).get("page"):
        ui_pages.append(manifest["options_ui"]["page"])
    
    
    # ========== Step 2: Grep 扫描 ==========
    
    # -- 路径 A --
    a_onMessageExternal = grep_in_files(RE_ON_MESSAGE_EXTERNAL, bg_files)
    a_onConnectExternal = grep_in_files(RE_ON_CONNECT_EXTERNAL, bg_files)
    a_origin_checks = grep_in_files(RE_ORIGIN_CHECK, bg_files)
    a_includes_checks = grep_in_files(RE_INCLUDES_CHECK, bg_files)
    
    # -- 路径 B --
    b_listeners = grep_in_files(RE_ADD_EVENT_LISTENER, cs_files)
    b_forward = grep_in_files(RE_CS_FORWARD, cs_files)
    b_window_func = grep_in_files(RE_WINDOW_FUNC_INJECT, cs_files)
    b_origin_check = grep_in_files(RE_EVENT_ORIGIN_CHECK, cs_files)
    b_message_listener = grep_in_files(RE_MESSAGE_LISTENER, cs_files)
    
    # 桥接判断：同一文件有事件监听 + 消息转发
    b_bridges = []
    cs_files_with_listener = set(h["file"] for h in b_listeners)
    cs_files_with_forward = set(h["file"] for h in b_forward)
    bridge_files = cs_files_with_listener & cs_files_with_forward
    for f in bridge_files:
        b_bridges.append({
            "file": f,
            "has_origin_check": any(h["file"] == f for h in b_origin_check)
        })
    
    # -- 路径 C --
    c_hits = {}
    for html_file in war_html_files:
        try:
            html_content = open(html_file, "r", encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        js_refs = re.findall(RE_SCRIPT_SRC, html_content)
        js_full_paths = [os.path.join(os.path.dirname(html_file), j) for j in js_refs]
        js_full_paths = [j for j in js_full_paths if os.path.exists(j)]
        c_listeners = grep_in_files(RE_ADD_EVENT_LISTENER, js_full_paths)
        c_forward = grep_in_files(RE_CS_FORWARD, js_full_paths)
        if c_listeners or c_forward:
            c_hits[html_file] = {"listeners": c_listeners, "forward": c_forward}
    
    # -- 路径 D --
    d_tool_def = grep_in_files(RE_TOOL_DEF, all_js_files)
    d_tool_dispatch = grep_in_files(RE_TOOL_DISPATCH, all_js_files)
    d_dangerous_tools = grep_in_files(RE_DANGEROUS_TOOL_NAMES, all_js_files)
    d_puppeteer = grep_in_files(RE_PUPPETEER, all_js_files)
    d_cdp_bridge = grep_in_files(RE_CDP_TRANSPARENT_FORWARD, all_js_files)
    
    # -- 路径 E：Bridge Channel Authentication --
    # 扫描扩展侧出现的 loopback / WS / native messaging 用法 → 为 LLM 标记 Bridge 类
    e_ws_loopback = grep_in_files(RE_WS_LOOPBACK, all_js_files)
    e_fetch_loopback = grep_in_files(RE_FETCH_LOOPBACK, all_js_files)
    e_native_host = grep_in_files(RE_NATIVE_HOST_NAME, all_js_files)
    e_bind_all = grep_in_files(RE_BIND_ALL_INTERFACES, all_js_files)
    e_origin_header_set = grep_in_files(RE_ORIGIN_HEADER_SET, all_js_files)
    
    # 提取 native host 名（用于 bridge_topology）
    native_host_names = []
    for h in e_native_host:
        m = re.search(RE_NATIVE_HOST_NAME, h["match"])
        if m and m.group(1) not in native_host_names:
            native_host_names.append(m.group(1))
    
    # Bridge 判定：任一通道存在即视为 Bridge 类
    is_bridge = bool(e_ws_loopback or e_fetch_loopback or e_native_host or has_nativeMessaging)
    bridge_channels = []
    if e_native_host or has_nativeMessaging:
        bridge_channels.append("native_messaging")
    if e_ws_loopback:
        bridge_channels.append("ws_loopback")
    if e_fetch_loopback:
        bridge_channels.append("http_loopback")
    
    # -- Sink 层：逐项扫描并统计 --
    def scan_sink_category(sink_defs, files):
        results = {}
        for name, pattern, severity, label, desc in sink_defs:
            hits = grep_in_files(pattern, files)
            results[name] = {
                "hits": hits,
                "count": len(hits),
                "severity": severity,
                "label": label,
                "description": desc,
            }
        return results
    
    debugger_sink_results = scan_sink_category(DEBUGGER_SINK_DEFS, all_js_files)
    scripting_sink_results = scan_sink_category(SCRIPTING_SINK_DEFS, all_js_files)
    cookies_sink_results = scan_sink_category(COOKIES_SINK_DEFS, all_js_files)
    native_sink_results = scan_sink_category(NATIVE_MESSAGING_SINK_DEFS, all_js_files)
    downloads_sink_results = scan_sink_category(DOWNLOADS_SINK_DEFS, all_js_files)
    tabs_sink_results = scan_sink_category(TABS_SINK_DEFS, all_js_files)
    fetch_sink_results = scan_sink_category(FETCH_SINK_DEFS, bg_files)  # 仅扫描 background
    storage_sink_results = scan_sink_category(STORAGE_SINK_DEFS, all_js_files)
    dnr_sink_results = scan_sink_category(DNR_SINK_DEFS, all_js_files)
    identity_sink_results = scan_sink_category(IDENTITY_SINK_DEFS, all_js_files)
    
    # Background handler
    sink_bg_onmsg = grep_in_files(RE_BG_ON_MESSAGE, bg_files)
    sink_bg_onconnect = grep_in_files(RE_BG_ON_CONNECT, bg_files)
    
    
    # ========== Step 3: 生成终端输出 ==========
    
    T = []
    T.append("=" * 70)
    T.append(f"  Chrome 扩展安全审计报告")
    T.append(f"  扩展名称: {manifest.get('name', 'unknown')}")
    T.append(f"  Manifest Version: MV{mv}")
    T.append(f"  debugger 权限: {'✅ 已声明' if has_debugger else '❌ 未声明'}")
    T.append(f"  scripting 权限: {'✅ 已声明' if has_scripting else '❌ 未声明'}")
    T.append(f"  cookies 权限: {'✅ 已声明' if has_cookies else '❌ 未声明'}")
    T.append(f"  nativeMessaging 权限: {'✅ 已声明' if has_nativeMessaging else '❌ 未声明'}")
    T.append(f"  downloads 权限: {'✅ 已声明' if has_downloads else '❌ 未声明'}")
    T.append(f"  declarativeNetRequest 权限: {'✅ 已声明' if has_dnr else '❌ 未声明'}")
    T.append(f"  identity 权限: {'✅ 已声明' if has_identity else '❌ 未声明'}")
    T.append("=" * 70)
    T.append("")
    
    # --- 路径 A ---
    T.append("─── 路径A: externally_connectable 外部消息 ───")
    if ec_risk == "closed":
        T.append(f"  [安全] 未开放 externally_connectable")
    else:
        has_listener_a = bool(a_onMessageExternal or a_onConnectExternal)
        listener_parts = []
        if a_onMessageExternal:
            listener_parts.append(f"onMessageExternal {len(a_onMessageExternal)}处")
        if a_onConnectExternal:
            listener_parts.append(f"onConnectExternal {len(a_onConnectExternal)}处")
        
        priority_map = {"critical": "🔴 严重", "high": "🟠 高优", "medium": "🟡 中优", "low": "🟢 低优"}
        p = priority_map.get(ec_risk, "⚪ 未知")
        
        T.append(f"  [{p}] {ec_desc}")
        T.append(f"    matches: {ec_matches}")
        
        if has_listener_a:
            T.append(f"    后端监听: {', '.join(listener_parts)}")
            if a_includes_checks:
                T.append(f"    ⚠️  存在 includes() 弱校验（代码层可绕过，但受 manifest matches 限制）")
        else:
            T.append(f"    后端未找到 onMessageExternal/onConnectExternal 监听")
    T.append("")
    
    # --- 路径 B ---
    T.append("─── 路径B: Content Script Bridge 消息桥 ───")
    if not cs_entries:
        T.append(f"  [安全] content_scripts 为空，此路径不存在")
    elif not b_bridges:
        T.append(f"  [低风险] content_scripts 已声明但未发现桥接模式")
        T.append(f"    脚本文件: {cs_files_rel}")
        T.append(f"    匹配范围: {cs_scope_desc}")
        if b_listeners:
            T.append(f"    存在 addEventListener {len(b_listeners)}处，但无消息转发")
    else:
        for bridge in b_bridges:
            fname_short = os.path.basename(bridge["file"])
            origin_status = "有 origin 校验" if bridge["has_origin_check"] else "⚠️  无 origin 校验"
            T.append(f"  [🟠 疑似桥接] {fname_short}")
            T.append(f"    匹配范围: {cs_scope_desc}")
            T.append(f"    Origin 校验: {origin_status}")
    T.append("")
    
    # --- 路径 C ---
    T.append("─── 路径C: web_accessible_resources HTML iframe ───")
    if not war_all_resources:
        T.append(f"  [安全] 未声明 web_accessible_resources")
    elif not any(r["is_html"] for r in war_all_resources):
        js_count = len(war_all_resources)
        T.append(f"  [安全] WAR 中无 HTML 文件（{js_count}个JS文件，仅指纹识别风险）")
    elif not c_hits:
        T.append(f"  [低风险] WAR HTML 存在但未发现桥接代码")
    else:
        for html_f, hits in c_hits.items():
            fname_short = os.path.basename(html_f)
            T.append(f"  [🟠 疑似桥接] {fname_short}")
            T.append(f"    事件监听 {len(hits['listeners'])}处，消息转发 {len(hits['forward'])}处")
    T.append("")
    
    # --- 路径 D ---
    T.append("─── 路径D: Prompt Injection / LLM tool_call ───")
    has_d_evidence = bool(d_puppeteer or d_cdp_bridge or d_tool_dispatch or d_dangerous_tools)
    if not has_d_evidence:
        T.append(f"  [未发现] 未检测到 puppeteer/CDP Bridge/tool_call 分发逻辑")
    else:
        T.append(f"  [🟡 需进一步确认] 发现以下证据:")
        if d_puppeteer:
            T.append(f"    • puppeteer 引用 {len(d_puppeteer)}处")
        if d_cdp_bridge:
            T.append(f"    • CDP 透传模式 {len(d_cdp_bridge)}处（sendCommand method 参数来自变量）")
        if d_tool_dispatch:
            T.append(f"    • tool_call 分发逻辑 {len(d_tool_dispatch)}处")
        if d_dangerous_tools:
            names = list(set(h["match"].strip() for h in d_dangerous_tools))[:5]
            T.append(f"    • 危险 tool 名 {len(d_dangerous_tools)}处: {names}")
        T.append(f"    （静态阶段无法确定数据流归属，需 Agent 追踪确认）")
    T.append("")
    
    # --- 路径 E：Bridge Channel Authentication ---
    T.append("─── 路径E: Bridge Channel Authentication（仅 Bridge 类必审）───")
    if not is_bridge:
        T.append(f"  [非 Bridge 类] 未检测到 native messaging / loopback / WS 通道，路径 E 不适用")
    else:
        T.append(f"  [🟡 Bridge 类] 检测到通信通道: {bridge_channels}")
        if e_native_host:
            T.append(f"    • Native Messaging host: {native_host_names or '未提取到名字'} ({len(e_native_host)}处)")
        if e_ws_loopback:
            T.append(f"    • WS loopback: {len(e_ws_loopback)}处（需人工确认 node 端 Origin 严格校验）")
        if e_fetch_loopback:
            T.append(f"    • HTTP loopback: {len(e_fetch_loopback)}处（需人工确认 node 端 Origin/Host 校验）")
        if e_origin_header_set:
            T.append(f"    • 显式设置 Origin 头 {len(e_origin_header_set)}处（注意：仅扩展真实请求会自动带 Origin）")
        if e_bind_all:
            T.append(f"    • ⚠️  发现 0.0.0.0/:: 监听 {len(e_bind_all)}处（T0 远程可达）")
        T.append(f"    （node 侧握手/Origin 校验代码通常不在扩展安装包内，需 Agent 结合 README/源码确认）")
    T.append("")
    
    # --- Storage 持久化（附加标签，不再单列路径） ---
    T.append("─── Storage 投毒（附加标签：仅当 A/B/C/D 入口写入并被 sink 读取才有意义） ───")
    storage_set_hits = storage_sink_results["chrome.storage.*.set"]["hits"]
    storage_get_hits = storage_sink_results["chrome.storage.*.get"]["hits"]
    if not storage_set_hits:
        T.append(f"  [无] 未发现 chrome.storage.*.set 调用")
    elif not storage_get_hits:
        T.append(f"  [低] 有 storage.set {len(storage_set_hits)}处，但无 storage.get")
    else:
        T.append(f"  [🟡 需确认] storage.set {len(storage_set_hits)}处 + storage.get {len(storage_get_hits)}处")
        T.append(f"    判定标准：仅当 set 的 value 直接来自外部 message 且 get 结果进入 sink 才标记 persistence:true")
    T.append("")
    
    # --- Sink 层汇总（全局） ---
    T.append("─── Sink 层汇总（全局） ───")
    
    def print_sink_section(title, has_perm, perm_name, sink_results):
        if has_perm:
            T.append(f"  {title}（已声明 {perm_name} 权限）:")
            has_any = False
            for name, info in sink_results.items():
                if info["count"] > 0:
                    has_any = True
                    T.append(f"    {info['label']}  {name:<45s} {info['count']}处  {info['description']}")
            if not has_any:
                T.append(f"    未发现相关 API 调用")
        else:
            T.append(f"  {perm_name} 权限未声明，{title} Sink 不可达")
        T.append("")
    
    print_sink_section("debugger Sink", has_debugger, "debugger", debugger_sink_results)
    print_sink_section("scripting Sink", has_scripting, "scripting", scripting_sink_results)
    print_sink_section("cookies Sink", has_cookies, "cookies", cookies_sink_results)
    print_sink_section("nativeMessaging Sink", has_nativeMessaging, "nativeMessaging", native_sink_results)
    print_sink_section("downloads Sink", has_downloads, "downloads", downloads_sink_results)
    print_sink_section("declarativeNetRequest Sink", has_dnr, "declarativeNetRequest", dnr_sink_results)
    print_sink_section("identity Sink", has_identity, "identity", identity_sink_results)
    
    # tabs: 几乎所有扩展都有 tabs，不需要额外权限即可 create/update
    T.append(f"  tabs 导航 Sink:")
    has_any_tabs = False
    for name, info in tabs_sink_results.items():
        if info["count"] > 0:
            has_any_tabs = True
            T.append(f"    {info['label']}  {name:<45s} {info['count']}处  {info['description']}")
    if not has_any_tabs:
        T.append(f"    未发现 tabs.create/update/windows.create 调用")
    T.append("")
    
    # fetch: 不需要额外权限，在 background 中有意义
    T.append(f"  Background Fetch/XHR Sink（不受CORS限制）:")
    has_any_fetch = False
    for name, info in fetch_sink_results.items():
        if info["count"] > 0:
            has_any_fetch = True
            T.append(f"    {info['label']}  {name:<45s} {info['count']}处  {info['description']}")
    if not has_any_fetch:
        T.append(f"    未发现 background fetch/XHR 调用")
    T.append("")
    
    # storage: 不需要额外权限声明（MV3 默认可用 session）
    T.append(f"  Storage 投毒 Sink:")
    for name, info in storage_sink_results.items():
        if info["count"] > 0:
            T.append(f"    {info['label']}  {name:<45s} {info['count']}处  {info['description']}")
    T.append("")
    
    T.append("=" * 70)
    T.append(f"  审计完成。详细结果 → {ext_dir}/scan_report.json")
    T.append(f"  完整提示词 → {ext_dir}/agent_prompt_full.md")
    T.append("=" * 70)
    
    terminal_output = "\n".join(T)
    
    
    # ========== Step 4: 生成 JSON 报告 ==========
    
    def hits_summary(hits):
        return [{"file": h["file"], "line": h["line"], "match": h["match"], "context": h["context"]} for h in hits]
    
    def sink_json(sink_results):
        out = {}
        for name, info in sink_results.items():
            if info["count"] > 0:
                out[name] = {
                    "count": info["count"],
                    "severity": info["severity"],
                    "label": info["label"],
                    "description": info["description"],
                    "hits": hits_summary(info["hits"]),
                }
        return out
    
    report = {
        "meta": {
            "extension_name": manifest.get("name", "unknown"),
            "manifest_version": mv,
            "is_bridge": is_bridge,
            "bridge_topology": {
                "channels": bridge_channels,
                "native_host_names": native_host_names,
                "ai_to_node": "unknown (检查扩展安装包外的 node/mcp-server 代码)",
                "node_to_ext": (
                    "native_messaging" if (e_native_host or has_nativeMessaging) else
                    "ws" if e_ws_loopback else
                    "http" if e_fetch_loopback else
                    "none"
                ),
            },
            "background_missing": bg_files_missing,
            "permissions": {
                "debugger": has_debugger,
                "scripting": has_scripting,
                "cookies": has_cookies,
                "nativeMessaging": has_nativeMessaging,
                "downloads": has_downloads,
                "tabs": has_tabs,
                "storage": has_storage,
                "declarativeNetRequest": has_dnr,
                "identity": has_identity,
                "activeTab": has_activeTab,
                "host_permissions": host_permissions,
                "all_permissions": all_perms,
            },
            "background_scripts": bg_files_rel,
            "ui_pages": ui_pages,
        },
        "attack_surface": {
            "path_A": {
                "risk": ec_risk,
                "description": ec_desc,
                "matches": ec_matches,
                "parsed_patterns": [parse_match_pattern(m) for m in ec_matches],
                "handlers": {
                    "onMessageExternal": hits_summary(a_onMessageExternal),
                    "onConnectExternal": hits_summary(a_onConnectExternal),
                },
                "origin_checks": hits_summary(a_origin_checks),
                "includes_weak_check": hits_summary(a_includes_checks),
            },
            "path_B": {
                "has_content_scripts": bool(cs_entries),
                "scripts": cs_files_rel,
                "scope": cs_scope,
                "scope_description": cs_scope_desc,
                "bridges_found": b_bridges,
                "message_listeners": hits_summary(b_message_listener),
                "all_listeners": hits_summary(b_listeners),
                "forward_calls": hits_summary(b_forward),
                "window_func_inject": hits_summary(b_window_func),
                "origin_checks": hits_summary(b_origin_check),
            },
            "path_C": {
                "has_war_html": bool(war_html_files),
                "war_resources": war_all_resources,
                "bridge_hits": {
                    k: {
                        "listeners": hits_summary(v["listeners"]),
                        "forward": hits_summary(v["forward"]),
                    }
                    for k, v in c_hits.items()
                },
            },
            "path_D": {
                "puppeteer_refs": hits_summary(d_puppeteer),
                "cdp_bridge": hits_summary(d_cdp_bridge),
                "tool_definitions": hits_summary(d_tool_def),
                "tool_dispatch": hits_summary(d_tool_dispatch),
                "dangerous_tool_names": hits_summary(d_dangerous_tools),
            },
            "path_E": {
                "is_bridge": is_bridge,
                "channels": bridge_channels,
                "native_host_names": native_host_names,
                "ws_loopback": hits_summary(e_ws_loopback),
                "fetch_loopback": hits_summary(e_fetch_loopback),
                "native_host_calls": hits_summary(e_native_host),
                "bind_all_interfaces": hits_summary(e_bind_all),
                "origin_header_set": hits_summary(e_origin_header_set),
                "note": "node 侧的 Origin/Host 校验代码通常不在扩展安装包内；若不可见，按 prompt 路径 E-2 跳过该子项并在报告中说明",
            },
            "path_storage_persistence": {
                "storage_set_count": len(storage_set_hits),
                "storage_get_count": len(storage_get_hits),
                "storage_set_hits": hits_summary(storage_set_hits),
                "storage_get_hits": hits_summary(storage_get_hits),
                "note": "作为 A/B/C/D 路径的附加标签 persistence:true，不再单列路径",
            },
        },
        "sinks": {
            "debugger": sink_json(debugger_sink_results),
            "scripting": sink_json(scripting_sink_results),
            "cookies": sink_json(cookies_sink_results),
            "nativeMessaging": sink_json(native_sink_results),
            "downloads": sink_json(downloads_sink_results),
            "tabs": sink_json(tabs_sink_results),
            "fetch_background": sink_json(fetch_sink_results),
            "storage": sink_json(storage_sink_results),
            "declarativeNetRequest": sink_json(dnr_sink_results),
            "identity": sink_json(identity_sink_results),
            "background_handlers": {
                "onMessage": hits_summary(sink_bg_onmsg),
                "onConnect": hits_summary(sink_bg_onconnect),
            },
        },
    }
    
    return report, terminal_output


# ============================================================
# 入口
# ============================================================

def main():
    if len(sys.argv) < 2:
        print("用法: python3 audit_extension.py <扩展目录路径>")
        print("示例: python3 audit_extension.py ./okngcalljddikhljpfhgmikklmmmdkkd")
        sys.exit(1)
    
    ext_dir = sys.argv[1].rstrip("/")
    if not os.path.isdir(ext_dir):
        print(f"[ERROR] 目录不存在: {ext_dir}")
        sys.exit(1)
    
    # 执行审计
    report, terminal_output = run_audit(ext_dir)
    
    # 输出到终端
    print(terminal_output)
    
    # 写 JSON 报告到插件目录下
    report_path = os.path.join(ext_dir, "scan_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"\n📄 JSON 报告已写入: {report_path}")
    
    # 读取模板，替换占位符，生成完整 prompt 到插件目录下
    template_path = "agent_prompt.md"
    if not os.path.exists(template_path):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        template_path = os.path.join(script_dir, "agent_prompt.md")
    
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as f:
            template = f.read()
        
        report_json_str = json.dumps(report, indent=2, ensure_ascii=False)
        
        placeholder_heading = "## {{静态规则审计报告}}"
        pos = template.rfind(placeholder_heading)
        if pos != -1:
            full_prompt = template[:pos] + "## 静态规则审计报告\n\n```json\n" + report_json_str + "\n```\n"
        else:
            full_prompt = template + "\n\n## 静态规则审计报告\n\n```json\n" + report_json_str + "\n```\n"
        
        prompt_out_path = os.path.join(ext_dir, "agent_prompt_full.md")
        with open(prompt_out_path, "w", encoding="utf-8") as f:
            f.write(full_prompt)
        print(f"📄 完整 Agent 提示词已写入: {prompt_out_path}")
    else:
        print(f"⚠️  未找到 agent_prompt.md 模板文件，跳过提示词生成")
        print(f"   请确保 agent_prompt.md 位于当前目录或脚本同目录下")


if __name__ == "__main__":
    main()
