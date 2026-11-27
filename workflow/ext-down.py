#!/usr/bin/env python3
"""
ext_down v4 - Chrome 扩展下载、解压、分类、美化、反混淆一体化工具

用法:
    python3 ext_down.py <插件ID>
    python3 ext_down.py <Chrome Web Store 链接>
    python3 ext_down.py <本地扩展目录路径>

示例:
    python3 ext_down.py pbanhockgagggenencehbnadejlgchfc
    python3 ext_down.py "https://chromewebstore.google.com/detail/xxx/pbanhockgagggenencehbnadejlgchfc"
    python3 ext_down.py ~/Library/Application\ Support/Google/Chrome/Profile\ 1/Extensions/abc.../1.0_0/

产出:
    <cwd>/ext/<插件ID>/          原始解压文件（不修改）
    <cwd>/ext/<插件ID>_after/    处理后的副本（美化/还原/反混淆）

  注: 输出根目录默认为 Path.cwd()/"ext"，可用环境变量 EXT_AUDIT_DIR 覆盖。

依赖安装:
    pip3 install jsbeautifier
    npm install -g webcrack
"""

import sys
import os
import re
import json
import shutil
import tempfile
import zipfile
import subprocess
import urllib.request
from pathlib import Path
from enum import Enum

# ============================================================
# 配置
# ============================================================
EXT_BASE = Path(os.environ.get("EXT_AUDIT_DIR", Path.cwd() / "ext"))

# 跳过的资源目录和文件后缀（不处理，减少噪音）
SKIP_DIRS = {"node_modules", ".git", "__MACOSX", "_metadata"}
RESOURCE_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".ogg", ".wav", ".webm",
    ".zip", ".gz", ".tar", ".wasm",
    ".pdf", ".pem", ".der", ".crt",
}

# ============================================================
# 颜色
# ============================================================
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    GRAY = "\033[0;90m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    NC = "\033[0m"


def die(msg: str):
    print(f"{C.RED}[ERROR] {msg}{C.NC}")
    sys.exit(1)


def fmt_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / 1024 / 1024:.1f}MB"
    elif size >= 1024:
        return f"{size / 1024:.0f}KB"
    return f"{size}B"


# ============================================================
# JS 文件分类
# ============================================================
class JSType(Enum):
    SOURCE = "source"
    MINIFIED = "minified"
    OBFUSCATED = "obfuscated"
    TINY = "tiny"


def classify_js(file_path: str) -> JSType:
    """
    判断 JS 文件类型：源码 / 纯打包 / 混淆 / 太小

    优先级: TINY → OBFUSCATED → SOURCE → MINIFIED
    """
    try:
        size = os.path.getsize(file_path)
        if size < 500:
            return JSType.TINY

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()

        lines = content.split("\n")
        line_count = len(lines)
        non_empty = [l for l in lines if l.strip()]
        non_empty_count = len(non_empty)

        # 采样前 20KB 做特征检测
        sample = content[:20000]

        # ── 混淆特征检测（6 个维度打分）──
        ob_score = 0

        # 1. _0x 变量名（javascript-obfuscator 标志）
        if len(re.findall(r"\b_0x[a-f0-9]{4,}\b", sample)) > 5:
            ob_score += 3

        # 2. \x 十六进制字符串
        if len(re.findall(r"\\x[0-9a-f]{2}", sample)) > 20:
            ob_score += 2

        # 3. 字符串数组旋转模式
        if re.search(r"var\s+\w+\s*=\s*\[\s*(['\"][^'\"]*['\"],?\s*){5,}\]", sample):
            if re.search(r"\['push'\]\s*\(\s*\w+\[.shift.\]", sample):
                ob_score += 3

        # 4. 大量 ['xxx'] 属性访问
        bracket = len(re.findall(r"\['[a-zA-Z_]\w*'\]", sample))
        dot = len(re.findall(r"\.\w+", sample))
        if bracket > 50 and (dot == 0 or bracket / max(dot, 1) > 2):
            ob_score += 2

        # 5. Unicode 转义序列
        if len(re.findall(r"\\u[0-9a-f]{4}", sample)) > 30:
            ob_score += 1

        # 6. 控制流扁平化
        if re.search(r"while\s*\(\s*!!\s*\[\]\s*\)|while\s*\(\s*true\s*\)\s*\{\s*switch", sample):
            ob_score += 3

        if ob_score >= 3:
            return JSType.OBFUSCATED

        # ── 源码 vs 打包 ──
        if non_empty_count < 10 and size > 1000:
            return JSType.MINIFIED

        avg_line_len = size / max(non_empty_count, 1)

        # 源码特征
        src_score = 0
        if re.search(r"^\s*(//|/\*|\*)", sample, re.MULTILINE):
            src_score += 1
        if re.search(r"\b(import\s+|export\s+(default\s+)?|require\s*\()", sample):
            src_score += 1
        if len(re.findall(r"\b[a-z][a-zA-Z]{6,}\b", sample)) > 10:
            src_score += 1
        indented = len([l for l in non_empty[:100] if l.startswith(("  ", "\t"))])
        if non_empty_count > 0 and indented / min(non_empty_count, 100) > 0.3:
            src_score += 1

        if non_empty_count > 20 and avg_line_len < 200 and src_score >= 2:
            return JSType.SOURCE
        if non_empty_count > 50 and avg_line_len < 150:
            return JSType.SOURCE

        if avg_line_len > 500 or non_empty_count < 20:
            return JSType.MINIFIED

        return JSType.SOURCE
    except Exception:
        return JSType.TINY


# ============================================================
# 下载 & 解压
# ============================================================
def download_crx(ext_id: str, dest: str) -> int:
    url = (
        f"https://clients2.google.com/service/update2/crx"
        f"?response=redirect&prodversion=130.0&acceptformat=crx2,crx3"
        f"&x=id%3D{ext_id}%26uc"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
    except Exception as e:
        die(f"下载失败: {e}")

    if len(data) < 100:
        die(f"下载文件异常 ({len(data)} bytes)，可能插件 ID 错误或已下架")

    with open(dest, "wb") as f:
        f.write(data)
    return len(data)


def extract_crx(crx_path: str, dest_dir: str):
    with open(crx_path, "rb") as f:
        data = f.read()

    offset = data.find(b"PK\x03\x04")
    if offset == -1:
        die("无法找到 ZIP 签名，文件可能不是有效的 crx")

    zip_path = crx_path + ".zip"
    with open(zip_path, "wb") as f:
        f.write(data[offset:])

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(dest_dir)
    except zipfile.BadZipFile:
        os.remove(zip_path)
        die("ZIP 解压失败，文件可能已损坏")

    os.remove(zip_path)


# ============================================================
# Source Map 还原
# ============================================================
def try_restore_from_sourcemap(js_path: str, after_dir: str) -> bool:
    """尝试用 .map 文件还原源码，返回是否成功"""
    map_path = js_path + ".map"

    if not os.path.exists(map_path):
        try:
            with open(js_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(max(0, os.path.getsize(js_path) - 500))
                tail = f.read()
            m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", tail)
            if m:
                ref = m.group(1)
                if not ref.startswith(("data:", "http")):
                    candidate = os.path.join(os.path.dirname(js_path), ref)
                    if os.path.exists(candidate):
                        map_path = candidate
                    else:
                        return False
                else:
                    return False
            else:
                return False
        except Exception:
            return False

    try:
        with open(map_path, "r", encoding="utf-8") as f:
            sm = json.load(f)
    except Exception:
        return False

    sources = sm.get("sources", [])
    contents = sm.get("sourcesContent", [])

    if not contents or all(c is None for c in contents):
        return False

    # 检查还原出的代码是否仍是混淆的（混淆后再生成 map 的情况）
    for content in contents:
        if content and len(content) > 100:
            if len(re.findall(r"_0x[a-f0-9]{4,}", content[:2000])) > 5:
                return False
            break

    js_basename = os.path.basename(js_path)
    restore_dir = os.path.join(after_dir, js_basename + ".restored")
    restored_count = 0

    for src, content in zip(sources, contents):
        if content is None:
            continue
        clean_path = src
        for prefix in ["webpack://", "webpack:///", "turbopack://", "vite://", "./"]:
            clean_path = clean_path.replace(prefix, "")
        clean_path = clean_path.lstrip("/")

        # 跳过 node_modules
        if "node_modules" in clean_path:
            continue

        full_path = os.path.join(restore_dir, clean_path)
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        try:
            with open(full_path, "w", encoding="utf-8") as f:
                f.write(content)
            restored_count += 1
        except Exception:
            continue

    return restored_count > 0


# ============================================================
# 处理工具
# ============================================================
def beautify_js(content: str) -> str:
    """用 jsbeautifier 格式化 JS"""
    import jsbeautifier
    opts = jsbeautifier.default_options()
    opts.indent_size = 2
    opts.max_preserve_newlines = 2
    opts.break_chained_methods = False
    opts.e4x = True
    return jsbeautifier.beautify(content, opts)


def webcrack_unpack(src_path: str, out_dir: str) -> bool:
    """用 webcrack 拆包/反混淆，输出到目录"""
    try:
        result = subprocess.run(
            ["webcrack", src_path, "-o", out_dir],
            capture_output=True, text=True, timeout=120
        )
        if os.path.exists(out_dir) and any(Path(out_dir).rglob("*.js")):
            return True
        return False
    except Exception:
        return False


def webcrack_deobfuscate(src_path: str, dst_path: str) -> bool:
    """用 webcrack 反混淆，输出单文件（stdout 模式）"""
    try:
        result = subprocess.run(
            ["webcrack", src_path],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode == 0 and result.stdout.strip():
            with open(dst_path, "w", encoding="utf-8") as f:
                f.write(result.stdout)
            return True
        return False
    except Exception:
        return False


def read_and_beautify(src_path: str, dst_path: str):
    """读取源文件，jsbeautifier 美化后写入目标"""
    with open(src_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
    beautified = beautify_js(content)
    with open(dst_path, "w", encoding="utf-8") as f:
        f.write(beautified)


# ============================================================
# 主处理逻辑
# ============================================================
def should_skip_file(rel_path: str) -> bool:
    """判断是否应跳过（资源文件、非代码）"""
    parts = Path(rel_path).parts
    if any(d in SKIP_DIRS for d in parts):
        return True
    ext = os.path.splitext(rel_path)[1].lower()
    if ext in RESOURCE_EXTS:
        return True
    return False


def process_js_files(src_dir: str, after_dir: str) -> dict:
    """处理所有 JS 文件，返回统计信息"""
    stats = {
        "source": [],
        "minified": [],
        "obfuscated": [],
        "restored": [],
        "tiny": [],
        "skipped_resource": 0,
        "copied_other": 0,
    }

    # 收集所有文件
    all_files = []
    js_files = []
    for root, dirs, files in os.walk(src_dir):
        # 过滤跳过的目录
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            src_path = os.path.join(root, fname)
            rel_path = os.path.relpath(src_path, src_dir)
            dst_path = os.path.join(after_dir, rel_path)
            all_files.append((src_path, rel_path, dst_path))

    for src_path, rel_path, dst_path in all_files:
        # 资源文件：跳过不复制（减少输出目录大小）
        if should_skip_file(rel_path):
            stats["skipped_resource"] += 1
            continue

        os.makedirs(os.path.dirname(dst_path), exist_ok=True)

        # 非 JS 文件：复制（保留 manifest.json / HTML / CSS 等）
        if not rel_path.endswith(".js"):
            if not rel_path.endswith(".map"):  # .map 不复制到 after
                shutil.copy2(src_path, dst_path)
                stats["copied_other"] += 1
            continue

        js_files.append((src_path, rel_path, dst_path))

    total = len(js_files)
    print(f"  共 {total} 个 JS 文件，{stats['skipped_resource']} 个资源文件已跳过\n")

    for idx, (src_path, rel_path, dst_path) in enumerate(js_files, 1):
        os.makedirs(os.path.dirname(dst_path), exist_ok=True)
        size = os.path.getsize(src_path)
        size_str = fmt_size(size)

        # ── 尝试 Source Map 还原 ──
        if try_restore_from_sourcemap(src_path, after_dir):
            stats["restored"].append((rel_path, size_str))
            print(f"  [{idx}/{total}] {C.GREEN}🔄 Source Map 还原{C.NC}  {rel_path} ({size_str})")
            # 同时美化 bundle 本身作为参照
            try:
                read_and_beautify(src_path, dst_path)
            except Exception:
                shutil.copy2(src_path, dst_path)
            continue

        # ── 分类 ──
        js_type = classify_js(src_path)

        if js_type == JSType.TINY:
            shutil.copy2(src_path, dst_path)
            stats["tiny"].append((rel_path, size_str))
            print(f"  [{idx}/{total}] {C.GRAY}·  跳过（<500B）{C.NC}    {rel_path} ({size_str})")

        elif js_type == JSType.SOURCE:
            shutil.copy2(src_path, dst_path)
            stats["source"].append((rel_path, size_str))
            print(f"  [{idx}/{total}] {C.CYAN}📄 源码（无需处理）{C.NC}  {rel_path} ({size_str})")

        elif js_type == JSType.OBFUSCATED:
            # 混淆代码：webcrack 反混淆 → 失败则 jsbeautifier
            basename = os.path.basename(src_path)
            wc_out = os.path.join(after_dir, basename + ".deobfuscated")
            wc_ok = webcrack_unpack(src_path, wc_out)

            if wc_ok:
                # webcrack 成功拆包，同时美化原 bundle
                try:
                    read_and_beautify(src_path, dst_path)
                except Exception:
                    shutil.copy2(src_path, dst_path)
                stats["obfuscated"].append((rel_path, size_str, "webcrack"))
                print(f"  [{idx}/{total}] {C.RED}🔒 混淆 → {C.GREEN}webcrack 反混淆{C.NC}  {rel_path} ({size_str})")
            else:
                # webcrack 失败，尝试 stdout 模式
                wc_single = webcrack_deobfuscate(src_path, dst_path)
                if wc_single:
                    stats["obfuscated"].append((rel_path, size_str, "webcrack-single"))
                    print(f"  [{idx}/{total}] {C.RED}🔒 混淆 → {C.GREEN}webcrack 反混淆（单文件）{C.NC}  {rel_path} ({size_str})")
                else:
                    # 最终 fallback: jsbeautifier
                    try:
                        read_and_beautify(src_path, dst_path)
                    except Exception:
                        shutil.copy2(src_path, dst_path)
                    stats["obfuscated"].append((rel_path, size_str, "beautify-only"))
                    print(f"  [{idx}/{total}] {C.RED}🔒 混淆 → {C.YELLOW}仅美化（webcrack 失败）{C.NC}  {rel_path} ({size_str})")

        elif js_type == JSType.MINIFIED:
            # 打包压缩：大文件用 webcrack 拆包 → 失败则 jsbeautifier
            basename = os.path.basename(src_path)
            wc_ok = False

            if size > 30 * 1024:  # >30KB 尝试 webcrack 拆包
                wc_out = os.path.join(after_dir, basename + ".unpacked")
                wc_ok = webcrack_unpack(src_path, wc_out)

            if wc_ok:
                # 拆包成功，同时保留美化后的 bundle
                try:
                    read_and_beautify(src_path, dst_path)
                except Exception:
                    shutil.copy2(src_path, dst_path)
                stats["minified"].append((rel_path, size_str, "webcrack"))
                print(f"  [{idx}/{total}] {C.YELLOW}📦 打包 → {C.GREEN}webcrack 拆包{C.NC}   {rel_path} ({size_str}) → {basename}.unpacked/")
            else:
                # jsbeautifier 美化
                try:
                    read_and_beautify(src_path, dst_path)
                    stats["minified"].append((rel_path, size_str, "beautify"))
                    print(f"  [{idx}/{total}] {C.YELLOW}📦 打包 → ✨ 已美化{C.NC}    {rel_path} ({size_str})")
                except Exception as e:
                    shutil.copy2(src_path, dst_path)
                    stats["minified"].append((rel_path, size_str, f"failed:{e}"))
                    print(f"  [{idx}/{total}] {C.RED}✗  美化失败{C.NC}        {rel_path} ({size_str})")

    return stats


# ============================================================
# manifest 解析
# ============================================================
def read_manifest(ext_dir: str) -> dict:
    p = os.path.join(ext_dir, "manifest.json")
    if not os.path.exists(p):
        return {}
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_ext_name(manifest: dict, ext_dir: str, ext_id: str) -> str:
    name = manifest.get("name", ext_id)
    if not name.startswith("__MSG_"):
        return name
    key = name[6:-2]
    for lang in ["en", "en_US", "zh_CN", "zh", "ja", "ko"]:
        msg_file = os.path.join(ext_dir, "_locales", lang, "messages.json")
        if os.path.exists(msg_file):
            try:
                with open(msg_file, "r", encoding="utf-8") as f:
                    msgs = json.load(f)
                if key in msgs:
                    return msgs[key].get("message", ext_id)
            except Exception:
                continue
    return ext_id


def print_risk_analysis(manifest: dict, stats: dict):
    """输出权限风险分析"""
    permissions = manifest.get("permissions", [])
    host_permissions = manifest.get("host_permissions", [])
    optional_permissions = manifest.get("optional_permissions", [])
    content_scripts = manifest.get("content_scripts", [])
    csp = manifest.get("content_security_policy", {})
    ext_csp = csp.get("extension_pages", "") if isinstance(csp, dict) else str(csp)

    print(f"\n{C.CYAN}权限声明:{C.NC}")
    print(f"  permissions:          {', '.join(permissions) if permissions else '(无)'}")
    print(f"  host_permissions:     {', '.join(host_permissions) if host_permissions else '(无)'}")
    if optional_permissions:
        print(f"  optional_permissions: {', '.join(optional_permissions)}")

    cs_matches = []
    for cs in content_scripts:
        cs_matches.extend(cs.get("matches", []))
    if cs_matches:
        print(f"  content_scripts.matches: {', '.join(set(cs_matches))}")

    if ext_csp:
        print(f"  CSP: {ext_csp}")

    # 风险提示
    hints = []
    all_hosts = host_permissions + [m for cs in content_scripts for m in cs.get("matches", [])]

    if any(h in ["<all_urls>", "*://*/*", "http://*/*", "https://*/*"] for h in all_hosts):
        hints.append(("🔴", "全站访问权限（host_permissions 或 content_scripts.matches）"))
    if "cookies" in permissions:
        hints.append(("🔴", "cookies 权限 → 可读任意域的 HttpOnly cookie"))
    if "webRequest" in permissions or "webRequestBlocking" in permissions:
        hints.append(("🟠", "webRequest 权限 → 可拦截/修改所有网络请求"))
    if "debugger" in permissions:
        hints.append(("🔴", "debugger 权限 → 可通过 CDP 完全控制页面（绕过 CSP）"))
    if "tabCapture" in permissions or "desktopCapture" in permissions:
        hints.append(("🟠", "屏幕/标签截取权限"))
    if "identity" in permissions:
        hints.append(("🟠", "identity 权限 → 可获取 Google 账户信息"))
    if "unlimitedStorage" in permissions:
        hints.append(("🟡", "unlimitedStorage → 突破 5MB 存储限制"))
    if "unsafe-eval" in ext_csp:
        hints.append(("🔴", "CSP 包含 unsafe-eval → eval() 可用"))
    if "unsafe-inline" in ext_csp:
        hints.append(("🟡", "CSP 包含 unsafe-inline"))
    if manifest.get("externally_connectable"):
        hints.append(("🟠", f"externally_connectable: {json.dumps(manifest['externally_connectable'])}"))
    if stats.get("obfuscated"):
        ob_wc = sum(1 for x in stats["obfuscated"] if len(x) > 2 and "webcrack" in str(x[2]))
        ob_only = len(stats["obfuscated"]) - ob_wc
        if ob_only > 0:
            hints.append(("🔴", f"{ob_only} 个混淆文件反混淆失败（需人工审查）"))
        if ob_wc > 0:
            hints.append(("🟡", f"{ob_wc} 个混淆文件已反混淆（建议复核）"))

    if hints:
        print(f"\n{C.RED}⚡ 风险提示:{C.NC}")
        for icon, msg in hints:
            print(f"  {icon}  {msg}")
    else:
        print(f"\n{C.GREEN}  ✅ 未发现明显高危权限配置{C.NC}")


# ============================================================
# 主流程
# ============================================================
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    arg = sys.argv[1].strip()
    local_mode = False

    # 判断输入类型
    if os.path.isdir(arg):
        # 本地目录模式
        local_mode = True
        src_dir = os.path.abspath(arg)
        # 尝试从路径中提取 ext_id
        parts = Path(src_dir).parts
        ext_id = None
        for p in parts:
            if re.match(r"^[a-z]{32}$", p):
                ext_id = p
                break
        if not ext_id:
            ext_id = Path(src_dir).name
            if not re.match(r"^[a-zA-Z0-9_-]+$", ext_id):
                ext_id = "local_ext"
        print(f"\n{C.CYAN}[本地模式] 从目录加载: {src_dir}{C.NC}")
    else:
        # Chrome Web Store 下载模式
        ext_id = arg
        url_match = re.search(r"/detail/[^/]+/([a-z]{32})", ext_id)
        if url_match:
            ext_id = url_match.group(1)

        if not re.match(r"^[a-z]{32}$", ext_id):
            print(f"{C.YELLOW}警告: 插件 ID 格式异常: {ext_id}{C.NC}")

    EXT_BASE.mkdir(parents=True, exist_ok=True)

    if local_mode:
        tmp_dir = src_dir
    else:
        tmp_crx = tempfile.mktemp(suffix=".crx")
        tmp_dir = tempfile.mkdtemp()

    try:
        if not local_mode:
            # ── 下载 ──
            print(f"\n{C.CYAN}[1/4] 下载插件 {ext_id}...{C.NC}")
            size = download_crx(ext_id, tmp_crx)
            print(f"  下载完成 ({fmt_size(size)})")

            # ── 解压 ──
            print(f"{C.CYAN}[2/4] 解压插件...{C.NC}")
            extract_crx(tmp_crx, tmp_dir)
            print(f"  解压完成")

        # ── 读取信息 ──
        step = "1/2" if local_mode else "3/4"
        print(f"{C.CYAN}[{step}] 读取插件信息...{C.NC}")
        manifest = read_manifest(tmp_dir)
        ext_name = resolve_ext_name(manifest, tmp_dir, ext_id)
        ext_version = manifest.get("version", "unknown")
        manifest_version = manifest.get("manifest_version", "?")

        print(f"  名称:     {C.GREEN}{ext_name}{C.NC}")
        print(f"  版本:     {C.GREEN}{ext_version}{C.NC}")
        print(f"  Manifest: {C.GREEN}V{manifest_version}{C.NC}")

        # ── 保存原始文件（非本地模式才需要） ──
        if not local_mode:
            orig_dir = EXT_BASE / ext_id
            if orig_dir.exists():
                from datetime import datetime
                backup = EXT_BASE / f"{ext_id}_bak_{datetime.now().strftime('%m%d%H%M%S')}"
                print(f"  {C.YELLOW}已存在，备份到 {backup.name}{C.NC}")
                shutil.move(str(orig_dir), str(backup))
            shutil.copytree(tmp_dir, str(orig_dir))
            print(f"  原始文件 → {orig_dir}")
        else:
            orig_dir = Path(tmp_dir)

        # ── 分析 & 处理 ──
        step = "2/2" if local_mode else "4/4"
        print(f"\n{C.CYAN}[{step}] 分析 & 处理 JS 文件...{C.NC}")

        after_dir = EXT_BASE / f"{ext_id}_after"
        if after_dir.exists():
            shutil.rmtree(str(after_dir))
        after_dir.mkdir(parents=True)

        stats = process_js_files(str(orig_dir), str(after_dir))

        # ── 汇总报告 ──
        js_count = sum(1 for _ in orig_dir.rglob("*.js"))
        total_size = sum(f.stat().st_size for f in orig_dir.rglob("*") if f.is_file())
        js_size = sum(f.stat().st_size for f in orig_dir.rglob("*.js"))
        after_size = sum(f.stat().st_size for f in after_dir.rglob("*") if f.is_file())

        print(f"\n{C.GREEN}{'=' * 60}{C.NC}")
        print(f"{C.BOLD}  {ext_name} v{ext_version}  (Manifest V{manifest_version}){C.NC}")
        print(f"{C.GREEN}{'=' * 60}{C.NC}")

        print(f"\n{C.CYAN}文件统计:{C.NC}")
        print(f"  JS 文件:    {js_count} 个 ({fmt_size(js_size)})")
        print(f"  总大小:     {fmt_size(total_size)} (原始) → {fmt_size(after_size)} (处理后，不含资源)")
        print(f"  资源跳过:   {stats['skipped_resource']} 个文件")

        print(f"\n{C.CYAN}处理结果:{C.NC}")
        print(f"  📄 原始源码:      {len(stats['source'])} 个（无需处理）")
        src_wc = sum(1 for x in stats["minified"] if len(x) > 2 and x[2] == "webcrack")
        src_bf = sum(1 for x in stats["minified"] if len(x) > 2 and x[2] == "beautify")
        print(f"  📦 打包压缩:      {len(stats['minified'])} 个（webcrack拆包 {src_wc}, 美化 {src_bf}）")
        ob_wc = sum(1 for x in stats["obfuscated"] if len(x) > 2 and "webcrack" in str(x[2]))
        ob_bf = sum(1 for x in stats["obfuscated"] if len(x) > 2 and x[2] == "beautify-only")
        print(f"  🔒 混淆代码:      {len(stats['obfuscated'])} 个（webcrack反混淆 {ob_wc}, 仅美化 {ob_bf}）")
        print(f"  🔄 Source Map:    {len(stats['restored'])} 个")
        print(f"  ·  跳过（太小）:  {len(stats['tiny'])} 个")

        # 权限风险分析
        print_risk_analysis(manifest, stats)

        # 输出路径
        print(f"\n{C.CYAN}输出路径:{C.NC}")
        if not local_mode:
            print(f"  原始文件:   {orig_dir}")
        print(f"  处理后文件: {after_dir}")

        # 下一步提示
        print(f"\n{C.CYAN}下一步:{C.NC}")
        print(f"  查看 manifest:  cat \"{after_dir}/manifest.json\" | python3 -m json.tool")
        print(f"  浏览处理后代码: ls \"{after_dir}/\"")
        if stats["restored"]:
            print(f"  查看还原源码:   ls \"{after_dir}\"/*.restored/")
        if src_wc > 0:
            print(f"  查看拆包结果:   ls \"{after_dir}\"/*.unpacked/")
        if ob_wc > 0:
            print(f"  查看反混淆:     ls \"{after_dir}\"/*.deobfuscated/")
        print()

    finally:
        if not local_mode:
            if os.path.exists(tmp_crx):
                os.remove(tmp_crx)
            if os.path.exists(tmp_dir):
                shutil.rmtree(tmp_dir)


if __name__ == "__main__":
    main()