#!/usr/bin/env python3
import os
import re
import subprocess
import argparse
from pathlib import Path
from typing import List, Dict, Tuple, Optional


class LogrotateScanner:
    def __init__(self, extra_dirs: List[str] = None):
        self.default_dirs = ["/etc/logrotate.d"]
        self.extra_dirs = extra_dirs or []
        self.all_dirs = self.default_dirs + self.extra_dirs
        self.results = []

    def scan(self) -> List[Dict]:
        """扫描所有配置目录并生成报告"""
        config_files = self._find_all_config_files()
        
        for config_file in config_files:
            try:
                result = self._analyze_config_file(config_file)
                self.results.append(result)
            except Exception as e:
                self.results.append({
                    "file": config_file,
                    "status": "ERROR",
                    "error": f"分析配置文件时出错: {str(e)}"
                })
        
        return self.results

    def _is_likely_logrotate_config(self, filename: str) -> bool:
        """
        判断文件是否可能是logrotate配置文件
        返回True表示应该处理，False表示应该跳过
        """
        # 跳过隐藏文件
        if filename.startswith("."):
            return False
        
        # 跳过备份文件
        if filename.endswith("~") or filename.endswith(".rpmnew") or filename.endswith(".rpmsave"):
            return False
        
        # 获取文件扩展名（包含点）
        ext = Path(filename).suffix.lower()
        
        # 明确跳过的脚本文件扩展名
        skip_extensions = {
            ".py", ".pyc", ".pyo", ".pyd",  # Python
            ".sh", ".bash", ".zsh", ".ksh", ".csh", ".fish",  # Shell
            ".pl", ".pm",  # Perl
            ".rb",  # Ruby
            ".php",  # PHP
            ".js", ".ts",  # JavaScript/TypeScript
            ".jar", ".class",  # Java
            ".exe", ".bat", ".cmd", ".com",  # Windows可执行
            ".bin", ".elf",  # 二进制
            ".so", ".dll", ".dylib",  # 库文件
            ".a", ".la", ".o",  # 编译文件
            ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",  # 压缩包
            ".log", ".txt", ".md", ".rst",  # 文档/日志
            ".html", ".htm", ".css", ".xml", ".json",  # Web/数据
            ".conf.d",  # 不是配置文件本身
        }
        
        # 如果有明确需要跳过的扩展名
        if ext in skip_extensions:
            return False
        
        # 允许的情况：
        # 1. 没有扩展名（如 /etc/logrotate.d/rsyslog）
        # 2. .conf 扩展名
        # 3. .logrotate 扩展名（有些系统用这个）
        
        allowed_extensions = {".conf", ".logrotate", ""}
        
        if ext in allowed_extensions:
            return True
        
        # 对于其他扩展名，默认跳过
        # 但允许没有扩展名的文件（因为logrotate配置通常没有扩展名）
        return ext == ""

    def _find_all_config_files(self) -> List[str]:
        """查找所有logrotate配置文件"""
        config_files = []
        skipped_files = []
        
        for directory in self.all_dirs:
            dir_path = Path(directory)
            if not dir_path.exists():
                continue
            if not dir_path.is_dir():
                continue
            
            for root, dirs, files in os.walk(dir_path):
                for file in files:
                    # 判断是否是logrotate配置文件
                    if self._is_likely_logrotate_config(file):
                        config_files.append(os.path.join(root, file))
                    else:
                        skipped_files.append(os.path.join(root, file))
        
        # 记录跳过的文件数量（用于调试）
        if skipped_files:
            pass  # 可以在这里添加日志
        
        return config_files

    def _analyze_config_file(self, config_file: str) -> Dict:
        """分析单个配置文件"""
        result = {
            "file": config_file,
            "status": "OK",
            "rules": [],
            "warnings": [],
            "errors": [],
            "syntax_check": None
        }
        
        # 1. 先进行语法检查
        syntax_result = self._check_syntax(config_file)
        result["syntax_check"] = syntax_result
        
        if syntax_result["has_error"]:
            result["status"] = "ERROR"
            result["errors"].extend(syntax_result["errors"])
        
        # 2. 解析配置文件内容
        try:
            with open(config_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except Exception as e:
            result["status"] = "ERROR"
            result["errors"].append(f"无法读取配置文件: {str(e)}")
            return result
        
        # 3. 解析logrotate规则
        rules = self._parse_logrotate_rules(content)
        
        for rule in rules:
            rule_analysis = self._analyze_single_rule(rule, config_file)
            result["rules"].append(rule_analysis)
            
            if rule_analysis["status"] == "ERROR":
                result["status"] = "ERROR"
                result["errors"].extend(rule_analysis["errors"])
            elif rule_analysis["status"] == "WARNING":
                if result["status"] == "OK":
                    result["status"] = "WARNING"
                result["warnings"].extend(rule_analysis["warnings"])
        
        return result

    def _check_syntax(self, config_file: str) -> Dict:
        """使用logrotate -d检查语法"""
        result = {
            "has_error": False,
            "errors": [],
            "warnings": [],
            "output": ""
        }
        
        try:
            # 使用logrotate -d进行语法检查（不实际执行轮转）
            cmd = ["logrotate", "-d", config_file]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            stdout, stderr = proc.communicate(timeout=30)
            
            result["output"] = stdout + "\n" + stderr
            
            # 定义应该忽略的模式（不是配置本身的语法错误）
            ignore_patterns = [
                # 状态文件权限问题（不是配置语法错误）
                r"error opening state file.*Permission denied",
                r"error opening state file.*assuming empty state",
                # debug模式提示（只是提示信息，不是错误）
                r"warning:.*logrotate in debug mode does nothing",
                r"logrotate in debug mode does nothing",
            ]
            
            # 定义真正的语法错误模式
            real_error_patterns = [
                r"unknown option",
                r"syntax error",
                r"unexpected",
                r"keyword.*not properly separated",
                r"missing.*before",
                r"found.*where.*expected",
                r"mismatched",
                r"unterminated",
                r"invalid.*option",
                r"option.*requires.*argument",
                r"too many arguments",
            ]
            
            # 定义需要检查的配置相关警告
            config_warning_patterns = [
                r"stat of.*failed:.*No such file or directory",  # 路径不存在（配置问题）
                r"does not exist",  # 文件不存在（配置问题）
            ]
            
            # 1. 处理真正的语法错误
            for pattern in real_error_patterns:
                matches = re.finditer(pattern + r".*$", result["output"], re.MULTILINE | re.IGNORECASE)
                for match in matches:
                    error_msg = match.group(0).strip()
                    # 检查是否是应该忽略的错误
                    should_ignore = False
                    for ignore_pat in ignore_patterns:
                        if re.search(ignore_pat, error_msg, re.IGNORECASE):
                            should_ignore = True
                            break
                    if not should_ignore:
                        result["errors"].append(error_msg)
                        result["has_error"] = True
            
            # 2. 处理配置相关的警告（如路径不存在）
            for pattern in config_warning_patterns:
                matches = re.finditer(pattern + r".*$", result["output"], re.MULTILINE | re.IGNORECASE)
                for match in matches:
                    warning_msg = match.group(0).strip()
                    # 检查是否是应该忽略的信息
                    should_ignore = False
                    for ignore_pat in ignore_patterns:
                        if re.search(ignore_pat, warning_msg, re.IGNORECASE):
                            should_ignore = True
                            break
                    if not should_ignore:
                        # 路径不存在等配置问题应该作为错误
                        result["errors"].append(warning_msg)
                        result["has_error"] = True
            
            # 3. 提取所有"error:"和"warning:"开头的行，但过滤掉应该忽略的
            for line in result["output"].split("\n"):
                line = line.strip()
                if not line:
                    continue
                
                # 检查是否应该忽略
                should_ignore = False
                for ignore_pat in ignore_patterns:
                    if re.search(ignore_pat, line, re.IGNORECASE):
                        should_ignore = True
                        break
                if should_ignore:
                    continue
                
                # 检查是否已经被上面的模式捕获（避免重复）
                already_added = False
                for existing_error in result["errors"]:
                    if line in existing_error or existing_error in line:
                        already_added = True
                        break
                if already_added:
                    continue
                
                # 检查是否是真正的错误行
                is_error_line = False
                lower_line = line.lower()
                
                # 错误行
                if lower_line.startswith("error:"):
                    # 再次检查是否是应该忽略的特定错误
                    is_error_line = True
                
                # 警告行（但可能是配置相关的）
                elif lower_line.startswith("warning:"):
                    # 只有配置相关的警告才保留
                    # 检查是否包含配置相关的关键词
                    config_keywords = ["exist", "stat", "file", "path", "directory"]
                    for kw in config_keywords:
                        if kw in lower_line:
                            is_error_line = True
                            break
                
                if is_error_line:
                    result["errors"].append(line)
                    result["has_error"] = True
            
            # 去重
            result["errors"] = list(dict.fromkeys(result["errors"]))
            
        except subprocess.TimeoutExpired:
            result["has_error"] = True
            result["errors"].append("logrotate检查超时")
        except Exception as e:
            result["has_error"] = True
            result["errors"].append(f"执行logrotate检查时出错: {str(e)}")
        
        return result

    def _parse_logrotate_rules(self, content: str) -> List[Dict]:
        """解析logrotate配置文件内容，提取各个规则块"""
        rules = []
        
        # 去除注释和空行
        lines = []
        for line in content.split("\n"):
            # 去除行尾注释
            line = re.sub(r"\s*#.*$", "", line)
            # 处理续行符
            if line.endswith("\\"):
                line = line[:-1]
                if lines:
                    lines[-1] = lines[-1] + line
                else:
                    lines.append(line)
            else:
                lines.append(line)
        
        content_clean = "\n".join(lines)
        
        # 简单的解析器：查找规则块
        # 规则以路径模式开始，后面跟着{...}
        # 这是一个简化的解析，可能无法处理所有复杂情况
        
        # 提取include语句
        include_pattern = r"^\s*include\s+(\S+)"
        for match in re.finditer(include_pattern, content_clean, re.MULTILINE):
            rules.append({
                "type": "include",
                "path": match.group(1),
                "raw": match.group(0)
            })
        
        # 提取logrotate规则块
        # 规则格式：
        # /path/to/logs {
        #     option1
        #     option2 value
        # }
        
        # 先找到所有潜在的规则块
        # 使用更简单的方法：按{}块分割
        
        # 简化的状态机解析
        brace_depth = 0
        rule_start = -1
        current_pattern = ""
        
        lines_clean = content_clean.split("\n")
        
        for i, line in enumerate(lines_clean):
            line_stripped = line.strip()
            
            if brace_depth == 0:
                # 可能是规则的开始
                # 检查是否包含路径模式（不是选项）
                if line_stripped and not line_stripped.startswith("include") and "{" in line:
                    # 可能是单行开始： /path {
                    parts = line.split("{")
                    pattern = parts[0].strip()
                    if pattern:
                        current_pattern = pattern
                        brace_depth += line.count("{")
                        brace_depth -= line.count("}")
                        rule_start = i
                elif line_stripped and not line_stripped.startswith("include"):
                    # 可能是多行开始：先路径，后{在下一行
                    current_pattern = line_stripped
            else:
                brace_depth += line.count("{")
                brace_depth -= line.count("}")
                
                if brace_depth == 0:
                    # 规则块结束
                    rule_lines = lines_clean[rule_start:i+1]
                    rule_content = "\n".join(rule_lines)
                    
                    rules.append({
                        "type": "logrotate",
                        "pattern": current_pattern,
                        "content": rule_content,
                        "line_start": rule_start + 1
                    })
                    
                    current_pattern = ""
                    rule_start = -1
        
        return rules

    def _analyze_single_rule(self, rule: Dict, config_file: str) -> Dict:
        """分析单个logrotate规则"""
        result = {
            "pattern": rule.get("pattern", ""),
            "type": rule.get("type", ""),
            "status": "OK",
            "warnings": [],
            "errors": [],
            "files_to_rotate": [],
            "nonexistent_paths": [],
            "permission_issues": []
        }
        
        if rule["type"] == "include":
            include_path = rule.get("path", "")
            result["pattern"] = include_path
            
            # 检查include路径是否存在
            if not os.path.exists(include_path):
                result["status"] = "ERROR"
                result["errors"].append(f"Include路径不存在: {include_path}")
                result["nonexistent_paths"].append(include_path)
            
            return result
        
        if rule["type"] == "logrotate":
            pattern = rule.get("pattern", "")
            if not pattern:
                result["status"] = "WARNING"
                result["warnings"].append("空的日志路径模式")
                return result
            
            # 解析路径模式，支持空格分隔的多个模式
            # 注意：logrotate支持带引号的路径包含空格
            patterns = self._parse_path_patterns(pattern)
            
            for pat in patterns:
                # 检查路径是否存在或匹配文件
                matching_files = self._expand_glob_pattern(pat)
                
                if not matching_files:
                    # 没有匹配的文件
                    # 检查是否是不存在的路径
                    if self._is_literal_path(pat):
                        result["status"] = "ERROR"
                        result["errors"].append(f"日志路径不存在: {pat}")
                        result["nonexistent_paths"].append(pat)
                    else:
                        # 可能是glob模式，但没有匹配
                        result["status"] = "WARNING"
                        result["warnings"].append(f"路径模式没有匹配的文件: {pat}")
                else:
                    # 检查每个匹配文件的权限
                    for log_file in matching_files:
                        result["files_to_rotate"].append(log_file)
                        permission_check = self._check_file_permissions(log_file)
                        if permission_check:
                            result["status"] = "ERROR"
                            result["errors"].extend(permission_check)
                            result["permission_issues"].append(log_file)
        
        return result

    def _parse_path_patterns(self, pattern_str: str) -> List[str]:
        """解析路径模式，支持引号和空格分隔"""
        patterns = []
        
        # 使用状态机处理带引号的路径
        in_quote = False
        quote_char = None
        current = ""
        
        for char in pattern_str:
            if in_quote:
                if char == quote_char:
                    in_quote = False
                    quote_char = None
                    if current:
                        patterns.append(current)
                        current = ""
                else:
                    current += char
            else:
                if char in ('"', "'"):
                    in_quote = True
                    quote_char = char
                elif char.isspace():
                    if current:
                        patterns.append(current)
                        current = ""
                else:
                    current += char
        
        if current:
            patterns.append(current)
        
        return patterns

    def _expand_glob_pattern(self, pattern: str) -> List[str]:
        """展开glob模式，返回匹配的文件列表"""
        import glob
        
        matching_files = []
        
        # 检查是否是直接路径（没有通配符）
        if not self._has_glob_chars(pattern):
            if os.path.exists(pattern):
                if os.path.isfile(pattern):
                    matching_files.append(pattern)
                elif os.path.isdir(pattern):
                    # logrotate不会轮转目录本身，但可能包含文件
                    pass
        else:
            # 使用glob展开
            try:
                matches = glob.glob(pattern, recursive=False)
                for match in matches:
                    if os.path.isfile(match):
                        matching_files.append(match)
            except Exception:
                pass
        
        return matching_files

    def _has_glob_chars(self, pattern: str) -> bool:
        """检查路径是否包含glob通配符"""
        return '*' in pattern or '?' in pattern or '[' in pattern

    def _is_literal_path(self, pattern: str) -> bool:
        """检查是否是字面路径（不包含通配符）"""
        return not self._has_glob_chars(pattern)

    def _check_file_permissions(self, file_path: str) -> List[str]:
        """检查文件权限问题"""
        issues = []
        
        try:
            # 检查文件是否存在
            if not os.path.exists(file_path):
                issues.append(f"文件不存在: {file_path}")
                return issues
            
            # 获取文件状态
            stat_info = os.stat(file_path)
            uid = os.getuid()
            gid = os.getgid()
            euid = os.geteuid()
            egid = os.getegid()
            
            # 获取当前用户的补充组
            import getpass
            import grp
            username = getpass.getuser()
            user_groups = []
            try:
                user_groups = [g.gr_gid for g in grp.getgrall() if username in g.gr_mem]
            except Exception:
                pass
            
            # 检查是否有读取权限
            can_read = False
            can_write = False
            
            # root用户权限特殊处理
            if euid == 0:
                can_read = True
                can_write = True
            else:
                # 检查所有者权限
                if stat_info.st_uid == euid:
                    can_read = bool(stat_info.st_mode & 0o400)
                    can_write = bool(stat_info.st_mode & 0o200)
                # 检查组权限
                elif stat_info.st_gid in (egid, gid) or stat_info.st_gid in user_groups:
                    can_read = bool(stat_info.st_mode & 0o040)
                    can_write = bool(stat_info.st_mode & 0o020)
                # 检查其他用户权限
                else:
                    can_read = bool(stat_info.st_mode & 0o004)
                    can_write = bool(stat_info.st_mode & 0o002)
            
            # logrotate需要：
            # 1. 读取日志文件内容（检查是否需要轮转）
            # 2. 写入/重命名日志文件（执行轮转）
            # 3. 对日志所在目录有写入权限（创建新文件、重命名等）
            
            if not can_read:
                issues.append(f"权限不足 - 无法读取文件: {file_path} (当前用户euid={euid}, 文件uid={stat_info.st_uid}, gid={stat_info.st_gid}, mode=0o{oct(stat_info.st_mode)[-3:]})")
            
            if not can_write:
                issues.append(f"权限不足 - 无法写入/修改文件: {file_path} (当前用户euid={euid}, 文件uid={stat_info.st_uid}, gid={stat_info.st_gid}, mode=0o{oct(stat_info.st_mode)[-3:]})")
            
            # 检查父目录权限
            parent_dir = os.path.dirname(file_path)
            if parent_dir:
                try:
                    dir_stat = os.stat(parent_dir)
                    dir_can_write = False
                    
                    if euid == 0:
                        dir_can_write = True
                    else:
                        if dir_stat.st_uid == euid:
                            dir_can_write = bool(dir_stat.st_mode & 0o200)
                        elif dir_stat.st_gid in (egid, gid) or dir_stat.st_gid in user_groups:
                            dir_can_write = bool(dir_stat.st_mode & 0o020)
                        else:
                            dir_can_write = bool(dir_stat.st_mode & 0o002)
                    
                    if not dir_can_write:
                        issues.append(f"权限不足 - 父目录无法写入: {parent_dir} (用于创建轮转后的日志文件)")
                except Exception as e:
                    issues.append(f"无法检查父目录权限: {parent_dir} - {str(e)}")
        
        except Exception as e:
            issues.append(f"检查权限时出错: {file_path} - {str(e)}")
        
        return issues

    def generate_report(self, output_format: str = "text") -> str:
        """生成报告"""
        if output_format == "json":
            import json
            return json.dumps(self.results, indent=2, ensure_ascii=False)
        else:
            return self._generate_text_report()

    def _generate_text_report(self) -> str:
        """生成文本格式报告"""
        report_lines = []
        report_lines.append("=" * 80)
        report_lines.append("LOGROTATE 配置扫描报告")
        report_lines.append("=" * 80)
        report_lines.append(f"扫描目录: {', '.join(self.all_dirs)}")
        report_lines.append(f"扫描时间: {__import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append("")
        
        total_files = len(self.results)
        error_files = sum(1 for r in self.results if r["status"] == "ERROR")
        warning_files = sum(1 for r in self.results if r["status"] == "WARNING")
        
        report_lines.append(f"总计扫描配置文件: {total_files} 个")
        report_lines.append(f"  - 有错误: {error_files} 个")
        report_lines.append(f"  - 有警告: {warning_files} 个")
        report_lines.append("")
        
        for i, result in enumerate(self.results, 1):
            report_lines.append("-" * 80)
            report_lines.append(f"[{i}] 配置文件: {result['file']}")
            report_lines.append(f"    状态: {result['status']}")
            
            if result.get("errors"):
                report_lines.append(f"    错误:")
                for error in result["errors"]:
                    report_lines.append(f"      ✗ {error}")
            
            if result.get("warnings"):
                report_lines.append(f"    警告:")
                for warning in result["warnings"]:
                    report_lines.append(f"      ! {warning}")
            
            rules = result.get("rules", [])
            if rules:
                report_lines.append(f"    规则分析 ({len(rules)} 个规则):")
                for j, rule in enumerate(rules, 1):
                    report_lines.append(f"      [{j}] 模式: {rule.get('pattern', 'N/A')}")
                    report_lines.append(f"          状态: {rule['status']}")
                    
                    files = rule.get("files_to_rotate", [])
                    if files:
                        report_lines.append(f"          将轮转的文件 ({len(files)} 个):")
                        for f in files[:10]:  # 只显示前10个
                            report_lines.append(f"            ✓ {f}")
                        if len(files) > 10:
                            report_lines.append(f"            ... 还有 {len(files) - 10} 个文件")
                    
                    nonexistent = rule.get("nonexistent_paths", [])
                    if nonexistent:
                        report_lines.append(f"          不存在的路径:")
                        for p in nonexistent:
                            report_lines.append(f"            ✗ {p}")
                    
                    permissions = rule.get("permission_issues", [])
                    if permissions:
                        report_lines.append(f"          权限问题文件:")
                        for f in permissions:
                            report_lines.append(f"            ⚠ {f}")
                    
                    if rule.get("errors"):
                        report_lines.append(f"          错误:")
                        for err in rule["errors"]:
                            report_lines.append(f"            ✗ {err}")
                    
                    if rule.get("warnings"):
                        report_lines.append(f"          警告:")
                        for warn in rule["warnings"]:
                            report_lines.append(f"            ! {warn}")
        
        report_lines.append("")
        report_lines.append("=" * 80)
        report_lines.append("报告结束")
        report_lines.append("=" * 80)
        
        return "\n".join(report_lines)


def main():
    parser = argparse.ArgumentParser(
        description="Logrotate配置自动扫描器 - 检查语法错误、权限问题和路径存在性",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 扫描默认目录 /etc/logrotate.d
  python logrotate_scanner.py
  
  # 扫描额外的目录
  python logrotate_scanner.py -d /opt/myapp/logrotate.d/
  
  # 输出JSON格式报告
  python logrotate_scanner.py -f json
  
  # 自定义输出文件
  python logrotate_scanner.py -o report.txt
        """
    )
    
    parser.add_argument(
        "-d", "--dirs",
        nargs="+",
        default=[],
        help="额外的扫描目录（默认: /etc/logrotate.d）"
    )
    
    parser.add_argument(
        "-f", "--format",
        choices=["text", "json"],
        default="text",
        help="输出格式 (text 或 json，默认: text)"
    )
    
    parser.add_argument(
        "-o", "--output",
        help="输出文件路径（默认: 标准输出）"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="详细输出模式"
    )
    
    args = parser.parse_args()
    
    # 创建扫描器
    scanner = LogrotateScanner(extra_dirs=args.dirs)
    
    # 执行扫描
    if args.verbose:
        print(f"正在扫描目录: {', '.join(scanner.all_dirs)}")
        print("请稍候...")
        print()
    
    scanner.scan()
    
    # 生成报告
    report = scanner.generate_report(output_format=args.format)
    
    # 输出报告
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"报告已保存到: {args.output}")
    else:
        print(report)
    
    # 设置退出码
    has_errors = any(r["status"] == "ERROR" for r in scanner.results)
    exit(1 if has_errors else 0)


if __name__ == "__main__":
    main()
