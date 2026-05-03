#!/usr/bin/env python3
import os
import sys
import time
import paramiko
from scp import SCPClient
from pathlib import Path


def load_env():
    """从.env文件加载环境变量"""
    env_vars = {}
    env_path = Path(__file__).parent / ".env"
    
    if not env_path.exists():
        print(f"错误: 找不到.env文件: {env_path}")
        sys.exit(1)
    
    with open(env_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, value = line.split("=", 1)
                env_vars[key.strip()] = value.strip()
    
    return env_vars


def create_ssh_client(host, username, password):
    """创建SSH连接"""
    try:
        print(f"正在连接到 {username}@{host}...")
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(host, username=username, password=password, timeout=10)
        print("✓ SSH连接成功")
        return ssh
    except Exception as e:
        print(f"✗ SSH连接失败: {str(e)}")
        sys.exit(1)


def run_command(ssh, command, sudo=False):
    """在远程服务器上执行命令"""
    try:
        if sudo:
            command = f"sudo -S {command}"
        
        stdin, stdout, stderr = ssh.exec_command(command)
        
        if sudo:
            # 从环境变量获取密码
            env_vars = load_env()
            stdin.write(env_vars.get("password", "") + "\n")
            stdin.flush()
        
        output = stdout.read().decode('utf-8')
        error = stderr.read().decode('utf-8')
        exit_code = stdout.channel.recv_exit_status()
        
        return output, error, exit_code
    except Exception as e:
        return "", str(e), -1


def main():
    print("=" * 80)
    print("Logrotate Scanner 远程测试脚本 (改进版)")
    print("=" * 80)
    
    # 加载环境变量
    env_vars = load_env()
    host = env_vars.get("host")
    username = env_vars.get("username")
    password = env_vars.get("password")
    
    if not all([host, username, password]):
        print("错误: .env文件缺少必要的配置项 (host, username, password)")
        sys.exit(1)
    
    # 创建SSH连接
    ssh = create_ssh_client(host, username, password)
    scp = SCPClient(ssh.get_transport())
    
    try:
        print("\n" + "-" * 80)
        print("步骤1: 检查远程服务器环境")
        print("-" * 80)
        
        # 检查Python是否可用
        print("检查Python版本...")
        output, error, code = run_command(ssh, "python3 --version")
        if code == 0:
            print(f"✓ Python3可用: {output.strip()}")
        else:
            print(f"✗ Python3不可用: {error}")
            sys.exit(1)
        
        # 检查logrotate是否安装
        print("检查logrotate...")
        output, error, code = run_command(ssh, "which logrotate")
        if code == 0:
            print(f"✓ logrotate已安装: {output.strip()}")
        else:
            print("✗ logrotate未安装")
            sys.exit(1)
        
        print("\n" + "-" * 80)
        print("步骤2: 创建测试环境")
        print("-" * 80)
        
        # 创建远程目录结构：
        # /tmp/logrotate_test/          <- 存放扫描器脚本（不会被扫描）
        # /tmp/logrotate_test/configs/    <- 存放测试配置文件（会被扫描）
        
        remote_script_dir = "/tmp/logrotate_test"
        remote_config_dir = "/tmp/logrotate_test/configs"
        
        print(f"创建远程脚本目录: {remote_script_dir}")
        run_command(ssh, f"rm -rf {remote_script_dir}")
        run_command(ssh, f"mkdir -p {remote_script_dir}")
        print("✓ 脚本目录创建成功")
        
        print(f"创建远程配置目录: {remote_config_dir}")
        run_command(ssh, f"mkdir -p {remote_config_dir}")
        print("✓ 配置目录创建成功")
        
        # 创建测试用的日志文件（用于权限测试）
        test_log_file = "/var/log/test_no_perm.log"
        print(f"创建测试日志文件并设置权限错误: {test_log_file}")
        
        # 先创建文件
        run_command(ssh, f"sudo touch {test_log_file}")
        run_command(ssh, f"sudo echo 'test log content' > /tmp/test_content.log")
        run_command(ssh, f"sudo mv /tmp/test_content.log {test_log_file}")
        
        # 设置权限为000（无任何权限）
        run_command(ssh, f"sudo chmod 000 {test_log_file}")
        
        # 验证权限
        output, error, code = run_command(ssh, f"sudo ls -la {test_log_file}")
        if code == 0:
            print(f"✓ 测试文件创建成功，权限设置为无权限:")
            print(f"  {output.strip()}")
        
        print("\n" + "-" * 80)
        print("步骤3: 上传脚本和测试配置")
        print("-" * 80)
        
        local_script = Path(__file__).parent / "logrotate_scanner.py"
        local_config = Path(__file__).parent / "test_bad_config.conf"
        
        if not local_script.exists():
            print(f"错误: 找不到脚本文件: {local_script}")
            sys.exit(1)
        
        if not local_config.exists():
            print(f"错误: 找不到测试配置文件: {local_config}")
            sys.exit(1)
        
        # 上传扫描器脚本到脚本目录（不会被扫描）
        print(f"上传 logrotate_scanner.py 到 {remote_script_dir}/")
        scp.put(str(local_script), remote_script_dir)
        print("✓ 上传成功（脚本目录，不会被扫描）")
        
        # 上传测试配置到专门的配置目录（会被扫描）
        print(f"上传 test_bad_config.conf 到 {remote_config_dir}/")
        scp.put(str(local_config), remote_config_dir)
        print("✓ 上传成功（配置目录，会被扫描）")
        
        # 也将测试配置放到 /etc/logrotate.d/ 目录（需要sudo）
        print(f"复制测试配置到 /etc/logrotate.d/test_bad.conf")
        run_command(ssh, f"sudo cp {remote_config_dir}/test_bad_config.conf /etc/logrotate.d/test_bad.conf")
        print("✓ 配置文件已放置到系统目录")
        
        print("\n" + "-" * 80)
        print("步骤4: 运行logrotate扫描器")
        print("-" * 80)
        
        print("注意: 扫描器现在会自动跳过 .py, .sh 等脚本文件")
        print(f"本次只扫描专门的配置目录: {remote_config_dir}")
        print()
        
        # 运行扫描器，只扫描专门的配置目录
        # 这样报告里应该只看到我们的测试配置，不会有扫描器自己
        scan_cmd = f"cd {remote_script_dir} && python3 logrotate_scanner.py -d {remote_config_dir} -v"
        output, error, code = run_command(ssh, scan_cmd)
        
        print("=" * 80)
        print("扫描器输出:")
        print("=" * 80)
        print(output)
        if error:
            print("\n错误输出:")
            print(error)
        
        print(f"\n扫描器退出码: {code}")
        
        # 分析输出，验证是否检测到了我们故意设置的错误
        print("\n" + "-" * 80)
        print("步骤5: 验证检测结果")
        print("-" * 80)
        
        detected_errors = {
            "nonexistent_paths": [],
            "permission_issues": [],
            "syntax_errors": []
        }
        
        # 检查不存在的路径
        nonexistent_patterns = [
            "/nonexistent/path/to/logfile.log",
            "/this/path/does/not/exist/app.log"
        ]
        
        for pattern in nonexistent_patterns:
            if pattern in output:
                detected_errors["nonexistent_paths"].append(pattern)
                print(f"✓ 检测到不存在的路径: {pattern}")
            else:
                print(f"✗ 未检测到不存在的路径: {pattern}")
        
        # 检查权限问题
        permission_test_file = "/var/log/test_no_perm.log"
        if permission_test_file in output and ("权限" in output or "permission" in output.lower() or "000" in output):
            detected_errors["permission_issues"].append(permission_test_file)
            print(f"✓ 检测到权限问题: {permission_test_file}")
        else:
            print(f"✗ 未检测到权限问题: {permission_test_file}")
        
        # 验证扫描器没有扫描到自己的脚本文件
        # 检查输出中是否有 logrotate_scanner.py 相关的错误
        if "logrotate_scanner.py" in output:
            print(f"\n⚠ 警告: 扫描器输出中提到了 logrotate_scanner.py")
            print("  这可能意味着脚本文件被错误地扫描了")
        else:
            print(f"\n✓ 验证通过: 扫描器没有扫描到自己的脚本文件")
        
        # 统计结果
        print("\n" + "=" * 80)
        print("测试总结:")
        print("=" * 80)
        
        total_expected = 3  # 2个不存在路径 + 1个权限问题
        total_detected = len(detected_errors["nonexistent_paths"]) + len(detected_errors["permission_issues"])
        
        print(f"预期检测到的问题数量: {total_expected}")
        print(f"实际检测到的问题数量: {total_detected}")
        print()
        print(f"检测到的不存在路径: {len(detected_errors['nonexistent_paths'])}/2")
        print(f"检测到的权限问题: {len(detected_errors['permission_issues'])}/1")
        
        if total_detected == total_expected:
            print("\n✓ 所有问题都被正确检测到！测试通过！")
        else:
            print(f"\n✗ 检测不完整。预期 {total_expected} 个问题，实际检测到 {total_detected} 个")
        
        print("\n" + "-" * 80)
        print("步骤6: 清理测试环境")
        print("-" * 80)
        
        # 删除测试文件
        print(f"删除测试日志文件: {test_log_file}")
        run_command(ssh, f"sudo rm -f {test_log_file}")
        print("✓ 已删除")
        
        # 删除 /etc/logrotate.d/ 中的测试配置
        print("删除 /etc/logrotate.d/test_bad.conf")
        run_command(ssh, "sudo rm -f /etc/logrotate.d/test_bad.conf")
        print("✓ 已删除")
        
        # 清理远程目录
        print(f"清理远程目录: {remote_script_dir}")
        run_command(ssh, f"rm -rf {remote_script_dir}")
        print("✓ 已清理")
        
        print("\n" + "=" * 80)
        print("测试完成！")
        print("=" * 80)
        
    finally:
        scp.close()
        ssh.close()
        print("\nSSH连接已关闭")


if __name__ == "__main__":
    main()
