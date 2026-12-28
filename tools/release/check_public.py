"""发布前检查可公开的运维材料。诊断只输出文件和类别，不回显匹配内容。"""
from pathlib import Path
from ipaddress import ip_address
import json
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
ADDRESS = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
IDENTIFIER = re.compile(r'"(?:certificate_sha256|fingerprint|container|old_container_retained_stopped|cloud_snapshot_id_sha256)"\s*:\s*"[a-fA-F0-9:]{12,}"')
# 生产域名不写进规则。只在记录站点归属的字段中要求使用保留示例域名。
HOST = re.compile(r'^(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:/.*)?$', re.I)


def check_fields(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {'domain', 'host', 'admin_domain', 'admin_url', 'origin', 'admin_origin'} and isinstance(item, str):
                match = HOST.fullmatch(item)
                if match and not re.search(r'(^|\.)(example\.(com|org|net)|test|invalid|localhost)$', match[1], re.I):
                    yield '非示例域名'
            yield from check_fields(item)
    elif isinstance(value, list):
        for item in value:
            yield from check_fields(item)


def check_text(text):
    if IDENTIFIER.search(text):
        yield '实例标识或证书指纹'
    if re.search(r'(?i)(?:[a-z]:[\\/](?:users|serverkey)[\\/]|-----BEGIN [^-\n]*PRIVATE KEY-----|[?&]token=[\w-]{32,})', text):
        yield '本机目录或机密'
    for match in ADDRESS.finditer(text):
        try:
            address = ip_address(match[0])
        except ValueError:
            continue
        if address.is_global and not address.is_multicast and match[0] not in {"9.9.9.9", "8.8.8.8", "1.1.1.1"}:
            yield '公网地址'


def main():
    failures = []
    files = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    for name in files:
        if not name or not name.startswith(('docs/', 'deploy/', 'internal/webui/', 'tools/probes/')):
            continue
        path = ROOT/name
        if not path.is_file():
            continue
        if name.startswith('docs/evidence/') and path.suffix != '.json':
            failures.append((name, '运维记录仅发布脱敏 JSON'))
            continue
        text = path.read_text(encoding='utf-8-sig')
        if name.startswith('docs/evidence/') or name.endswith('proxy.example.json'):
            failures.extend((name, issue) for issue in check_fields(json.loads(text)))
        if name.startswith(('docs/', 'deploy/', 'internal/webui/', 'tools/probes/')):
            failures.extend((name, issue) for issue in check_text(text))
    if failures:
        for issue in sorted(set(failures)):
            print(*issue)
        raise SystemExit(1)
    print('公开材料检查通过')


if __name__ == '__main__':
    main()