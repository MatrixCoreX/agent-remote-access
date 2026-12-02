#!/usr/bin/env python3
"""Deploy a single-device HTTPS relay on Debian or Ubuntu."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile

ACCOUNT = 'agent-relay'
STATE = Path('/etc/agent-remote-access')
VHOST = Path('/etc/nginx/sites-available/agent-remote-access.conf')
LINK = Path('/etc/nginx/sites-enabled/agent-remote-access.conf')
UNIT = 'agent-remote-access-relay.service'
WEBROOT = Path('/var/www/agent-remote-access-acme')
KEY_PREFIX = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
OFFLINE_PAGE = '''<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>远程访问未开启</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; }
    main { margin: 1.25rem; padding: clamp(1.25rem, 5vw, 2.5rem); max-width: 32rem;
      border: 1px solid GrayText; border-radius: 1rem; }
    h1 { margin: 0; font-size: 1.6rem; }
    p { line-height: 1.65; }
    a { display: inline-block; margin-top: .5rem; padding: .55rem .95rem;
      border: 1px solid currentColor; border-radius: .5rem; color: LinkText; }
  </style>
</head>
<body>
  <main>
    <h1>远程访问未开启</h1>
    <p>请在要访问的设备上打开本地控制台，进入<strong>首页 → 远程访问</strong>，开启后刷新本页。如果已经开启，请确认设备在线。</p>
    <p lang="en">Turn on Remote Access in the local console of the device, then reload this page. If Remote Access is already on, check that the device is online.</p>
    <a href="/">刷新页面 <span lang="en">/ Reload</span></a>
  </main>
</body>
</html>
'''


def host_name(value):
    labels = value.split('.')
    if len(value) > 253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label) for label in labels):
        raise argparse.ArgumentTypeError('Enter a DNS name or IPv4 address')
    return value.lower()


def port_number(value):
    n = int(value)
    if not 1024 <= n <= 65535:
        raise argparse.ArgumentTypeError('Use an unprivileged port between 1024 and 65535')
    return n


def public_key(value):
    words = value.strip().split()
    if len(words) >= 2 and words[0] == 'ssh-ed25519' and re.fullmatch(r'[a-zA-Z0-9+/]{68}', words[1]):
        binary = base64.b64decode(words[1], validate=True)
        if len(binary) == len(KEY_PREFIX) + 32 and binary.startswith(KEY_PREFIX):
            return ' '.join(words[:2])
    raise ValueError('An Ed25519 public key is required')


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def atomic(path, content, mode=0o644):
    if path.is_symlink():
        raise RuntimeError(f'Refusing to write through symlink {path}')
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content.encode())
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def ssh_config(port, forward):
    return f'''Port {port}
ListenAddress 0.0.0.0
HostKey {STATE}/relay_key
AuthorizedKeysFile {STATE}/device_authorized_keys
AllowUsers {ACCOUNT}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
StrictModes yes
MaxAuthTries 2
MaxSessions 0
GatewayPorts no
AllowTcpForwarding remote
AllowStreamLocalForwarding no
PermitListen 127.0.0.1:{forward}
PermitOpen none
PermitTTY no
X11Forwarding no
AllowAgentForwarding no
ClientAliveInterval 30
ClientAliveCountMax 2
'''


def nginx_config(domain, forward, tls):
    http_response = 'return 308 https://$server_name$request_uri;' if tls else 'return 404;'
    http = f'''server {{
    listen 80;
    server_name {domain};
    location ^~ /.well-known/acme-challenge/ {{ root {WEBROOT}; }}
    location / {{ {http_response} }}
}}
'''
    if not tls:
        return http
    proxy = f'''        proxy_pass http://127.0.0.1:{forward};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Forwarded "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 600s;
        proxy_intercept_errors on;'''
    return http + f'''server {{
    listen 443 ssl;
    server_name {domain};
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 512m;
    access_log off;
    location = /v1/internal {{ return 404; }}
    location ^~ /v1/internal/ {{ return 404; }}
    location ^~ /v1/auth/channel/ {{ return 404; }}
    location = / {{
{proxy}
        error_page 502 504 = @device_offline_page;
    }}
    location / {{
{proxy}
        error_page 502 504 = @device_offline;
    }}
    location @device_offline_page {{
        default_type text/html;
        charset utf-8;
        add_header Cache-Control "no-store" always;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options "nosniff" always;
        return 503 '{OFFLINE_PAGE}';
    }}
    location @device_offline {{
        add_header Cache-Control "no-store" always;
        return 503 "Remote access is off or the device is offline.\\n";
    }}
}}
'''


def publish_nginx(text):
    previous = VHOST.read_text() if VHOST.is_file() else None
    if LINK.is_symlink() and LINK.resolve() != VHOST:
        raise RuntimeError(f'An unrelated Nginx entry uses {LINK}')
    if LINK.exists() and not LINK.is_symlink():
        raise RuntimeError(f'An unrelated Nginx entry uses {LINK}')
    existed = LINK.is_symlink()
    atomic(VHOST, text)
    if not existed:
        LINK.symlink_to(VHOST)
    try:
        run('nginx', '-t')
        run('systemctl', 'reload', 'nginx')
    except subprocess.CalledProcessError:
        if not existed:
            LINK.unlink(missing_ok=True)
        if previous is None:
            VHOST.unlink(missing_ok=True)
        else:
            atomic(VHOST, previous)
        raise


def setup(args, key):
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo on the relay server')
    executables = ['sshd', 'ssh-keygen', 'openssl', 'systemctl']
    if not args.ssh_only:
        executables.extend(('nginx', 'certbot'))
    for executable in executables:
        if not shutil.which(executable):
            raise RuntimeError(f'Install {executable} before running setup')
    settings = dict(domain=args.domain, host=args.ssh_host, ssh_port=args.ssh_port, forward_port=args.forward_port)
    manifest = STATE / 'deployment.json'
    STATE.mkdir(mode=0o755, exist_ok=True)
    if STATE.is_symlink() or not STATE.is_dir():
        raise RuntimeError('Relay state must be a real directory')
    if manifest.is_file() and json.loads(manifest.read_text()) != settings:
        raise RuntimeError('Existing relay belongs to a different domain or endpoint')
    if not manifest.exists() and (VHOST.exists() or LINK.is_symlink()):
        raise RuntimeError('An existing Nginx site uses the relay configuration name')
    atomic(manifest, json.dumps(settings, indent=2) + '\n', 0o600)
    home = '/var/lib/agent-remote-access'
    result = subprocess.run(['getent', 'passwd', ACCOUNT], capture_output=True, text=True)
    if result.returncode == 2:
        run('useradd', '--system', '--home-dir', home, '--no-create-home', '--shell', '/usr/sbin/nologin', ACCOUNT)
    elif result.returncode != 0 or result.stdout.strip().split(':')[5:] != [home, '/usr/sbin/nologin']:
        raise RuntimeError('The relay account already exists with different settings')
    password = run('openssl', 'passwd', '-6', '-stdin', input=secrets.token_urlsafe(48) + '\n', capture_output=True, text=True).stdout.strip()
    run('usermod', '--password', password, ACCOUNT)
    host_key = STATE / 'relay_key'
    if not host_key.exists():
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', str(host_key))
    atomic(STATE / 'device_authorized_keys', f'restrict,port-forwarding,permitlisten="127.0.0.1:{args.forward_port}" {key}\n')
    sshd_path = STATE / 'sshd_config'
    atomic(sshd_path, ssh_config(args.ssh_port, args.forward_port))
    run('sshd', '-t', '-f', str(sshd_path))
    atomic(Path('/etc/systemd/system') / UNIT, f'''[Unit]
Description=Single-device reverse SSH relay
After=network.target
[Service]
ExecStart=/usr/sbin/sshd -D -e -f {sshd_path}
Restart=on-failure
[Install]
WantedBy=multi-user.target
''')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', UNIT)
    run('systemctl', 'restart', UNIT)
    if not args.ssh_only:
        WEBROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
        live_cert = Path('/etc/letsencrypt/live') / args.domain / 'fullchain.pem'
        if not live_cert.is_file():
            publish_nginx(nginx_config(args.domain, args.forward_port, False))
            run('certbot', 'certonly', '--webroot', '-w', str(WEBROOT), '-d', args.domain,
                '--agree-tos', '--non-interactive', '--no-eff-email', '--email', args.email)
        publish_nginx(nginx_config(args.domain, args.forward_port, True))
        hook = Path('/etc/letsencrypt/renewal-hooks/deploy/agent-remote-access-reload')
        hook.parent.mkdir(parents=True, exist_ok=True)
        atomic(hook, '#!/bin/sh\nexec systemctl reload nginx\n', 0o755)
    return {**settings, 'public_url': f'https://{args.domain}', 'username': ACCOUNT,
            'host_key': public_key(host_key.with_suffix('.pub').read_text())}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain', type=host_name, required=True, help='HTTPS domain already pointing at this server')
    parser.add_argument('--ssh-host', type=host_name, required=True, help='Public SSH hostname or IPv4 address')
    parser.add_argument('--device-key', type=Path, required=True)
    parser.add_argument('--ssh-port', type=port_number, default=2224)
    parser.add_argument('--forward-port', type=port_number, default=18078)
    parser.add_argument('--email', help='ACME contact email')
    parser.add_argument('--ssh-only', action='store_true', help='Install SSH relay for an existing HTTPS proxy')
    args = parser.parse_args()
    if '.' not in args.domain or not re.search('[a-z]', args.domain.split('.')[-1]):
        parser.error('--domain must be a public DNS name')
    if not args.ssh_only and not args.email:
        parser.error('--email is required when setting up HTTPS')
    if args.ssh_port == args.forward_port:
        parser.error('SSH and forwarding ports must differ')
    return args


if __name__ == '__main__':
    options = arguments()
    try:
        profile = setup(options, public_key(options.device_key.read_text()))
        print(json.dumps({k: v for k, v in profile.items() if k != 'domain'}, indent=2, sort_keys=True))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
