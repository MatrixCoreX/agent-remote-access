# Agent Remote Access

Run a single-device HTTPS relay on an Ubuntu or Debian server. The device connects outward over SSH. Browsers use the device’s existing sign-in page.

## Deploy

1. In the device console, open **Home → Remote Access** and create a device public key. Copy that public key into `device.pub` on the relay server.
2. Point your HTTPS domain to the relay’s public IP. Allow inbound TCP ports 80, 443 and 2224. Keep port 18078 private. If you proxy DNS through a CDN, use a DNS-only hostname or the IP for SSH.
3. Install the dependencies and run setup. The install uses a separate SSH listener and Nginx site.

```bash
sudo apt-get update
sudo apt-get install python3 openssh-server nginx certbot openssl
sudo python3 setup.py --domain remote.example.com --ssh-host relay.example.com \
  --device-key device.pub --email admin@example.com
```

4. Enter the returned connection details in **Remote Access**, save the profile, and turn it on. When the tunnel is unavailable, the public home page explains how to enable Remote Access and reload, with HTTP 503 so monitoring can still detect the outage. A connected device still requires its normal login.

Use `--ssh-only` with an existing TLS terminator. Proxy the HTTPS domain to `http://127.0.0.1:18078` on the relay, overwrite `X-Forwarded-Proto` with `https`, and replace client-supplied forwarding headers with trusted values. Keep the upstream on the relay’s loopback interface. The console requires its web proxy to be enabled on `127.0.0.1` with forwarded HTTPS detection.

Rerun setup with the same connection parameters to replace the authorized device public key. To disconnect at the server, run `sudo systemctl stop agent-remote-access-relay.service`. The installation accepts one device per server configuration. The relay receives HTTPS traffic, so use a server you control or trust.

## 自建部署

在设备的 **首页 → 远程访问** 生成设备公钥。把公钥保存到服务器的 `device.pub`，将域名解析到这台服务器，再按上面的命令安装。把最后输出的访问地址、服务器地址、端口、账号和服务器公钥填写回设备，保存并开启。用远程地址访问时，仍用设备原有账号登录。

远程访问关闭或设备离线时，打开远程地址会显示开启步骤和刷新入口。
