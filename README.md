# DavAdmin

DavAdmin 是一个面向 Debian/Ubuntu + Apache 2.4 的轻量 WebDAV 凭据管理后台。它把 Rust/Axum 后端、中文响应式界面、CSS 和 JavaScript 编译到单一二进制中，不依赖 PHP、Node.js、Docker或数据库。

管理员可把凭据按“主用户 → 设备/应用”管理。每个设备实际使用独立的 Apache 用户名（`<主用户标识>-<设备标识>`）和随机密码；设备丢失时，只需撤销这一条凭据。

## 安全设计

- WebDAV 凭据通过官方 `htpasswd -n -i -B -C 12` 生成，密码只写入子进程标准输入，不出现在进程参数中。
- 随机设备密码含 192 位熵，只在创建或重置成功的响应中出现一次，不保存到元数据、Cookie 或日志。
- 管理员使用独立的 `admin.htpasswd`；登录校验通过 `htpasswd -i -v` 完成。
- 会话 Cookie 使用 HMAC-SHA-256 签名，设置 `HttpOnly`、`SameSite=Strict`；生产模式额外强制 `Secure`，默认 8 小时过期。
- 所有写接口都要求会话内的 CSRF token。登录失败提示统一，并按来源 IP + 管理员用户名进行内存限速。
- 密码文件更新会获取跨进程文件锁，移除同名重复记录，在同目录写临时文件、同步并原子替换，同时保留原权限、注释和无关账号。
- 安全操作先提交密码文件，再提交元数据。启动时会清除已失效的元数据项；只存在于密码文件的记录显示为“未归类账号”，不会被自动激活或归类。

Apache 密码文件应始终放在 Web 根目录之外。项目只管理密码记录，不读取、修改或代理 WebDAV 文件内容。

## 构建

需要 Rust 1.88 或更高版本（edition 2024）：

```bash
cargo build --release
```

产物为 `target/release/davadmin`。前端已嵌入，无需复制其他运行时资源。

## Debian/Ubuntu 安装

安装 Apache 工具和反代模块：

```bash
sudo apt update
sudo apt install apache2 apache2-utils
sudo a2enmod dav dav_fs auth_basic authn_file proxy proxy_http ssl headers
```

创建专用账号和安全目录。这里让 `davadmin` 能更新 WebDAV 密码文件，让 Apache 通过 `www-data` 组只读：

```bash
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin davadmin
sudo install -d -o davadmin -g www-data -m 0750 /etc/webdav
sudo install -o davadmin -g www-data -m 0640 /dev/null /etc/webdav/users.htpasswd
sudo install -o davadmin -g davadmin -m 0600 /dev/null /etc/webdav/admin.htpasswd
printf '{"schemaVersion":1,"users":[]}\n' | sudo tee /etc/webdav/metadata.json >/dev/null
sudo chown davadmin:davadmin /etc/webdav/metadata.json
sudo chmod 0600 /etc/webdav/metadata.json
openssl rand 48 | sudo tee /etc/webdav/session.key >/dev/null
sudo chown davadmin:davadmin /etc/webdav/session.key
sudo chmod 0600 /etc/webdav/session.key
```

创建管理员（命令会交互读取密码）：

```bash
sudo -u davadmin htpasswd -B -C 12 /etc/webdav/admin.htpasswd admin
```

安装二进制和配置：

```bash
sudo install -o root -g root -m 0755 target/release/davadmin /usr/local/bin/davadmin
sudo install -o root -g root -m 0644 deploy/davadmin.service /etc/systemd/system/davadmin.service
sudo install -o root -g davadmin -m 0640 deploy/davadmin.env.example /etc/default/davadmin
sudo install -o root -g root -m 0644 deploy/apache-davadmin.conf /etc/apache2/sites-available/webdav.conf
sudo a2ensite webdav
sudo systemctl daemon-reload
sudo systemctl enable --now davadmin
sudo apache2ctl configtest
sudo systemctl reload apache2
```

示例 Apache 配置中的域名、证书路径和 WebDAV 数据目录必须按实际环境修改。管理入口默认为 `https://dav.example.com/dav-admin/`，WebDAV 入口为 `https://dav.example.com/dav/`。

## 配置

命令行参数与环境变量一一对应；命令行优先。运行 `davadmin --help` 可查看参数。

| CLI | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen` | `DAVADMIN_LISTEN` | `127.0.0.1:8765` | 监听地址 |
| `--base-path` | `DAVADMIN_BASE_PATH` | `/dav-admin` | 后台基础路径 |
| `--users-file` | `DAVADMIN_USERS_FILE` | `/etc/webdav/users.htpasswd` | WebDAV 密码文件 |
| `--admin-file` | `DAVADMIN_ADMIN_FILE` | `/etc/webdav/admin.htpasswd` | 管理员密码文件 |
| `--metadata-file` | `DAVADMIN_METADATA_FILE` | `/etc/webdav/metadata.json` | 分组元数据 |
| `--htpasswd-path` | `DAVADMIN_HTPASSWD` | `/usr/bin/htpasswd` | 官方工具路径 |
| `--bcrypt-cost` | `DAVADMIN_BCRYPT_COST` | `12` | bcrypt cost，允许 4–17 |
| `--session-key-file` | `DAVADMIN_SESSION_KEY_FILE` | `/etc/webdav/session.key` | 至少 32 字节、权限 0600 |
| `--session-hours` | `DAVADMIN_SESSION_HOURS` | `8` | 会话时长，允许 1–168 小时 |
| `--trust-proxy-headers` | `DAVADMIN_TRUST_PROXY_HEADERS` | `false` | 是否信任 `X-Forwarded-For`；只在前置代理可信且服务不对外暴露时启用 |
| `--production` | `DAVADMIN_PRODUCTION` | `false` | 启用 `Secure` Cookie；正式部署必须设为 `true` |

启动会拒绝缺失的密码文件、`htpasswd` 或会话密钥，拒绝不可写的用户密码文件/元数据目标，并在 Unix 上拒绝组或其他用户可读的会话密钥。

## API

JSON API 位于 `<基础路径>/api/v1`。浏览器界面使用以下接口：

- `GET /session`、`POST /login`、`POST /logout`
- `GET|POST /users`、`PUT|DELETE /users/{id}`
- `POST /users/{id}/devices`
- `POST /users/{id}/devices/{device}/reset`
- `DELETE /users/{id}/devices/{device}`
- `GET /orphans`、`DELETE /orphans/{username}`

错误统一为：

```json
{"error":{"code":"bad_request","message":"可安全展示的说明"}}
```

除登录外，写请求需发送 `X-CSRF-Token`。创建或重置接口响应中的 `password` 不会在后续任何查询中返回。

## 运维

### 升级

```bash
cargo build --release
sudo systemctl stop davadmin
sudo install -o root -g root -m 0755 target/release/davadmin /usr/local/bin/davadmin
sudo systemctl start davadmin
sudo systemctl status davadmin
```

元数据含 `schemaVersion`。升级前先备份；程序遇到不支持的版本会拒绝启动，不会猜测迁移。

### 备份与恢复

必须把 `/etc/webdav/users.htpasswd` 与 `/etc/webdav/metadata.json` 作为同一备份集。管理员文件和会话密钥应单独安全备份：

```bash
sudo systemctl stop davadmin
sudo tar -C / -czf webdav-config-backup.tgz \
  etc/webdav/users.htpasswd etc/webdav/metadata.json \
  etc/webdav/admin.htpasswd etc/webdav/session.key
sudo systemctl start davadmin
```

恢复时停止服务、还原文件、重新设置本文所示所有者与权限，再启动服务。若密码文件和元数据不同步，启动对账只会删除失效元数据并展示未归类账号，不会重新创建凭据。

### 权限排错

```bash
namei -l /etc/webdav/users.htpasswd
sudo -u davadmin test -w /etc/webdav/users.htpasswd
sudo -u davadmin test -w /etc/webdav
sudo -u www-data test -r /etc/webdav/users.htpasswd
journalctl -u davadmin -n 100 --no-pager
```

不要把 `admin.htpasswd` 或 `session.key` 授权给 `www-data`。密码文件替换后仍由 `davadmin:www-data` 和模式 `0640` 持有。

### 卸载

先备份，再执行：

```bash
sudo systemctl disable --now davadmin
sudo rm /etc/systemd/system/davadmin.service /usr/local/bin/davadmin
sudo systemctl daemon-reload
sudo a2dissite webdav
sudo systemctl reload apache2
```

`/etc/webdav` 和 WebDAV 数据不会被自动删除。确认无需恢复后再手工删除；该操作不可逆。

## 验证

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

在 Debian/Ubuntu 上可运行 `sudo bash scripts/smoke-deploy.sh target/release/davadmin`，它使用真实 `htpasswd` 和临时目录启动一次本地实例、检查登录页面与认证，并自动清理，不修改系统 Apache 配置。

## 范围

首版仅正式支持 Debian/Ubuntu + Apache 2.4。它不提供 WebDAV 文件浏览、配额、目录级权限划分、审计数据库、多节点同步或在线升级。

## License

MIT
