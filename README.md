# DavAdmin

DavAdmin 是一个面向 Debian/Ubuntu + Apache 2.4 的轻量 WebDAV 凭据管理后台。它使用 Rust/Axum，中文响应式界面、CSS 和 JavaScript 全部编译进单一二进制，不依赖 PHP、Node.js、Docker 或数据库。

凭据按“主用户 → 应用 → 设备”管理：

- 主用户先登记相对固定的设备库。
- 创建应用时从设备库多选设备。
- 每个“应用 × 设备”组合获得独立 WebDAV 用户名和随机密码。
- 同一应用的所有设备访问同一 URL 和目录。
- 同一设备可以用于多个应用，并在每个应用中使用不同密码。
- 删除设备、应用或主用户只撤销凭据，永远不会删除 WebDAV 文件。

例如，主用户 `alice` 的 Joplin 应用绑定手机和电脑后，会得到：

```text
URL:      https://dav.example.com/dav/alice/joplin/
用户名:   alice.joplin.phone
用户名:   alice.joplin.laptop
授权组:   davadmin.alice.joplin
服务器:   /srv/webdav/alice/joplin/
```

## 安全设计

- WebDAV 密码通过官方 `htpasswd -n -i -B` 生成，密码只写入子进程标准输入。
- 每组随机密码含 192 位熵，只在创建或重置成功时显示一次，不保存到元数据、Cookie 或日志。
- Apache 使用独立的 `users.htpasswd` 完成身份认证，使用 `apps.groups` 把账号限制到指定应用目录。
- `/dav/`、`/dav/{用户}/` 以及未知应用路径默认拒绝；有效账号也不能访问其他应用。
- 管理员使用独立的 `admin.htpasswd`。会话 Cookie 使用 HMAC-SHA-256 签名、`HttpOnly`、`SameSite=Strict`，生产模式强制 `Secure`。
- 所有写接口要求会话内 CSRF token；登录失败按来源 IP 和管理员用户名限速。
- 密码、授权组和元数据文件使用跨进程锁、同目录临时文件、保留所有者/属组与权限、同步和原子替换。
- 新增凭据时最后写授权组；撤销凭据时最先移出授权组。中途失败默认拒绝访问。
- 启动对账只保留同时存在于元数据、密码文件和正确授权组中的绑定，绝不自动激活孤立记录。
- DavAdmin 只创建用户/应用目录壳，不浏览、读取、修改或删除其中的 WebDAV 数据。

Apache 密码文件、授权组文件和管理后台必须位于 Web 根目录之外，并且 WebDAV 必须通过 HTTPS 提供。

## 构建

需要 Rust 1.88 或更高版本（edition 2024）：

```bash
cargo build --release
```

产物位于 `target/release/davadmin`。

## Debian/Ubuntu 安装

安装 Apache 工具并启用所需模块：

```bash
sudo apt update
sudo apt install apache2 apache2-utils
sudo a2enmod dav dav_fs auth_basic authn_file authz_groupfile proxy proxy_http ssl headers dir
```

创建服务账号、配置目录和 WebDAV 数据根目录：

```bash
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin davadmin
sudo install -d -o davadmin -g www-data -m 2750 /etc/webdav
sudo install -d -o davadmin -g www-data -m 2770 /srv/webdav
sudo install -o davadmin -g www-data -m 0640 /dev/null /etc/webdav/users.htpasswd
sudo install -o davadmin -g www-data -m 0640 /dev/null /etc/webdav/apps.groups
sudo install -o davadmin -g davadmin -m 0600 /dev/null /etc/webdav/admin.htpasswd
printf '{"schemaVersion":2,"users":[]}\n' | sudo tee /etc/webdav/metadata.json >/dev/null
sudo chown davadmin:davadmin /etc/webdav/metadata.json
sudo chmod 0600 /etc/webdav/metadata.json
openssl rand 48 | sudo tee /etc/webdav/session.key >/dev/null
sudo chown davadmin:davadmin /etc/webdav/session.key
sudo chmod 0600 /etc/webdav/session.key
```

`/etc/webdav` 的 setgid 位（`2750 davadmin:www-data`）让新创建的临时文件默认继承 `www-data` 属组；同时 `deploy/davadmin.service` 配置了 `SupplementaryGroups=www-data`，并且 DavAdmin 在原子替换前会通过 `fchown` 显式保留原文件的所有者/属组和权限位，确保 `users.htpasswd`、`apps.groups` 始终保持 `davadmin:www-data` (`0640`) 供 Apache 读取，而 `metadata.json` 始终保持 `davadmin:davadmin` (`0600`)。如果服务无法保留现有托管文件的属组（例如 `/etc/webdav` 未设 setgid 且服务进程不在 `www-data` 组中），DavAdmin 会在启动校验时直接拒绝启动，避免首次修改凭据后破坏 Apache 权限。

`/srv/webdav` 的 setgid 位让 DavAdmin 创建的用户和应用目录继承 `www-data` 组；systemd 服务同时使用 `UMask=0007`，因此新目录在 `mkdir` 完成时就应是 `02770`。DavAdmin 检测到正确模式后不会再执行冗余的 `chmod`，从而保持 `RestrictSUIDSGID=true` 的 systemd 加固。

如果数据根目录或已有子目录不是 `02770`，程序会尝试修正权限；在加固服务中该操作可能被拒绝，并在日志中记录底层 errno。此时应由管理员在服务外修正目录权限，而不是关闭 `RestrictSUIDSGID`。不要让非服务用户写入数据根目录，否则可能制造符号链接或替换受保护路径。

创建管理员：

```bash
sudo -u davadmin htpasswd -B -C 12 /etc/webdav/admin.htpasswd admin
```

安装二进制和示例配置：

```bash
sudo install -o root -g root -m 0755 target/release/davadmin /usr/local/bin/davadmin
sudo install -o root -g root -m 0644 deploy/davadmin.service /etc/systemd/system/davadmin.service
sudo install -o root -g davadmin -m 0640 deploy/davadmin.env.example /etc/default/davadmin
sudo install -o root -g root -m 0644 deploy/apache-davadmin.conf /etc/apache2/sites-available/webdav.conf
sudo a2ensite webdav
sudo apache2ctl configtest
sudo systemctl daemon-reload
sudo systemctl enable --now davadmin
sudo systemctl reload apache2
```

示例中的域名和 TLS 证书路径必须按实际环境修改。管理入口默认为 `https://dav.example.com/dav-admin/`，应用 URL 形如 `https://dav.example.com/dav/alice/joplin/`。

## ⚠️ 从 v1 升级到 v2：必须同步 Apache 授权配置

v2 的应用凭据不只依赖 `users.htpasswd`。每个应用还会写入 `apps.groups`，Apache 必须同时加载授权组文件，并通过通配的 `LocationMatch + Require group` 把凭据限制到对应的用户/应用路径。只升级 DavAdmin 二进制、保留 v1 的逐应用 `Location` 配置，会导致面板创建的凭据认证成功后仍被 Apache 静默拒绝为 403。

升级时必须把站点配置同步为 [`deploy/apache-davadmin.conf`](deploy/apache-davadmin.conf) 所示模式，并确认：

1. `AuthUserFile` 指向 `DAVADMIN_USERS_FILE`。
2. `AuthGroupFile` 指向 `DAVADMIN_GROUPS_FILE`。
3. 存在覆盖应用路径的 `<LocationMatch>`，其中使用 `Require group` 通配授权。

修改后先执行：

```bash
sudo apache2ctl configtest
sudo systemctl reload apache2
sudo systemctl restart davadmin
```

DavAdmin 启动时会只读递归扫描 `/etc/apache2/sites-enabled`，并跟进其中显式的 `Include`/`IncludeOptional` 配置。检查是启发式的：失败只写入 WARN，不阻断启动。登录后，`GET /api/v1/environment` 会重新执行检查；任何不一致或配置读取错误都会显示在面板顶部。Apache 配置目录可通过 `DAVADMIN_APACHE_CONFIG_DIR` 调整。

示例配置还设置了 `DirectorySlash Off`，避免 WebDAV 目录的 301 跳转使部分客户端丢失 `Authorization`。另请注意，Apache `mod_dav` 会对带 body 的 `MKCOL` 返回 415（该检查早于目录存在性检查）；clash-verge 等固定发送 XML body 的客户端需要由反向代理按 davstrip 模式剥离 body，或预先创建目录并确保客户端能容忍 405。

## 配置

命令行参数优先于同名环境变量。

| CLI | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen` | `DAVADMIN_LISTEN` | `127.0.0.1:8765` | 监听地址 |
| `--base-path` | `DAVADMIN_BASE_PATH` | `/dav-admin` | 管理后台基础路径 |
| `--dav-base-url` | `DAVADMIN_DAV_BASE_URL` | `/dav` | WebDAV 同源根路径或外部 HTTP(S) URL；生产绝对地址必须是 HTTPS |
| `--users-file` | `DAVADMIN_USERS_FILE` | `/etc/webdav/users.htpasswd` | WebDAV 密码文件 |
| `--groups-file` | `DAVADMIN_GROUPS_FILE` | `/etc/webdav/apps.groups` | DavAdmin 专用 Apache 授权组文件 |
| `--admin-file` | `DAVADMIN_ADMIN_FILE` | `/etc/webdav/admin.htpasswd` | 管理员密码文件 |
| `--metadata-file` | `DAVADMIN_METADATA_FILE` | `/etc/webdav/metadata.json` | v2 分组元数据 |
| `--data-root` | `DAVADMIN_DATA_ROOT` | `/srv/webdav` | 自动创建用户/应用目录的数据根目录 |
| `--htpasswd-path` | `DAVADMIN_HTPASSWD` | `/usr/bin/htpasswd` | 官方工具路径 |
| `--apache-config-dir` | `DAVADMIN_APACHE_CONFIG_DIR` | `/etc/apache2` | Apache 配置根目录；一致性检查扫描其 `sites-enabled` 子树及显式 Include |
| `--bcrypt-cost` | `DAVADMIN_BCRYPT_COST` | `12` | bcrypt cost，允许 4–17 |
| `--session-key-file` | `DAVADMIN_SESSION_KEY_FILE` | `/etc/webdav/session.key` | 至少 32 字节且权限为 0600 |
| `--session-hours` | `DAVADMIN_SESSION_HOURS` | `8` | 会话时长，允许 1–168 小时 |
| `--trust-proxy-headers` | `DAVADMIN_TRUST_PROXY_HEADERS` | `false` | 是否信任前置代理的 `X-Forwarded-For` |
| `--production` | `DAVADMIN_PRODUCTION` | `false` | 启用 Secure Cookie 和生产 URL 校验 |

启动会拒绝缺失、损坏或不可写的密码/授权/元数据目标，拒绝符号链接形式的数据根目录，并拒绝权限过宽的会话密钥。Apache 一致性检查失败仅产生 WARN 和面板告警，不会阻断启动。

## 元数据和授权格式

本版本使用 `schemaVersion: 2`，不兼容早期未发布的二级“主用户 → 设备/应用”元数据，也不提供自动迁移。旧结构会导致程序拒绝启动。

授权组文件由 DavAdmin 独占管理，不应手工编辑。例如：

```text
davadmin.alice.infuse: alice.infuse.phone
davadmin.alice.joplin: alice.joplin.laptop alice.joplin.phone
```

密码存在但没有完整元数据或正确组成员关系时，会显示为“未归类账号”，且不会获得应用访问权限。

## API

JSON API 位于 `<管理后台基础路径>/api/v1`。

- 会话：`GET /session`、`POST /login`、`POST /logout`
- 运行环境：`GET /environment`（Apache 配置一致性检查项与告警）
- 主用户：`GET|POST /users`、`PUT|DELETE /users/{user}`
- 设备库：
  - `POST /users/{user}/devices`
  - `PUT|DELETE /users/{user}/devices/{device}`
- 应用：
  - `POST /users/{user}/applications`
  - `PUT|DELETE /users/{user}/applications/{application}`
- 应用设备凭据：
  - `POST /users/{user}/applications/{application}/devices`
  - `DELETE /users/{user}/applications/{application}/devices/{device}`
  - `POST /users/{user}/applications/{application}/devices/{device}/reset`
  - `POST /users/{user}/applications/{application}/credentials/revoke`
- 未归类账号：`GET /orphans`、`DELETE /orphans/{username}`

`GET /environment` 返回固定的三项 Apache 检查和当前告警；`warnings` 为空表示启发式检查通过：

```json
{
  "apache": {
    "configDirectory": "/etc/apache2",
    "checkedFiles": ["/etc/apache2/sites-available/webdav.conf"],
    "checks": [
      {"id": "authUserFile", "ok": true, "message": "AuthUserFile 指向 DavAdmin 密码文件 /etc/webdav/users.htpasswd"},
      {"id": "authGroupFile", "ok": true, "message": "AuthGroupFile 指向 DavAdmin 授权组文件 /etc/webdav/apps.groups"},
      {"id": "locationMatchRequireGroup", "ok": true, "message": "v2 通配授权（LocationMatch + Require group）已配置"}
    ],
    "warnings": []
  }
}
```

创建应用请求：

```json
{"id":"joplin","displayName":"Joplin","deviceIds":["phone","laptop"]}
```

创建应用、追加设备和重置密码的响应包含一次性 `password`；后续 `GET /users` 只返回层级、用户名、URL、服务器路径和时间戳。

所有错误统一为：

```json
{"error":{"code":"bad_request","message":"可安全展示的说明"}}
```

除登录外，写请求必须发送 `X-CSRF-Token`。

## 删除与数据保留

- 解除应用设备绑定：撤销这一组账号和密码。
- 删除用户设备：撤销该设备在所有应用中的凭据。
- 删除应用：撤销应用下全部凭据。
- 删除主用户：撤销其全部应用凭据。
- 上述操作均不会删除 `/srv/webdav/{用户}/{应用}/` 或其中任何文件。
- 重新创建相同用户标识和应用标识会复用旧目录，因此旧数据会重新对新凭据可见。

如果确实需要永久删除数据，必须先备份并在 DavAdmin 之外由管理员明确执行。

## 备份与恢复

凭据状态必须作为同一备份集保存：

```bash
sudo systemctl stop davadmin
sudo tar -C / -czf webdav-config-backup.tgz \
  etc/webdav/users.htpasswd etc/webdav/apps.groups etc/webdav/metadata.json \
  etc/webdav/admin.htpasswd etc/webdav/session.key
sudo tar -C / -czf webdav-data-backup.tgz srv/webdav
sudo systemctl start davadmin
```

恢复时停止服务，同时还原密码、授权组和元数据；不完整恢复会触发默认拒绝对账，缺失组成员不会被自动补回。

## 验证

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
sudo bash scripts/smoke-deploy.sh target/release/davadmin
bash scripts/smoke-apache-authz.sh
sudo apache2ctl configtest
```

烟测使用临时目录和真实 `htpasswd`，不会修改系统 Apache 站点或 WebDAV 数据。

## 范围

当前版本正式支持 Debian/Ubuntu + Apache 2.4。它不提供 WebDAV 文件浏览、在线文件删除、配额、数据库审计、多节点同步或在线升级。

## License

MIT
