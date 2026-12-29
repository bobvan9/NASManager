# NASManager

一个用 ASP.NET Core 10 / Razor Pages 写的 Debian Samba 管理门户：浏览器里管 Samba 用户、共享、权限，顺手当个只读文件浏览器。不需要数据库，也不需要 Node.js。

## 功能

- **登录**：用 SMB 账号密码登录（经 Samba 认证），Cookie 24 小时滑动有效期，退出即失效；每次登录成功与失败都会写审计日志。
- **文件浏览**：按用户授权的共享列出目录、下载单文件、批量打包 ZIP（单文件与 ZIP 总量都受下载上限约束，默认 1 GiB）。越界、符号链接、超大文件都会被拦下。页面不提供上传，也**不提供删除、重命名**——这里只负责看和取。
- **共享与权限**：共享详情、用户权限矩阵、公共/个人共享筛选。
- **用户管理**：新建 Linux/Samba 用户、启停普通用户、重置密码、删除用户（带删除预览与配置变化检测，管理员与系统账户不可删）。
- **共享管理**：在 `Portal.ShareRoots` 允许的根目录下新建共享（写进 `conf.d/10_portal.conf`）；直接查看/编辑 `conf.d` 里每个共享的按用户授权（无直接授权 / 只读 / 写入）；「共享管理」页的删除只删配置、保留目录数据，要连目录一起删得去「编辑权限」页勾选并输入共享名二次确认。主配置里的共享一律只读展示。
- **主机信息**：主机名、系统、内核、架构、平台、CPU 型号与核心数、负载、温度、运行时长、内存与交换占用，以及全部磁盘列表（按盘合并挂载点，口径与 `df` 一致）。只读 `/proc`、`/sys`，不调用特权程序。
- **站点设置**：服务器名称、Logo、站点图标、共享根目录、私有根目录。
- **找回密码**：管理员为账户登记邮箱后，用户可在登录页用邮箱验证码自助重置（SMTP 配置齐全才出现入口）。
- **操作日志**：登录、改密、增删用户、共享与权限变更统一写 systemd journal，管理员可在 `/Logs` 按时间和关键词查看。
- **页脚版本号**：取自 `Directory.Build.props` 的 `Version`，打开登录页就能核对部署版本。

## 页面

| 路径 | 作用 |
|---|---|
| `/` | 登录；已登录直接进 `/Browser` |
| `/Browser` | 文件浏览、下载、ZIP 打包 |
| `/Shares` | 我有权限的共享列表 |
| `/Matrix` | 权限矩阵 |
| `/Password` | 修改自己的 SMB 密码 |
| `/Recover` | 邮箱验证码找回密码（未配置 SMTP 时为 404） |
| `/Admin` | 高级管理总览 |
| `/Admin/Backup` | 下载 Samba 配置备份 |
| `/Admin/AddUser` | 新增用户 |
| `/Admin/Accounts` | 用户管理（启停、登记找回邮箱） |
| `/Admin/CreateShare` | 新建共享 |
| `/Admin/Shares` | 共享管理 |
| `/Admin/Permissions` | 按用户批量配置权限 |
| `/Admin/DeleteUser` | 删除用户 |
| `/Admin/Reset` | 重置用户密码 |
| `/Admin/Host` | 主机信息 |
| `/Admin/Settings` | 站点设置 |
| `/Logs` | 操作日志 |

`/Admin` 目录整体要求管理员身份，`/Logs` 单独要求管理员。

## 代码结构

- `src/NASManager.Core`：配置绑定、Samba 配置解析与读写、文件服务、主机信息、特权调用、页面基类。
- `src/NASManager`：唯一的 Web 站点项目（低权限运行）。页面在 `Pages`，管理页面在 `Pages/Admin`，共用视图在 `Pages/Shared`，前端资源在 `wwwroot`。
- `src/NASManager.Helper`：短生命周期的 .NET 特权辅助程序，固定 JSON 操作接口，没有任意命令执行入口，发布为自包含单文件 `helper.bin`。
- `tests/NASManager.Tests`：零额外 NuGet 依赖的回归测试程序，含真实 HTTP 登录与页面/处理器流程。
- `scripts/install.sh`：Debian 一键安装，装到 `/srv/nasmanager` 并注册 systemd 服务。
- `scripts/container/`：容器部署版本（Web 在容器里、辅助程序留在宿主机走 Unix 套接字）。
- `Directory.Build.props`：统一版本号。

## 开发与验证

安装 .NET 10 SDK，在仓库根目录：

```powershell
dotnet build .\NASManager.slnx
dotnet run --project .\tests\NASManager.Tests\NASManager.Tests.csproj
dotnet run --project .\src\NASManager\NASManager.csproj
```

上面三步只用于开发机编译、跑测试和本地预览，服务器不需要 SDK。Windows 上能编译、能看到登录页；真实登录与管理操作需要 Debian + Samba，不提供假登录或默认密码。测试用模拟辅助程序，不会改动本机用户或真实 Samba 配置。

测试覆盖：认证与管理员隔离、CSRF、配置与品牌转义、共享权限解析、目录越界与符号链接、下载上限边界、ZIP 去重与清理、删除预览与指纹校验、主机信息解析与缺项隐藏、磁盘按盘分组、全部管理页面处理器、找回邮箱名册与邮件流程（本地假 SMTP 验证 AUTH/DATA 与编码、验证码冷却/频次/尝试/过期）。**真实的 Linux 命令、ACL、Samba 认证与回滚仍需在 Debian 上验收。**

## 关键配置

生产配置在 `/srv/nasmanager/web/appsettings.json`（`install.sh` 升级时会保留），改完 `sudo systemctl restart nasmanager` 生效。也可用环境变量 `NASMANAGER_CONFIG` 追加一个外部 JSON 覆盖。管理员在“站点设置”里改的值写入 `Portal.SettingsFile`，叠加在 `appsettings.json` 之上，环境变量优先级最高。

| 配置 | 用途 |
|---|---|
| `Portal.ServerName` | 全站服务器名称 |
| `Portal.LogoUrl` / `FaviconUrl` | 站点图像 URL，图片放发布目录 `wwwroot/images` |
| `Portal.AdminUsers` | 管理员账户列表（必须是已存在的 Linux/Samba 账户），没有默认管理员或默认密码 |
| `Portal.ShareRoots` | 新建共享时可选的父目录（绝对路径），留空即关闭新建共享入口；可在站点设置里按每行一个维护 |
| `Portal.PrivateRoot` | 私有共享的真实目录，留空即关闭私有共享（新增用户不再建个人目录） |
| `Portal.SettingsFile` | 站点设置落盘文件，默认 `/etc/nasmanager/settings.json`；目录 root 所有 `0755`，文件由辅助程序以 root 写 `0644`，站点只读 |
| `Portal.EmailFile` | 找回邮箱名册，默认 `/etc/nasmanager/emails.json`，同样由辅助程序写、站点只读 |
| `Portal.HelperPath` | 特权辅助程序路径，默认 `/srv/nasmanager/helper/helper.bin`，经 `sudo` 单次调用 |
| `Portal.HelperSocket` | 非空时改为连接该 Unix 套接字调用辅助程序（容器部署用），留空走 `sudo` |
| `Portal.MaxDownloadBytes` / `MaxArchiveEntries` | 单文件与 ZIP 总量上限（字节）、ZIP 条目数上限 |
| `Portal.Mail.*` | SMTP 主机/端口/加密方式/账号/密码/发件人。`Host`、`Username`、`Password`、`FromAddress` 四项同时配齐才启用邮件找回，全空即关闭（登录页不显示入口，`/Recover` 返回 404） |
| `Portal.Mail.AllowAdminRecovery` | 是否允许管理员走邮件找回，默认 `false` |
| `Samba.ConfigFile` / `ConfDirectory` | Samba 主配置与受管子配置目录，默认 `/etc/samba/smb.conf`、`/etc/samba/conf.d` |
| `Samba.PrivateConfigFile` | 私有共享段所在文件（在 `ConfDirectory` 下） |
| `Samba.PasswordProtectedUsers` | 不允许在本站改密码的账户 |
| `Samba.MinimumUserId` | 参与门户用户管理的最小 UID，默认 1000 |
| `Samba.WebUser` | Web 站点运行账户，默认 `nasmanager` |

邮件配置只放在服务器配置文件或环境变量里，不出现在任何管理页面。

## Debian 部署

1. 在开发机发布并打包：

   ```powershell
   dotnet publish .\src\NASManager\NASManager.csproj -c Release -o .\publish\web
   dotnet publish .\src\NASManager.Helper\NASManager.Helper.csproj -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o .\publish\helper
   ```

2. 把 `web`、`helper`、`scripts/install.sh` 按安装包结构放好，上传到服务器解压后 `sudo ./install.sh`。脚本要求 `helper/helper.bin` 与 `web/NASManager.dll` 都在。
3. 安装脚本会创建 `nasmanager` 系统账户、把文件放到 `/srv/nasmanager`、建 `/etc/nasmanager`、写 `/etc/sudoers.d/nasmanager`（只放行这一个 helper 二进制）、注册 `nasmanager.service` 并启动。
4. Samba 侧需要主配置显式 `include` 受管文件（Samba 不展开通配 include）：

   ```ini
   include = /etc/samba/conf.d/10_portal.conf
   include = /etc/samba/conf.d/users.conf
   ```

5. 最后在站前放一层反向代理（nginx/caddy）并配 HTTPS；`ASPNETCORE_URLS` 默认只听 `127.0.0.1:5027`。

## 容器部署

`scripts/container/` 下是容器版：Web 跑在容器内，特权辅助程序留在宿主机，两者通过 `/run/nasmanager/helper.sock` 通信（见 `nasmanager-helper.service` 与 `compose.yaml`）。示例配置为 `appsettings.container.example.json`，安装脚本 `install-container.sh`。容器里只能看到 bind mount 进去的文件系统，新磁盘要显示在主机信息页，得在 `compose.yaml` 里按原路径挂入。

## 操作日志

关键操作写入 systemd journal（`journalctl -u nasmanager`），管理员也可在 `/Logs` 页面按时间范围与关键词查看。文件下载与 ZIP 打包不记录。
