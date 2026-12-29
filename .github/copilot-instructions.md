# Copilot Instructions

## 项目指南
- NASManager 要求服务器把 Samba 主配置放在 `/etc/samba/smb.conf`，受门户管理的共享拆成 `/etc/samba/conf.d/` 下的 `.conf` 文件。
- Samba 配置读取：读 `/etc/samba/smb.conf` 里的共享段，以及显式 `include` 指向的子配置，不使用专门的 `managed-public.conf`。
- 新建共享写在 `Portal.ShareRoots` 的某个根目录下，共享段统一写入 `ConfDirectory` 的固定文件 `10_portal.conf`（主配置需显式 include 它，Samba 不展开通配 include）；新用户只在 `Samba.PrivateConfigFile` 里写私有共享段。除这两个文件外，其他配置一律只读。
