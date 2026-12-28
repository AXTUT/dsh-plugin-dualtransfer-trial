# DualTransfer 安装与版本

正式版 **0.2.17**。macOS 与 Windows x64 共用一个免费评估试用包（UNLICENSED，非开源、勿用于生产）。

## 安装入口

- DSH「插件 → 添加插件」输入 `dsh-plugin-dualtransfer`，核对后安装并启用。已从 npm 安装且详情里有「版本」的用户可直接检查更新。
- [GitHub Release 及 TGZ](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.17) · [npm 版本页](https://www.npmjs.com/package/dsh-plugin-dualtransfer/v/0.2.17)。安装附件是 Release 的 TGZ，不是 GitHub 自动生成的源码压缩包。
- 已配置社区市场的用户可在「插件 → 发现」搜 **DualTransfer**，默认版本以该市场实际索引为准。以下是发布者维护的独立试用索引：

```text
https://raw.githubusercontent.com/AXTUT/dsh-plugin-dualtransfer-trial/main/market/index.json
```

保存已有配对和绑定，更新后按管理器提示完成重载或重启，并确认两端正在运行的版本。如果已经使用多设备配对记录，请勿降级到不支持该格式的旧版。

## 兼容和用法

[兼容版本、Node.js 和系统要求](../README.md#安装或更新) · [连接和诊断](../packages/dualtransfer/README.md) · [评估条款](../TRIAL-TERMS.md)。新版 Web 管理操作需要回环地址及宿主本机浏览器登录，桌面版使用独立登录。双方就绪后才能收发，消息不增加另一端权限。

Git 项目协作需要 Git 2.38+ 和两端可访问的项目远端。若 Harness 的 PATH 找不到已安装的 Git，可以在 `projectGitExecutable` 指定本机可执行文件绝对路径；这个设置不安装 Git、不改 PATH、也不会发给对端。[Git 项目操作说明](../packages/dualtransfer/docs/PROJECT-COLLABORATION.md)
