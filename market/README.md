# DualTransfer 安装与版本

当前正式发行是 **0.2.5**。macOS 与 Windows x64 共用一个免费评估试用包（UNLICENSED，非开源、勿用于生产）；需要 Node.js 24+。

## 安装入口

- 在 Harness 的「插件」内添加 `dsh-plugin-dualtransfer`，或明确指定 `dsh-plugin-dualtransfer@0.2.5`。
- [GitHub Release 及 TGZ](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.5) · [npm 0.2.5](https://www.npmjs.com/package/dsh-plugin-dualtransfer/v/0.2.5)。不要用 GitHub 自动生成的源代码压缩包替代 Release 的 TGZ。
- 也可使用发布者维护的试用索引（不代表市场收录）：

```text
https://raw.githubusercontent.com/AXTUT/dsh-plugin-dualtransfer-trial/main/market/index.json
```

自托管索引和社区目录是两个入口。市场列表可能晚于 npm 更新；需要当前包时，可以在管理器里明确指定版本或使用 Release 安装附件。保留已有配对和绑定，按插件管理器提示完成更新和重载，核实两端加载的版本。

## 兼容和用法

DSH 范围为 `0.2.1-rc.2 || >=0.2.2-rc.1 <0.2.3-0`，Windows 原要求 x64、build 22621+ 和符合原权限要求的本地 NTFS。Git 项目协作需要 Git 2.38+ 和两端可访问的项目远端。若 Harness 的 PATH 找不到已安装的 Git，可以在 `projectGitExecutable` 指定本机可执行文件绝对路径；这个设置不安装 Git、不改 PATH、也不会发给对端。[Git 项目操作说明](../packages/dualtransfer/docs/PROJECT-COLLABORATION.md)

双方都就绪后才能收发；消息不授予新权限。详见[新版变更与验证](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.5)和[评估条款](../TRIAL-TERMS.md)。
