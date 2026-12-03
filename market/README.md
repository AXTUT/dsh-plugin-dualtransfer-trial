# DualTransfer 安装与版本

当前 GitHub 正式发行是 **0.2.6**。macOS 与 Windows x64 共用一个免费评估试用包（UNLICENSED，非开源、勿用于生产）；需要 Node.js 24+。

## 安装入口

- 已配置社区市场的新用户可在 DSH「插件 → 发现」搜 **DualTransfer**，点击插件卡片安装；能选到哪一版取决于公开索引。原本从 npm 安装且详情里有「版本」的用户可直接检查更新。
- [GitHub Release 及 TGZ](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.6) · [npm 版本页](https://www.npmjs.com/package/dsh-plugin-dualtransfer/v/0.2.6)。安装附件是 Release 的 TGZ，不是 GitHub 自动生成的源码压缩包。
- 以下是发布者维护的试用索引，不代表社区市场已经收录或更新：

```text
https://raw.githubusercontent.com/AXTUT/dsh-plugin-dualtransfer-trial/main/market/index.json
```

索引与 npm 分别发布，显示版本可能暂时不同。保存已有配对和绑定，更新后按管理器提示完成重载或重启，并确认两端正在运行的版本。

## 兼容和用法

DSH 范围为 `0.2.1-rc.2 || >=0.2.2-rc.1 <0.2.3-0`，Windows 原要求 x64、build 22621+ 和符合原权限要求的本地 NTFS。Git 项目协作需要 Git 2.38+ 和两端可访问的项目远端。若 Harness 的 PATH 找不到已安装的 Git，可以在 `projectGitExecutable` 指定本机可执行文件绝对路径；这个设置不安装 Git、不改 PATH、也不会发给对端。[Git 项目操作说明](../packages/dualtransfer/docs/PROJECT-COLLABORATION.md)

双方都就绪后才能收发；消息不增加另一端权限。详见[新版变更与验证](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.6)和[评估条款](../TRIAL-TERMS.md)。
