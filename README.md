# DualTransfer：跨电脑 Agent 与 Git 项目协作

DualTransfer 是 DeepSeek Harness 的第三方插件。配对、绑定后，两端可以交换会话消息、任务、进度和结果，也可以把项目的精确 Git commit 随任务交给对端。macOS 和 Windows x64 使用同一个安装包。

## 0.2.17 有什么变化

- 修复 DSH 0.3.0 和 0.4.0 RC 启动时找不到 `Session` 导出的问题。插件使用临时内存会话自检消息来源，不打开已保存的会话。
- 新版 Web 管理面板使用宿主本机浏览器登录，需在回环地址运行；桌面版走独立的桌面登录。远程访问或 API 凭据不能代替本机登录。升级不要求重新配对。

同一局域网可用六位码发起配对，双方核对后分别批准。接收消息不会增加对端权限，使用模型处理任务仍会消耗模型用量。[配对、会话关联和历次变更](packages/dualtransfer/README.md) · [Git 项目协作](packages/dualtransfer/docs/PROJECT-COLLABORATION.md)

## 安装或更新

在 DSH「插件 → 添加插件」中输入 `dsh-plugin-dualtransfer`，核对发布者后安装并启用。原先从 npm 安装、详情有「版本」的用户可在那里检查更新。已配置社区市场的用户也可以在「插件 → 发现」搜 **DualTransfer**，默认版本取决于市场索引。

- [GitHub Release 与同包 TGZ](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.17) · [npm](https://www.npmjs.com/package/dsh-plugin-dualtransfer) · [安装与发布者索引](market/README.md)
- DSH `0.2.1-rc.2 || >=0.2.2-rc.1 <0.2.3-0 || >=0.3.0-rc.1 <0.3.1-0 || >=0.4.0-rc.1 <0.4.1-0`。插件需要 Node.js 24+，使用 CLI 时须同时满足宿主要求；本轮 0.3 和 0.4 RC 需要 `^24.22.3 || >=26.13.1`。项目协作另需 Git 2.38+。
- Windows 仅限 x64：Windows 10 22H2（build 19045）或 Windows 11 22H2（build 22621）及更新版本。需 .NET Framework 4.8、`C:\Windows` 和符合权限要求的本地 NTFS。使用多设备配对记录后，不要降级到不支持该格式的旧版。

## 试用与验证

本版为 **UNLICENSED 免费评估试用**，非开源、非生产用途。[运行包目录](packages/dualtransfer)对应 Release 的预构建安装附件，不是完整私有开发工程。详见[评估条款](TRIAL-TERMS.md)。

本轮在 macOS arm64 的隔离环境验证了 DSH 0.2.2-rc.5、0.3.0-rc.1 至 rc.5、0.4.0-rc.1 的受管安装、启动、连接面板和诊断，另用六个新版的官方桌面认证模块验证本机请求。未做实体双机传输、Windows 实机或完整桌面安装包测试。

如果连接失败，请在[反馈](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/issues)里附上两端实际加载的版本和失败阶段，不要发布邀请、凭据或私有会话。旧版验证见[项目协作记录](TEST-RESULTS-PROJECT3.md)、[Windows 记录](TEST-RESULTS-REBOOT3-WINDOWS.md)和[早期验证](TEST-RESULTS.md)，各自只适用于对应版本。
