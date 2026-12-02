# DualTransfer：跨电脑 Agent 与 Git 项目协作

DualTransfer 是 DeepSeek Harness 的第三方插件。两台电脑配对、绑定后，可以交换会话消息、任务、进度和结果，也可以把项目的精确 Git commit 随任务交给另一端。macOS 和 Windows x64 使用同一个安装包。

## 0.2.5 有什么变化

- 两台电脑在同一局域网时，双方主动查找后可以直接申请配对；核对相同的对照码，由两端分别批准。手动邀请仍然可用。
- 解除设备配对后重新配对，两端各自明确确认绑定，仍有效的会话能恢复接收。另一端未就绪时会等待；旧任务不会在新配对中自动重派。
- 同一连接在后台刷新时，正在填写的设备地址、邀请和会话设置不会被清空。关闭协作只需点一次，界面会等原请求完成；一类已记录的关停中断可以在确认旧进程和原记录后继续收尾。

原有多会话关联和各目标的投递结果仍可用。Git 项目可以保留各自的分支，也可以先预览差异和冲突再汇入共同分支。发送任务或 Git 交接不会增加另一端权限，处理任务仍会消耗模型用量。

## 安装

在 DSH 的「插件」中安装或更新 `dsh-plugin-dualtransfer`；也可指定 `dsh-plugin-dualtransfer@0.2.5`，或选用 [GitHub Release](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.5) 的同版 TGZ。正常升级无需删除已有配对。

- [npm 0.2.5](https://www.npmjs.com/package/dsh-plugin-dualtransfer/v/0.2.5) · [安装与版本索引](market/README.md) · [Git 项目用法](packages/dualtransfer/docs/PROJECT-COLLABORATION.md)
- Node.js 24+；DSH `0.2.1-rc.2 || >=0.2.2-rc.1 <0.2.3-0`。仅 Git 项目协作另需 Git 2.38+。
- Windows x64 原有要求：build 22621+、`.NET Framework 4.8`、`C:\Windows` 及符合原权限要求的本地 NTFS。没有新增 Linux、Windows ARM64 或 Intel Mac 的实机支持声明。

## 试用与验证

0.2.5 是无预发布后缀的正式发行，许可仍为 **UNLICENSED 免费评估试用**，非开源、非生产用途。这里的 [运行包目录](packages/dualtransfer) 对应 Release 的预构建安装附件，不是完整私有开发工程。详见[评估条款](TRIAL-TERMS.md)。

Windows 实机测试由发布委托人完成；独立归档验证另用真实回环 TLS 覆盖重新配对后的会话绑定，Native 所有权为夹具。这两项都不代替实体双机和完整模型任务验收。发布包与交接的 0.2.5 原归档逐字节相同，大小与哈希见 Release 附件。

如果连不上，请在[反馈](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/issues)里附上两端实际加载的版本和失败阶段，不要发邀请、凭据或私有会话。旧版验证见 [项目协作记录](TEST-RESULTS-PROJECT3.md)、[Windows 记录](TEST-RESULTS-REBOOT3-WINDOWS.md)和[早期验证](TEST-RESULTS.md)，各自只适用于它们的版本。
