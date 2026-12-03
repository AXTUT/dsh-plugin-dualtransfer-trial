# DualTransfer：跨电脑 Agent 与 Git 项目协作

DualTransfer 是 DeepSeek Harness 的第三方插件。两台电脑配对、绑定后，可以交换会话消息、任务、进度和结果，也可以把项目的精确 Git commit 随任务交给另一端。macOS 和 Windows x64 使用同一个安装包。

## 0.2.6 有什么变化

- 在「消息历史 → 会话收发记录」中查看发出和接收会话的名称；群发按目标显示结果。收件完成后仍可回查新记录。升级前未被保存的内容不会补录。
- 修复 Windows 停止协作中途退出后，原进程的 PID 已被复用、插件却一直停在 `OWNER_PROCESS_REUSED` 的问题。插件核对旧进程身份和本地记录后可继续恢复，不终止其他进程，也不需要手动清锁或重绑。

同网查找、双方批准、重新配对后恢复有效会话接收，以及 Git 项目交接的用法不变。发送消息或任务不会增加另一端权限；处理模型任务仍会消耗模型用量。[0.2.5 的变更](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.5)可单独查看。

## 安装或更新

已配置社区市场的用户可去 DSH「插件 → 发现」搜 **DualTransfer**，默认安装版本取决于已发布的市场索引。原先从 npm 安装、详情有「版本」的用户可在那里检查更新，不必先在市场重新找插件。

- [GitHub Release 与同包 TGZ](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/releases/tag/v0.2.6) · [npm 版本页](https://www.npmjs.com/package/dsh-plugin-dualtransfer/v/0.2.6) · [安装与发布者索引](market/README.md) · [Git 项目用法](packages/dualtransfer/docs/PROJECT-COLLABORATION.md)
- Node.js 24+；DSH `0.2.1-rc.2 || >=0.2.2-rc.1 <0.2.3-0`。仅 Git 项目协作另需 Git 2.38+。
- Windows x64 原有要求：build 22621+、`.NET Framework 4.8`、`C:\Windows` 及符合原权限要求的本地 NTFS。没有新增 Linux、Windows ARM64 或 Intel Mac 的实机支持声明。

## 试用与验证

0.2.6 是正式发行，仍为 **UNLICENSED 免费评估试用**，非开源、非生产用途。这里的[运行包目录](packages/dualtransfer)对应 Release 的预构建安装附件，不是完整私有开发工程。详见[评估条款](TRIAL-TERMS.md)。

净包通过 6 组会话历史定向测试及 19 组 Windows 恢复模拟测试。开发方另报告用 Mac 实机检查了一次消息历史写入和发、收会话名称；本版未在 Windows 实机复验，未做实体双机验收。Release 附件保留原包字节及校验值。

如果连接失败，请在[反馈](https://github.com/AXTUT/dsh-plugin-dualtransfer-trial/issues)里附上两端实际加载的版本和失败阶段，不要发布邀请、凭据或私有会话。旧版验证见[项目协作记录](TEST-RESULTS-PROJECT3.md)、[Windows 记录](TEST-RESULTS-REBOOT3-WINDOWS.md)和[早期验证](TEST-RESULTS.md)，各自只适用于对应版本。
