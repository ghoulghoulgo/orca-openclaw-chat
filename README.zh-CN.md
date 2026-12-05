# OpenClaw Chat for Orca

[English](README.md)

在 Orca 右侧栏里和你本机的 [OpenClaw](https://github.com/openclaw/openclaw) 智能体聊天——一个完整的对话窗口，加上日常真正用得上的管理页，不用离开 Orca。

面板使用**它自己的专属 OpenClaw 会话**（`agent:main:orca-panel`），不会和 OpenClaw 的 TUI、控制台抢主会话。想看别的会话（包括主会话），在「会话」页签里随时切换。

## 功能

- **顶部**：智能体名字（从你的网关读取，插件里不写死）、连接状态、当前模型、会话 token / 上下文用量。
- **输入区**（按官方控制台复刻）：
  - `+` 菜单：跳到技能 / 插件页、本会话的**联网搜索**开关（开 / 关 / 跟随默认）、图片附件（最多 6 张）。
  - **会话权限选择**（盾牌）：Agent default / Read only / Ask me / Auto-review / Full access（`permissionMode`）。
  - **模型选择**：带上下文大小和「默认」标记。
  - **强度滑杆**：拖动顺滑，松手吸附到模型支持的思考档位。
  - 输入框上沿可拖动调整高度；拖动时消息列表自动钉在底部。
- **命令审批卡**：只显示当前会话的审批——命令、工作目录、来源会话、申请时间，允许一次 / 总是允许 / 拒绝。别的会话的审批留在各自窗口里处理。
- **页签**：会话（列表 / 切换 / 新建 / 删除）、用量（提供商额度 + 各会话用量）、技能、插件、定时（列表 / 启停 / 立即运行 / 运行记录 / 新建 / 删除）、更多（频道、智能体、近期活动、只读配置——密钥在 worker 侧先打码再下发、网关日志）。
- **项目状态条**：如果你的智能体在它的工作区里维护 `project-status.json`，面板会在顶部下方显示一行摘要。
- 只渲染真正的对话：会话历史里的工具调用和工具结果不会变成聊天气泡。
- 界面自动跟随系统明暗主题，滚动条和原生控件同样跟随。

## 环境要求

- Orca ≥ 1.4.246，已开启插件。
- 本机运行着 OpenClaw 网关（2026.12.x），监听 `127.0.0.1:18789`，且已配置至少一个智能体。

## 安装

用 Orca 官方的 GitHub 安装方式装固定版本（会请你批准它申请的权限）：

```
orca plugin install ghoulghoulgo/orca-openclaw-chat@v0.2.20
# 把 Orca 打印的带 --approve 指纹的命令原样再跑一次
```

或走界面：Orca → 设置 → 插件 → Install plugin → Git repository，粘贴本仓库地址：`https://github.com/ghoulghoulgo/orca-openclaw-chat`。

插件以 `trusted-worker` 方式运行（在本机以你的用户权限执行）。Orca 按**版本标签**安装 Git 插件，所以本仓库每个 Release 都带 `v*` 标签。

装好后在侧边栏打开 **OpenClaw Chat** 面板。

以后更新：

```
orca plugin update --all
```

如果新版申请新权限或新增设置项，Orca 会提示更新需要批准并打印一条 `--approve` 命令，把它原样跑一次即可。设备身份和设置都在插件目录之外（`~/.openclaw-orca-chat/`），更新不会丢。

备选（开发文件夹方式）：从 Releases 下载 `openclaw-chat-vX.Y.Z.zip` 解压到固定目录，Orca → 设置 → 插件 → **Development folders…** 添加该目录（命令行：`orca plugin dev load <目录>`）；更新就是解压覆盖后重开面板。

首次连接时，worker 可能需要在 OpenClaw 控制台的 Devices 页里批准一次设备/权限——面板顶部会提示。

## 工作方式与安全

- 面板本身没有任何网络权限。联网的是一个受信任的 worker（Node，本仓库内），且只连 `ws://127.0.0.1:18789`。
- worker 用自己生成并持久化的 Ed25519 设备身份（存在 `~/.openclaw-orca-chat/`）完成网关握手签名；本机回环配对由网关自动批准。
- 网关令牌在运行时从 `~/.openclaw/openclaw.json`（`gateway.auth.token`）读取：不写进插件、不进日志、除了本地网关握手不发往任何地方。
- 申请的权限位：`operator.read`、`operator.write`、`operator.approvals`、`operator.admin`、`operator.cron`。「更多」页里的配置在 worker 侧先对 token/secret/password/api-key 类键名打码才下发面板。
- 诊断端点：`http://127.0.0.1:8792/health` 与 `/status`（不含消息内容和令牌）。worker 日志：`~/.openclaw-orca-chat/worker.log`。
- 无遥测，任何数据都不离开你的机器。

## 想让 OpenClaw 真正在 Orca 里帮上忙——先读这段

这个插件只是一个窗口。智能体能不能真正在 Orca 里帮你干活，取决于插件之外的两件事：

1. **注意它的工作区。** 智能体只能看到它的 OpenClaw 工作区和沙箱文件范围允许的东西。如果它的沙箱只挂了自己的工作区，你的 Orca 项目目录对它就是不存在的——它会聊得很欢，但连你说那个项目的一个文件都看不到。想让它干实事，先确认项目目录在它被允许访问的文件范围内（或者让它在宿主上走 `orca` CLI），并实际核对它到底能摸到什么。
2. **在聊天里给它讲清楚，并让它先探查。** 在对话里告诉它：你现在在 Orca 里做的是什么工作——哪个仓库/工作区、哪些终端和智能体在跑、目标是什么、现在进展到哪——然后让它先把现状探查清楚、汇报它看到了什么，再动手改任何东西。没有探查过你 Orca 里实际工作的智能体只是在陪聊；探查清楚真实的工作（工作树、在跑的会话、项目文件）之后，它才能真正成为 Orca 里的助手：派活、盯进度、回报结果。

另外注意：面板会话和主会话是两条独立对话——智能体的长期记忆文件是共享的，但实时上下文不共享，重要的事在每个窗口里都要交代到。

## 许可

MIT
