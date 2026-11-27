# DTFS NAS 设计契约

功能型文件管理工具，面向 CI 操作者。按 dev-web 与 frontend-craft 的产品界面规范采用明亮、紧凑的列表，不使用营销页视觉技能。React + MUI，令牌集中 theme.ts，独占 owner 为 frontend agent。

## 布局

桌面：左侧可折叠导航（文件、传输、快照、状态、帮助），右侧顶部合并标题/用户/退出；第二行面包屑与路径表单、刷新/新建/上传。内容采用文件表格：名称、类型、大小、权限、修改时间、操作。权限与 clone/rename 对话框不改变列表路由。窄屏侧栏变顶部折叠导航，表格容器内横滚，主要操作保持可见。

## 路由与状态

/login 表单 username/password，回跳仅接受同源应用内部路径。/files/default?path=/&q=&page= 页面源于 URL，筛选和分页可分享，back/forward 保留。/transfers 展示本次页面会话上传队列；/snapshots/default 展示服务端快照；/status 展示实时键值统计；/help 文档链接。各页面非空标题和 favicon；未知路由提供恢复链接。

加载显示进度；空态提供新建/上传；错误保留准确路径输入及重试；权限拒绝明确；超大目录显示准确路径访问入口，不假空。上传 pending/uploading/accepted/durable/error/cancelled 状态分别表达。上传采用 begin/part/commit staging，完整摘要验证后发布；取消清理 staging，已发布版本无法撤回。跨刷新保存有界非秘密元数据，重选文件并复核摘要后续传。下载票据限定同源，交浏览器原生流式下载。

## 组件与接口

ApiClient 管理 bearer 和 JSON RPC；AuthProvider 仅 sessionStorage 持续刷新会话；续传元数据单独按用户保存在 localStorage，禁止含 token；FilePage 负责 list 和 mutations；TransferProvider 固定单个流式传输与 1 MiB 块；Dialog 表单提供真实后端字段。所有修改异常显示 server errno，不模拟成功。后端负责用户权限与生产测试身份禁用。

## UC-022 映射

A1 /login 真实表单、回跳、刷新、退出、生产拒绝；A2 文件/目录分块上传、取消、跨刷新重选原文件续传、独立下载校验；A3 列表的 rename/delete/ACL/clone/snapshot，以及 snapshot 恢复到新路径；A4 loading/empty/error/forbidden/目录阈值、URL 恢复、键盘；A5 /help、真实文档下载与文本文件名。

Vitest 验证路径、base64、错误映射和上传状态；Playwright 只对真实服务，由独占节点集中运行，trace/video/screenshot 关闭，无 retries。凭据由 DTFS_TEST_USERNAME/PASSWORD 传入原生 setter，不持久化测试 storageState。必需生产负向目标缺失时 fail closed，不能 skip。
