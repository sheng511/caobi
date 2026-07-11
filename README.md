# 大胜顶尖模型站 - 部署指南

> 部署目标：**Vercel**（已配置 serverless 入口 `api/index.js` + `vercel.json`）
> 数据库：**Postgres**（Vercel 自带 Storage，免费额度，无需额外账号）

## 一、Vercel 部署步骤

### 1. 开启 Postgres 数据库（必须，否则数据无法持久化）
1. 打开 Vercel 项目 → **Storage** 标签
2. 点击 **Create** → 选择 **Postgres** → 创建
3. 创建后 Vercel 会自动注入环境变量 `POSTGRES_URL`（无需手动复制）

### 2. 配置环境变量
在 **Settings → Environment Variables** 添加：
| 变量名 | 值 | 说明 |
|--------|-----|------|
| `JWT_SECRET` | 任意随机字符串（建议32位以上） | JWT 签名密钥 |

（`POSTGRES_URL` 由 Storage 自动注入，不用手填）

### 3. 部署
- 推送代码到 Git，Vercel 自动检测 Node.js
- 无需构建命令，`vercel.json` 已配置所有路由重写到 serverless 函数
- 部署完成后访问根域名即可

### 4. 初始化
- 管理员: `dasheng` / `511417`（首次启动自动创建）
- 访问 `/admin` 进入管理后台
- 先在「模型管理」添加 AI 模型
- 再在「激活码管理」生成激活码

---

## 二、本地运行（开发调试）

本地也需要一个 Postgres（可直接用 Vercel Postgres 的 `POSTGRES_URL`，从任何机器都能连）：

```bash
npm install
export POSTGRES_URL="postgresql://..."   # 你的 Postgres 连接串
export JWT_SECRET="dev-secret-123"
node server.js
# 访问 http://localhost:3000
```

> 注意：本项目已不再使用本地 SQLite，本地和线上都走 Postgres。

---

## 三、功能清单

### 前台（普通用户）
- 注册/登录（不支持找回密码）
- 多会话管理（新建/切换/删除/重命名）
- SSE 流式对话
- Markdown + 代码高亮渲染
- 图片/文件上传（内存读取，转发给多模态模型）
- 消息复制、对话导出（Markdown）
- 模型选择（带图标）
- 激活码激活

### 用户设置（左下角）
- 基本资料（昵称、头像、修改密码）
- 系统提示词设置
- 数据管理（清空对话、查看账号信息）
- 关于页面

### 激活系统
- 激活码格式: DASHENG-XXXX-XXXX-XXXX
- 时长选项: 30天/90天/180天/365天
- 未激活永久有效，激活后从激活日期开始倒计时
- 价格: 2元/月，24元/年
- 联系方式: QQ 3825645267

### 管理后台
- 仪表盘（用户/会话/消息/模型/激活码统计）
- 模型管理（增删改查 + **连接测试**，自动匹配 SVG 图标）
- 用户管理（查看/禁用/取消激活）
- 激活码管理（批量生成/复制/废除/删除）
- 对话监控（查看所有用户对话/删除）

---

## 四、技术栈
- 后端: Node.js + Express（Vercel Serverless Functions）
- 数据库: **Postgres**（`pg` 驱动，Vercel Storage）
- 前端: 原生 HTML/CSS/JS
- 认证: JWT
- 流式: SSE (Server-Sent Events)
- 文件上传: Multer（memoryStorage）
- Markdown: marked.js + DOMPurify + highlight.js (CDN)

---

## 五、Vercel 已知限制
- **函数超时**：Hobby 版函数最长 60 秒（`vercel.json` 已设 `maxDuration: 60`）。超长对话可能在 60 秒处被截断，建议升级 Pro 或控制单次回复长度。
- **数据库**：必须用 Postgres（Vercel 无持久磁盘，本地 SQLite 无法保存）。
- **上传体积**：受 Vercel 网关请求体限制（约 4.5MB），大文件可能出现问题。

---

## 六、Railway 部署（同样支持，更契合本架构）

本仓库**同时兼容 Vercel 与 Railway**，无需改代码。Railway 跑的是常驻 Node 进程 + 持久磁盘，比 Vercel serverless 更贴合原始设计，且无 60 秒函数超时。

### 部署步骤
1. Railway 新建 Project → Deploy from GitHub（选本仓库）
2. 添加 Postgres 插件（Railway 自带，自动注入 `DATABASE_URL`）
3. 在 Variables 中设置：
   - `POSTGRES_URL` = 上面 `DATABASE_URL` 的值（代码已同时兼容 `DATABASE_URL`，二选一即可）
   - `JWT_SECRET` = 随机字符串（**必须**，未设置应用会启动失败）
4. 自动 `npm start` 部署，`railway.json` 已配置健康检查 `/login`

### 与 Vercel 的差异
- Railway 自动注入 `DATABASE_URL`，Vercel（Neon）注入 `POSTGRES_URL` —— 代码两者都认
- Railway 无函数超时限制，长对话流式输出更稳
- `api/index.js` 与 `vercel.json` 在 Railway 下被忽略，无副作用

