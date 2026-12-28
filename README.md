# VulnSniper-AI

VulnSniper-AI 是一个面向 JavaScript/Node.js 项目的漏洞分析流水线。它先使用 CodeQL 对目标代码执行特定安全查询，再将告警切片交给 AI Agent 做二次研判，最后把结果落库、生成 Markdown 报告，并对高危漏洞发送飞书告警。

## 项目概览

- 静态分析引擎：CodeQL CLI + JavaScript 安全查询
- 二次研判：基于 OpenAI 兼容接口的多轮 AI Agent
- 结果存储：SQLite + SQLAlchemy
- 输出产物：SARIF、SQLite、Markdown 报告
- 告警方式：飞书 Webhook

当前主流程由 `main.py` 编排，依次执行以下步骤：

1. 创建工作区目录
2. 构建 CodeQL 数据库
3. 根据 `--client` 或 `--server` 参数执行对应清单中的特定 `.ql` 文件
4. 将初始结果交给 AI Agent 并发复核
5. 写入 SQLite
6. 生成 Markdown 报告
7. 对可利用且高危结果发送飞书告警

## 关键文件

- `main.py`：主入口，负责编排全流程
- `analyzer.py`：构建数据库并执行特定 CodeQL 查询
- `agent.py`：AI 研判逻辑
- `database.py`：SQLite 持久化
- `reporter.py`：Markdown 报告生成
- `alerter.py`：飞书告警
- `selected_queries_client.txt`：客户端查询清单
- `selected_queries_server.txt`：服务端查询清单
- `selected_queries.txt`：汇总总览，不直接作为运行入口
- `codeql-queries/`：自定义与裁剪后的 JavaScript 安全查询目录
- `codeql_repo/`：上游 CodeQL 仓库副本，提供查询依赖与参考实现

## 当前架构分析

### 优点

- 处理链路完整，从静态发现到 AI 复核、落库、报告、告警已经串通。
- 查询执行模式清晰，适合“只检测特定漏洞”的使用方式。
- 已经具备原型污染、DOM XSS、SSRF、命令执行、路径穿越等常见 JS 漏洞基础规则。

### 当前问题

- `codeql-queries/codeql-pack.yml` 原先为空，导致自定义查询目录无法稳定编译；现已补成合法 pack。
- 之前只有单一 `selected_queries.txt` 入口，客户端与服务端规则没有分模式执行；现已拆分为独立清单。
- `postMessage` 接收端 `origin` 校验规则已存在，但之前未纳入默认执行清单。
- 项目 Python 模块中同时存在脚本式入口和包内相对导入，直接运行时有兼容性问题；现已统一为脚本模式可用的导入方式。
- 密钥、模型地址和外部工具路径只写在本地 `.env`。仓库里只有 `.env.example`。

## CodeQL 规则现状评估

### 1. 当前规则是否完善

结论：基础覆盖已有，但还不算完善，更准确地说是“上游规则很多，默认启用不完整，自定义补盲不足”。

- 现有查询目录中已经包含较完整的上游 JavaScript 安全规则副本。
- 真正执行哪些规则由 `selected_queries_client.txt` 或 `selected_queries_server.txt` 决定，因此覆盖面取决于清单，而不是仓库里“有没有文件”。
- 当前模式适合定向检测，但必须把关心的漏洞对应 `.ql` 文件显式加入清单。

### 2. 硬编码规则

现状：

- 已有 `Security/CWE-798/HardcodedCredentials.ql`
- 它更偏向“硬编码凭据流入已知敏感 API”的检测
- 对任意变量/配置对象中的可疑 secret 字面量发现能力不足

本次新增：

- `Security/CWE-798/HardcodedSecretAssignment.ql`

新增规则作用：

- 检测敏感命名变量或对象属性，例如 `password`、`secret`、`token`、`apiKey`
- 在这些位置直接赋值字符串字面量时报警
- 过滤明显占位值，例如 `example`、`dummy`、`changeme`

适用价值：

- 补足官方规则对“未流入已知 sink 的硬编码 secret”的发现能力
- 更贴近实际项目中的配置泄露问题

### 3. postMessage 规则

现状：

- 已有 `Security/CWE-201/PostMessageStar.ql`
- 已有 `Security/CWE-020/MissingOriginCheck.ql`
- 但此前两者没有同时进入默认执行清单，所以你会感觉“没看到规则”

本次调整：

- 已将 `PostMessageStar.ql` 纳入执行清单
- 已将 `MissingOriginCheck.ql` 纳入执行清单
- 新增 `Security/CWE-201/PostMessageBroadTargetOrigin.ql`

新增规则作用：

- 识别 `postMessage` 第二个参数为动态表达式的情况
- 识别宽泛目标域，例如 `*`
- 识别可疑的动态拼接/模板构造目标域

这样一来，`postMessage` 相关风险会形成三层覆盖：

1. 敏感数据发送到不受限窗口
2. 接收端未校验 `event.origin`
3. 目标域设置过宽或动态构造

### 4. 原型污染规则

现状：

- 已有 `PrototypePollutingAssignment.ql`
- 已有 `PrototypePollutingMergeCall.ql`
- 已有 `PrototypePollutingFunction.ql`

说明：

- 这一块其实是当前仓库里覆盖最强的方向之一
- 之前主要问题不是“完全没有”，而是启用不全、补盲不够

本次增强：

- 已将 `PrototypePollutingMergeCall.ql` 加入执行清单
- 已将 `PrototypePollutingFunction.ql` 加入执行清单
- 新增 `Security/CWE-915/PrototypePollutionUnsafePropertyName.ql`

新增规则作用：

- 追踪远程可控数据流向动态属性名
- 当属性名可能为 `__proto__`、`constructor`、`prototype` 时报警
- 用来补强现有规则对危险属性名直达写入的发现

增强后的原型污染检测思路如下：

1. 检测直接原型污染赋值
2. 检测危险 merge 调用
3. 检测自研递归 merge/clone 工具函数
4. 检测用户输入直接控制危险属性名

## 当前启用的特定漏洞查询

项目仍然保持“只检测特定漏洞”的模式，并已按运行参数拆分：

- `--client`：加载 `selected_queries_client.txt`
- `--server`：加载 `selected_queries_server.txt`

当前重点规则包括：

- DOM XSS
- 命令执行 / 代码执行 / 动态导入加载
- CLI 输入影响运行环境、路径与反序列化
- 原型污染
- `postMessage` 发送端与接收端风险
- 硬编码凭据、硬编码密钥、敏感信息泄露
- 构建产物中的敏感信息泄露
- 配置文件中的密码
- 命令执行 / 代码执行
- 环境变量注入
- SSRF
- SQL 注入
- 路径穿越
- 不安全反序列化
- Zip Slip
- 硬编码凭据

## 安装

Python 3.11。一条命令会新建 `.venv`，安装 Python 依赖，并按当前系统下载 CodeQL、查询库、httpx 和 rapiddns-cli。SourceMapX 已经在 `tools/sourcemapx/`。装完后把这几个工具的路径写进 `.env`。

```bash
# Linux / macOS
./setup_env.sh
source .venv/bin/activate

# Windows
py -3 deploy\install.py
.venv\Scripts\activate
```

已经用 conda 时，可以跳过虚拟环境，只下载工具：

```bash
conda env create -f environment.yml && conda activate vulnsniper-env
python deploy/install.py --no-venv --skip-pip
```

安装脚本会：

- 创建 `.venv`（容器构建用 `--no-venv`，装进镜像自己的 Python）
- 下载对应平台的 CodeQL CLI 到 `codeql/`（Linux amd64/arm64、macOS、Windows amd64）
- 浅克隆 `codeql_repo/` 作为查询 search path，不覆盖 `codeql-queries/`
- 把 httpx 和 rapiddns-cli 放到 `tools/bin/`（该目录不提交）
- `pip install -r requirements.txt`
- 把 `CODEQL_CLI`、`HTTPX_BIN`、`RAPIDDNS_CLI`、`SOURCEMAPX_PY` 写入 `.env`
- 跑一遍版本和导入检查，失败则安装不算完成

`codeql/`、`codeql_repo/`、`tools/bin/` 都在 `.gitignore` 里，装好后留在本机。只看会下载什么、不真正下载：`python deploy/install.py --plan`。

## 部署

Linux 容器从仓库根目录构建。镜像里会执行同一次安装，所以构建会下载 CodeQL。

```bash
cp .env.example .env
docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml run --rm scan main.py /src --client
```

把要扫的源码挂进容器，例如 `-v "$PWD/sample:/src:ro"`。`output/`、`targets/`、`sourcemap_output/` 映射回本机。仪表盘是本机 HTTP：`http://127.0.0.1:8788/`。

本地配置：

```bash
cp .env.example .env
```

`LLM_API_KEY` 为空时，CodeQL 扫描和报告仍会完成，AI 研判记为不可用。飞书留空则不发告警。Jev 的 `TYPESAFE_API_KEY`、`JEV_MODEL`、`JEV_RISK_THRESHOLD` 写在 `.env` 里，默认密钥为空，不参与 CodeQL 扫描。

## 扫描本地源码

项目名取源码目录的最后一层名字。

```bash
python main.py <source_dir> --client
python main.py <source_dir> --server
python main.py <source_dir> --all
```

默认引擎是 CodeQL。安装不会配置 Trailmark。

输出：

- `output/<project>/<timestamp>/codeql-db`
- `output/<project>/<timestamp>/vuln_results.db`
- `output/<project>/<timestamp>/Vulnerability_Report.md`

飞书只在 `FEISHU_WEBHOOK_URL` 非空，且结论为 `locally_verified` 或 `structurally_verified` 时发送。

## 在线采集管线

`batch_scanner.py` 按这个顺序处理 `in_scope_domains.txt` 里的根域：

1. `rapiddns-cli` 枚举子域，写出 `targets/<domain>_subdomains.txt`。超过搜索上限时改走 export。`out_scope_domains.txt` 里的域名会被丢掉。
2. ProjectDiscovery `httpx` 探测存活 URL，只保留 200/301/302，写出 `targets/<domain>_http.txt`。
3. `SourceMapX.py` 把页面里的 source map 还原到 `sourcemap_output/`。
4. 对每个还原目录执行 `python main.py --client`。

`./setup_env.sh` 会把 httpx 和 rapiddns-cli 装进 `tools/bin/`。SourceMapX 用仓库里的 `tools/sourcemapx/SourceMapX.py`。不设置下面几项时，程序会用这些默认位置；要换成本机别的二进制再写进 `.env`：

```bash
# RAPIDDNS_CLI=
RAPIDDNS_API_KEY=
# HTTPX_BIN=
# SOURCEMAPX_PY=
```

`RAPIDDNS_API_KEY` 也可以不写在 `.env`，改放 `~/.rapiddns.yaml` 的 `api_key`。RapidDNS 的搜索接口单次最多约 1 万条；目录更大时脚本会改用 export。

```bash
python batch_scanner.py -i in_scope_domains.txt -o out_scope_domains.txt
```

已有子域或 HTTP 结果时默认跳过。要重跑：`--force-enum`、`--force-httpx`、`--force-sourcemap`。只跑后半段：`--skip-enum --skip-httpx`。

## 后续建议

- 继续沿着“非 Web 远程输入”补 CLI / 插件 / 配置驱动型规则
- 优先把“新增规则”做成自定义补盲，把已有上游规则作为清单扩容，避免重复造轮子
- 对存在隐式 experimental 依赖的规则先做依赖梳理，再决定是否纳入自定义包，避免引入不可独立编译的查询
- 默认清单优先保留更贴近漏洞赏金的可利用漏洞类型，弱化偏配置、偏合规、偏低利用价值的规则
- 为 `client` 和 `server` 两套清单继续补充更细粒度的专题版本
- 若后续继续增强硬编码检测，可补 JWT secret、私钥块、连接串等更细粒度规则
- 若继续增强原型污染，可进一步细化 `constructor.prototype` 链式场景与框架特定 merge 模式
