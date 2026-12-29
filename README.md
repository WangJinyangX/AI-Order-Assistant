# AI 点餐助手

[![CI](https://github.com/WangJinyangX/AI-Order-Assistant/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/WangJinyangX/AI-Order-Assistant/actions/workflows/ci.yml)
[![Security](https://github.com/WangJinyangX/AI-Order-Assistant/actions/workflows/security.yml/badge.svg?branch=master)](https://github.com/WangJinyangX/AI-Order-Assistant/actions/workflows/security.yml)

**“25 元以内，帮我搭配一份饭和一杯柠檬水，算上包装费。”** 配置模型后，登录校园点餐页，选择到店自提，就可以用默认菜单试试这句话。AI 查询校区菜单，调用 Java 报价工具，列出各店商品、费用和预计用时。你可以继续提要求、选择组合加入购物车，也可以自己选菜。

顾客可以跨店选菜、自提或等骑手配送。商家分店接单备餐，平台调度骑手，骑手核验交接。Python Agent 负责对话，Java 服务核验价格、库存和权限。**只有顾客能在页面确认下单和支付。** 本地演示默认模拟支付与退款，图片保存在本地。

如果加购时网络中断，开发候选 v0.5.0 会说明哪些写入还不能确认，并重新读取服务端购物车里的实际数量。它不会自动再加一份、沿用失效报价或代你下单。若另一设备同时改了数量，以重新读到的购物车为准；结算前仍需重新确认。[交易结果与边界](docs/campus-commerce.md)

**当前已发布的 v0.4.1 安装入口** · [Release 与对应源材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.4.1) · [Gateway 镜像](https://github.com/WangJinyangX/AI-Order-Assistant/pkgs/container/ai-order-assistant-gateway) · [Agent 镜像](https://github.com/WangJinyangX/AI-Order-Assistant/pkgs/container/ai-order-assistant-agent)。

[快速开始](#快速开始) · [体验第一笔订单](#体验第一笔订单) · [AI 点餐如何工作](#ai-点餐如何工作) · [上线准入](docs/production-readiness.md) · [更多文档](#更多文档)

![顾客在校园点餐页选择校区，填写口味与预算，查看可直接使用的提问示例](docs/screenshots/v0.3.0-ai-desktop.png)

*顾客首页 · v0.3.0 候选实拍。图中是另一组 30 元配送需求的输入草稿，v0.4.1 沿用相同的页面代码。*

## AI 点餐实拍

**30 元内怎么跨店搭配？** 在这组合成菜单中，青禾饭堂的花生饭和茶间的奶茶分别报价 12 元和 10.50 元，含费预计实付 **22.50 元**。报价通过时还没有预留库存。点击加购后 Java 会重新核价，下单和付款仍由顾客确认。

下图与上方首屏来自同一次真实模型验收。想自己试一遍，可以用开头的 25 元自提问题，默认演示店提供柠檬水和酸梅汤。模型暂时不可用时，仍可手动选菜和结算。[手机与平台实拍](#页面预览) · [截图验收记录](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/docs/verification/2026-12-12-v0.3.0.md)

![AI 查询搭配后的商品、费用、预计用时和加购入口](docs/screenshots/v0.3.0-ai-recommendation.png)

## 核心能力

| 场景 | 已实现能力 |
|---|---|
| AI 点餐 | 按口味和预算推荐，支持优先同店或更快履约；Java 核价，选定方案后可一键加购 |
| 顾客点餐 | 匿名浏览、跨店搜菜与比价、弱网结算恢复、按店追踪、复购预检和售后预估 |
| 商户与配送 | 接单备餐、规格售罄和恢复、骑手任务分组、交接码核验、异常备注与人工改派 |
| 资金与通知 | 本地模拟或微信服务商合单、异步退款、查单与对账、站内通知及可选短信 |
| 账号与媒体 | 验证手机号、密码找回、菜品／店铺图片、按订单权限访问售后凭证 |

## AI 点餐如何工作

以“25 元以内，帮我搭配一份饭和一杯柠檬水”为例。

1. **确定点餐条件。** Java 从登录会话和页面选择确定顾客、校区、地址及取餐方式。校园 Agent 只能在这些条件下调用已开放的工具，近期对话按同一组条件隔离。
2. **搜索并核价。** Agent 提取预算和商品需求，Java 在可售菜单中搜索组合，核算商品、包装和配送费用。也可以直接在页面输入预算和关键词，跳过模型。
3. **由顾客决定是否加购。** 推荐不会改动购物车。点击方案加购时，Java 复核履约条件、商品版本和库存。用文字要求加购时，Agent 还会检查写入意图，工具数量与已识别的目标数量冲突时会请顾客澄清。创建订单和支付始终需要顾客在页面确认。

Compose 部署通过 Redis 共享请求频率和每日额度。对话超时前已完成的加购可能已经生效，重试前请先核对购物车。校园回归覆盖 12 个场景，常规 CI 使用固定响应，真实模型单独验收。[工具与权限](docs/campus-commerce.md#ai-与权限) · [预算与降级](docs/operations.md#ai-预算与降级) · [v0.4.1 验收记录](docs/verification/2026-12-27-v0.4.1.md)

## 版本与验证

[v0.4.1 验收记录](docs/verification/2026-12-27-v0.4.1.md)包含 Java 260 项、Agent 184 项、合成并发交易 15 项和多角色业务 34 项。真实模型验收通过 12 个场景的 90 项检查，32 次请求中收到 31 次响应，另一次未响应，重试成功。生产渠道需[另外验收](docs/production-readiness.md)。已有数据使用 Flyway V11，升级前请先[独立验证恢复](docs/distribution.md#当前布局的已有数据升级)。

## 快速开始

首次体验优先使用 **v0.4.1 正式应用镜像**，不需要安装 Java、Python、MySQL 或模型密钥。按预算查组合、菜单点餐、下单和模拟支付无需模型；自然语言点餐才需要配置模型。

| 路线 | 使用条件 |
|---|---|
| 正式应用镜像（以下步骤） | Windows Docker Desktop 的 Linux/amd64 模式、Git、支持覆盖标签 !reset 的 Compose |
| Linux、源码构建或调试 | [Linux 正式镜像入口](docs/distribution.md#linux)、[源码 Docker 与宿主开发](docs/operations.md#启动与配置) |
| 跨店、商户与骑手完整演示 | [独立多角色场景](#一次准备完整多角色演示可选)，需要源码构建，不影响默认日常环境 |

### 1. 前置条件

启动 Docker，空出本机 `9090`（应用）及 `19091`（监控）。镜像为 Linux/amd64，Windows Docker Desktop 下实际验证；macOS、ARM64 及模拟架构不在本版已验收范围。以下仅用于全新目录、空业务卷且没有同名 `ai-order-assistant` Compose 项目的环境；已有项目或数据请按[升级与恢复](docs/distribution.md#当前布局的已有数据升级)操作。

### 2. 获取源码

在 PowerShell 中获取同版标签，在仓库根操作：

```powershell
if (Test-Path -LiteralPath './AI-Order-Assistant') { throw 'Use a new checkout directory' }
git clone --branch v0.4.1 --depth 1 https://github.com/WangJinyangX/AI-Order-Assistant.git
if ($LASTEXITCODE -ne 0) { throw 'Source checkout failed' }
Set-Location -LiteralPath './AI-Order-Assistant' -ErrorAction Stop
.\scripts\operations\initialize-env.ps1 -EnvPath .env
if ($LASTEXITCODE -ne 0) { throw 'Configuration initialization failed' }
```

该脚本补全私有 `.env` 和独立随机密码。保留 `DEMO_SEED_ENABLED=true` 加载演示菜单。已有配置不可覆盖，密码和密钥不提交。各字段见 [.env.example](.env.example)。

镜像摘要在源码标签发布后核定。检出标签后，请继续使用本页下方的命令或 [v0.4.1 发布说明](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.4.1)中的值。标签内的 README 保留了上一版示例。

### 3. 启动

使用同版 Release 的两个实际正式仓库摘要（不是本地 image ID），仅配套服务从同标签源码构建；Gateway 与 Agent 不重新构建。

```powershell
$revision = git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $revision -cne '865ace670a2cee749eca21d1006d86e8750533eb') {
    throw 'Source revision differs from v0.4.1'
}
$env:APP_REVISION = $revision.Trim()
$env:RELEASE_GATEWAY_IMAGE = 'ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:245cc4b64e9104694324c974ff8caad752d70688f4dcf624fe0344f278b10b92'
$env:RELEASE_AGENT_IMAGE = 'ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:99f16e57627a40119ceea9f668737b3ca160fa7ce6c9188e55f45984bc82482f'
$compose = @('compose', '--env-file', '.env', '-p', 'ai-order-assistant',
             '-f', 'compose.yaml', '-f', 'deploy/compose/published.yml')
docker @compose config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Invalid deployment configuration' }
docker @compose pull gateway agent
if ($LASTEXITCODE -ne 0) { throw 'Application image pull failed' }
docker @compose build mysql redis prometheus
if ($LASTEXITCODE -ne 0) { throw 'Infrastructure build failed' }
docker @compose up -d --wait --no-build --pull never
if ($LASTEXITCODE -ne 0) { throw 'Startup failed; inspect Compose logs' }
docker @compose ps --all
```

五个常驻服务（Gateway、Agent、MySQL、Redis、Prometheus）正常、一次性 `migrate` 成功退出才算启动成功。保留已使用的同版摘要和 Compose 参数，以后停止或继续使用时不重新构建。[正式镜像完整流程](docs/distribution.md#当前布局的正式镜像启动) · [日常直接启动](docs/distribution.md#已有容器的日常直接启动) · [源码构建](docs/operations.md#启动与配置) · [历史版本](https://github.com/WangJinyangX/AI-Order-Assistant/releases)。

### 4. 访问并登录

Gateway 的[就绪检查](http://localhost:9090/actuator/health/readiness)返回 `UP` 后，打开校园点餐页面。Prometheus 默认在 `http://localhost:19091/`。

| 角色 | 访问地址 | 本地演示账号 |
|---|---|---|
| 顾客（推荐从这里开始） | [校园点餐](http://localhost:9090/campus/) | `demo`，密码见本地 `.env` 的 `DEMO_CUSTOMER_PASSWORD`；也可在页面注册 |
| 商家 | [商户后台](http://localhost:9090/admin/) | 用平台管理员账号开通商户后，使用为该商户设置的店主账号 |
| 店员 | [商户后台](http://localhost:9090/admin/) | 由店主创建；处理本店订单并切换规格售罄状态，定价、库存数量和配送规则由店主维护 |
| 平台管理员 | [平台后台](http://localhost:9090/platform/) | 查看本地 `.env` 中的 `PLATFORM_ADMIN_USERNAME` 和 `PLATFORM_ADMIN_PASSWORD` |
| 骑手 | [骑手任务](http://localhost:9090/rider/) | 由平台创建账号并授权服务校区 |
| 原单店顾客 | [单店助手](http://localhost:9090/chat/) | 与校园顾客共用账号 |

全新部署默认提供“默认校区”、一家演示店及菜单，可先完成单店点餐。**默认启动不会生成完整多角色场景**；想直接展示跨店、优惠和配送，使用下方独立演示命令。自行配置时，先在平台后台开通更多商户，再由商家配置商品和服务校区；跨校区服务需要明确开启。

开启演示种子的全新数据库可使用 `demo`。平台初始化可能先创建管理账号，此时默认演示店没有 `admin` 店主。`DEMO_OWNER_PASSWORD` 适用于已生成的演示店主，或升级时仍在使用旧公开弱密码的演示账号。Windows 启动脚本生成独立随机密码。`.env` 包含私密配置，请勿提交或分享。公网部署前请按 [安全部署说明](docs/operations.md#公网与认证) 关闭演示种子并启用 HTTPS。

## 体验第一笔订单

建议先使用**到店自提**走完流程，之后再体验配送和骑手功能：

1. 在 [校园点餐](http://localhost:9090/campus/) 用演示顾客登录，选择“默认校区”，在“收货与校区”将“取餐方式”设为“到店自提”，再进入“选店点餐”选择演示店。若使用配送，先展开“管理 / 添加收货地址”，保存并选择当前校区的地址。
2. 从菜单加入商品；有过敏需求时，先勾选具体过敏原并点击“确认本店过敏约束”。跨店需逐店确认，未保存的选择会阻止继续加购和报价。
3. 在购物车勾选需要结算的店铺，点击“计算所选店铺报价”，核对商品、费用和优惠，再点击“确认本次报价并创建订单”。首次体验可以不使用优惠券或预约。
4. 在“我的订单”中点击“统一模拟支付”，需在创建订单后十分钟内完成。刷新页面后，可在同一笔订单中看到支付结果。

要继续体验接单和取餐核验，请先在[完整多角色演示](#一次准备完整多角色演示可选)中下单，或在默认环境自行开通商户、配置商品和校区后向该店下单。用相应店主账号登录商户后台（[独立演示](http://127.0.0.1:19092/admin/) 或 [默认环境](http://localhost:9090/admin/)），在“校园订单与配送”中依次点击“确认接单”“开始制作”“备餐完成”。顾客在订单中查看本人取餐码，商家输入该码并点击“核验自提”。

## 项目结构

| 目录 | 去哪里找什么 |
|---|---|
| `java-gateway/` | 业务接口、交易规则、静态页面、数据库迁移和 Java 测试 |
| `agent-service/` | Python Agent 编排、工具、FAQ、单元测试和模型评测 |
| `compose.yaml` | 当前唯一默认 Compose 入口 |
| `deploy/docker/` | MySQL、Redis、Caddy、Prometheus、Alertmanager 独立构建上下文 |
| `deploy/compose/` | Compose 场景覆盖、运行配置、备份脚本和 CI 配置 |
| `scripts/` | 启动辅助、巡检与系统验证，按[脚本索引](scripts/README.md)选择 |
| `load/` | k6 压测场景 |
| `docs/` | 业务说明、运维、截图与验收记录 |
| `.github/` | CI、依赖与镜像扫描、分发验证和手动模型评测 |

Java 使用 Spring Boot 和 Spring Security，Python 使用 FastAPI，校园对话按工具调用循环编排，单店对话使用 LangGraph，数据存储使用 MySQL 和 Redis。前端为 Java 直接提供的原生 HTML、CSS 和 JavaScript。

```mermaid
flowchart LR
    Browser[顾客／商户／平台／骑手] --> Proxy[Caddy：公网HTTPS]
    Proxy --> Java[Java：页面、身份及业务规则]
    Java --> MySQL[(MySQL：业务与后台任务)]
    Java --> Redis[(Redis：缓存与额度)]
    Java --> Agent[Python Agent]
    Agent -->|受限业务工具| Java
    Agent --> Redis
    Agent --> Model[已配置的模型服务]
    Java --> Providers[微信／短信／OSS／高德]
```

本地模式直接访问 Java，公网模式由 Caddy 提供入口。外部能力按配置启用，Agent 不直接操作业务数据库。持久化后台任务和第三方网络调用的边界见[项目结构](docs/project-structure.md)。

Caddy 与监控镜像使用固定来源和修补后的 Go 依赖构建，MySQL、Redis 也使用项目维护的运行镜像。构建、许可材料、完整严重级别扫描与保留数据的更新边界见[安全镜像说明](docs/security-runtimes.md)。

从页面的“计算所选店铺报价”跟到 Java 结算事务，可沿着[项目结构与阅读顺序](docs/project-structure.md#java从页面到交易)逐步阅读。

## 可选体验

### 开启 AI 对话（可选）

**不配置模型也能完成菜单点餐、报价、下单和模拟支付。** 校园页的“按预算查找组合”同样不依赖模型；自然语言对话需要模型服务。

编辑项目根目录的 `.env`，填写兼容当前 Agent 的模型服务配置：

```dotenv
LLM_API_KEY=你的模型密钥
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-6-luna
```

默认使用 OpenAI GPT-6 Luna。Agent 使用 Chat Completions，并为该模型设置 `reasoning_effort=none` 和 `max_completion_tokens`，供普通对话和业务工具调用共用；FAQ 保持本地检索。模型的接口要求见 [OpenAI 官方文档](https://developers.openai.com/api/docs/models/gpt-6-luna)。其他兼容提供商仍可通过这三个配置项选择。

保存后，按本次安装所用的[同版配置更新方式](docs/distribution.md#已有容器的日常直接启动)重新应用环境；在正式镜像路线不重建应用。调用模型可能产生提供商费用。

登录校园页后，在「收货与校区」选择校区和取餐方式。配送需要先选收货地址，试用时也可以选到店自提。在「AI 点餐」选择「预算搭配」等示例，将示例中的“茶”改为“柠檬水”再发送。示例只填入草稿，发送后才会调用模型。核对助手使用的工具、推荐商品和费用，再明确选择要加购的商品。未配置模型时，可直接使用「按预算查组合」或「自己选菜」。到购物车核对 Java 返回的报价后，可以在页面确认下单和模拟支付。需要复现模型效果、调用用量或成本时，使用[隔离评测入口](docs/operations.md#真实模型验收)。

### 一次准备完整多角色演示（可选）

需要直接体验跨店优惠、商户接单和骑手配送时，使用[独立多角色演示](docs/operations.md#完整多角色演示)。该项目使用独立端口 `19092` 及数据卷，默认不调用付费模型，不预造订单或支付。

### 继续体验配送与角色协作

在独立多角色环境由商家接单备餐、骑手抢单并核验送达；平台可处理配送异常和改派，完整步骤见[多角色演示](docs/operations.md#完整多角色演示)。

## 试运营与外部服务接入

已选定的接入方向为微信服务商合单支付（Native/H5/JSAPI）、阿里云短信和 OSS、高德地址与骑行路线，以及外部 MySQL/Redis。各店独立收款，平台不抽佣；平台券作为参与商户承担折扣的联合活动。

从 [服务接入指南](docs/integrations.md) 开始，按 [配置模板](deploy/compose/integrations.env.example) 准备身份、资质、域名、权限和云资源。指南包含逐项配置、回调、启用命令、失败处理，以及告警、异地备份和固定镜像发布／回滚步骤。`python scripts/operations/check-integrations.py --env-file .env` 可进行不发短信、不扣款、不调用模型的预检查。

上述服务已实现适配、迁移、页面和运维入口。外部服务默认关闭。需要接入时，准备对应账号、权限、密钥和资源，按指南配置并运行 `scripts/operations/verify-live-integrations.py` 等验收命令。

## 稳定性与日常维护

在项目根目录运行 `.\scripts\operations\check-operations.ps1` 可检查服务和备份状态。巡检参数、备份停用标记、恢复步骤和公网检查见[部署与运维指南](docs/operations.md)。

## 页面预览

<details>
<summary>顾客手机首屏 · 选择预算示例或输入自己的需求</summary>

与上方桌面首屏来自同一次 v0.3.0 候选验收。

<img src="docs/screenshots/v0.3.0-ai-mobile.png" width="340" alt="顾客手机端的预算示例、AI 对话输入和底部导航">

</details>

<details>
<summary>平台运营长图 · 审核售后，核对经营金额和优惠成本</summary>

来自 v0.3.0 公开镜像的另一次隔离验收。校区和账号均为合成数据，付款使用模拟渠道。

![平台管理员查看售后审核、经营金额、优惠成本和校区设置](docs/screenshots/v0.3.0-platform.png)

</details>

## 常见问题

以下按当前正式镜像路线给出（应使用上面相同的摘要和 $compose 参数；新 PowerShell 会话需重新设置）。以源代码构建或旧标签部署的环境继续使用其原始同版配置，不混用覆盖文件。

- **打不开页面或启动未完成？** 确认 Docker 已启动、端口未被占用，再在项目根目录查看服务状态和日志：

  ```powershell
  docker @compose ps --all
  docker @compose logs --tail 100 gateway agent migrate
  ```

- **下载中断或无法创建网络？** 构建配套镜像需要访问依赖仓库。下载遇到 `unexpected EOF` 时，确认网络可用后重试刚才的构建。Docker 报 `all predefined address pools have been fully subnetted` 时，请检查 Docker Desktop 的地址池与已有网络，再为新项目配置不冲突的地址段。
- **没有店铺、商品或无法报价？** 全新部署先选“默认校区”。自建店铺需启用接单、处于营业时间、有可售库存，并开放目的校区服务；配送还需选择地址。报价提示店铺不可提交时，按页面原因调整后重新报价。
- **AI 没有响应或提示不可用？** 检查模型配置是否已应用，并查看 Agent 日志；可继续使用普通菜单、购物车和结算流程。
- **仅重新启动或停止？** 使用原部署项目、同版摘要及相同 Compose 参数执行 `docker @compose start` 或 `docker @compose stop --timeout 60`，保留一次性 migrate 和业务卷。若修改私有环境配置，按[配置更新](docs/distribution.md#已有容器的日常直接启动)重新应用；若要升级版本，先备份、独立恢复和验收。

数据库和其他持久化内容保存在 Docker 卷中，不使用 `down -v` 清理日常数据。

## 更多文档

- [项目结构与阅读顺序](docs/project-structure.md)：目录职责、前后端入口和一笔订单的调用链。
- [校园业务说明](docs/campus-commerce.md)：跨店结算、优惠退款、预约履约及 AI 工具的详细规则。
- [部署与运维指南](docs/operations.md)：完整配置、Linux 部署、升级、HTTPS、备份恢复与监控。默认监控入口为 [Prometheus](http://localhost:19091/)。
- [试运营服务接入指南](docs/integrations.md)：微信合单、短信找回、图片、地图、云数据、告警投递、异地备份及发布回滚。
- [上线准入](docs/production-readiness.md)：正式接入、恢复演练和发布验收要求。
- [开发与协作](CONTRIBUTING.md)：本地环境、修改边界、必要检查与提交材料。
- [应用分发](docs/distribution.md)：两张 GHCR 应用镜像、源码版本、首次启动、许可材料与按摘要升级。
- [安全说明](SECURITY.md)：安全问题报告、版本检查与部署配置。
- [最新正式发布与下载](https://github.com/WangJinyangX/AI-Order-Assistant/releases/latest) · [v0.3.1 历史发布](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.3.1)
- [v0.3.1 发布验收](https://github.com/WangJinyangX/AI-Order-Assistant/blob/db17daba266703f940951961d82023bed0bc9c3d/docs/verification/2026-12-14-v0.3.1.md) · [校园 Agent 评测](https://github.com/WangJinyangX/AI-Order-Assistant/blob/95400251ecafcd4e439b1a849326f120407c36e6/docs/verification/2026-12-10-campus-agent-evaluation.md)

默认启动仍面向本地演示。真实服务须在目标环境单独验收；自动派单、平台抽佣及骑手资金结算不在当前范围。商家确认实际食材与后厨交叉接触信息后录入过敏原资料。

## 许可证

项目原创代码采用 [MIT License](LICENSE)，Copyright (c) 2026 W205614。MIT 不覆盖整张容器镜像的第三方组件；来源、原始通知、许可及对应源码范围见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。容器对应源码与获取方式见[应用分发](docs/distribution.md#容器的许可与对应源码)。
