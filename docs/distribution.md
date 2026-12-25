# 应用分发

应用通过 Gateway、Agent 两张 Docker/OCI 镜像交付。Maven 用于 Java 源码构建和测试。从 [Releases](https://github.com/WangJinyangX/AI-Order-Assistant/releases) 选定已发布标签，以该发布说明提供的同版源码、Compose、镜像摘要、校验清单和许可证材料部署。下文历史部分的命令及固定摘要记录 v0.3.1，不能与其他版本的源码或镜像混用。历史标签的根入口仍是其原始 docker-compose.yml，历史章节中的旧路径只适用于该标签；当前主线唯一默认入口为 compose.yaml，场景与共享构建分别位于 deploy/compose 和 deploy/docker，后续发布须按同版说明执行。 [v0.3.1 应用镜像与许可](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.3.1)

旧版候选清单及重复的早期来源输入不再复制到当前工作树。需要追溯时，从 v0.3.1 的固定提交取回 [早期来源清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/container-source-inputs.json)、[v0.2.0 候选清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/historical-v0.2.0-ghcr-candidates.json) 和 [v0.2.1 候选清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/historical-v0.2.1-ghcr-candidates.json)。当前分发门禁、必要的许可证来源锁及原正式发布附件仍独立保留。


## v0.4.0 工程迁移版本的身份

应用源码提交为 [4b7c0ec](https://github.com/WangJinyangX/AI-Order-Assistant/commit/4b7c0ecfcb29934e4b406f3a12b4b17e784b5ecc)，对应不可变候选归档由 [候选清单](../licenses/ghcr-candidates.json) 固定。仓库包装提交只更新分发清单与说明，不改变应用源码。候选 OCI manifest ID、配置摘要和正式 GHCR repoDigest 必须分别核对。

经 [原正式镜像推广](https://github.com/WangJinyangX/AI-Order-Assistant/actions/runs/51516920360) 和无凭据实际 Docker 拉取，以下为 v0.4.0 的正式公开 repository digest，均与此前固定 OCI manifest、配置及有序根文件系统层相符，没有重新构建应用镜像。

| 服务 | 正式 repoDigest |
| --- | --- |
| Gateway（含一次性 migrate） | `ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:7d2a20f1f5ee096ad7035ee5dd2fbb06a03d6088ff6ffeb91b7672290605d871` |
| Agent | `ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:81c68aff2edaf8193f3b0d84cd6e5ffed321e9f5f8b71b00c26b8586dd2a29dd` |

同版源材料及不可变归档见 [v0.4.0 Release](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.4.0)，[完整验收](verification/2026-12-24-v0.4.0.md)区分候选、正式公开获取、空卷新装与存量数据验证。源标签为 `v0.4.0`，分发包装提交为 [aba375a](https://github.com/WangJinyangX/AI-Order-Assistant/commit/aba375adcb47052fec3dd0d9b125d16e3989579b)；不要混用历史源码、清单或镜像摘要。

本页后半部分 v0.3.1 命令是历史记录，仅适用于该历史标签。v0.4.0 全新启动及已有数据升级请使用前面的当前布局流程。

## 当前布局的正式镜像启动

本节适用于包含 deploy/compose/published.yml 的正式标签。从该版本的 Release 获取**两张实际公开仓库摘要（repoDigest）**，不要把配置摘要、imageId、其他版本的 digest 或源码标签当成仓库摘要。归档候选清单在准备时仅固定源码和候选ID；最终仓库摘要以同版 Release 确认的 Registry 发布、实际拉取回执为准。若当前源码尚无对应正式版本，就不要执行镜像启动，改选已发布版本或使用源码构建。

镜像启动仍需要选定标签的源码（配套服务构建文件），以及支持 Compose 覆盖标签 !reset 的 Docker Compose；不需要宿主 Java/Python 构建应用。只在空业务卷、没有同名日常部署的新环境执行下方步骤。已有数据使用后文当前升级流程，不能复用下面的首次启动直接切换。

### Windows

在已检出的同版源码根目录运行，初始化私有 .env 并按实际需要配置：

~~~powershell
.\scripts\operations\initialize-env.ps1 -EnvPath .env
if ($LASTEXITCODE -ne 0) { throw 'Configuration initialization failed' }
$env:APP_REVISION = (git rev-parse HEAD).Trim()
$env:RELEASE_GATEWAY_IMAGE = Read-Host '复制选定 Release 的 Gateway 完整 repoDigest'
$env:RELEASE_AGENT_IMAGE = Read-Host '复制选定 Release 的 Agent 完整 repoDigest'
if ($env:RELEASE_GATEWAY_IMAGE -cnotmatch '^ghcr\.io/wangjinyangx/ai-order-assistant-gateway@sha256:[0-9a-f]{64}$' -or
    $env:RELEASE_AGENT_IMAGE -cnotmatch '^ghcr\.io/wangjinyangx/ai-order-assistant-agent@sha256:[0-9a-f]{64}$') {
    throw '请填写选定版本的两个完整仓库摘要'
}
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
docker @compose ps
~~~

### Linux

在同版源码根目录准备私有配置（已有文件不覆盖），按 README 的 .env 说明替换所有密码与认证密钥，保留本地模拟支付。确保使用 Bash：

~~~bash
test -e .env || cp .env.example .env
# 先编辑 .env，确认所有必要配置已经替换
(
  set -e
  export APP_REVISION="$(git rev-parse HEAD)"
  read -r -p '复制选定 Release 的 Gateway 完整 repoDigest: ' RELEASE_GATEWAY_IMAGE
  read -r -p '复制选定 Release 的 Agent 完整 repoDigest: ' RELEASE_AGENT_IMAGE
  [[ "$RELEASE_GATEWAY_IMAGE" =~ ^ghcr\.io/wangjinyangx/ai-order-assistant-gateway@sha256:[0-9a-f]{64}$ &&
     "$RELEASE_AGENT_IMAGE" =~ ^ghcr\.io/wangjinyangx/ai-order-assistant-agent@sha256:[0-9a-f]{64}$ ]] ||
    { echo '请填写选定版本的两个完整仓库摘要'; exit 1; }
  export RELEASE_GATEWAY_IMAGE RELEASE_AGENT_IMAGE
  docker compose --env-file .env -p ai-order-assistant -f compose.yaml -f deploy/compose/published.yml config --quiet
  docker compose --env-file .env -p ai-order-assistant -f compose.yaml -f deploy/compose/published.yml pull gateway agent
  docker compose --env-file .env -p ai-order-assistant -f compose.yaml -f deploy/compose/published.yml build mysql redis prometheus
  docker compose --env-file .env -p ai-order-assistant -f compose.yaml -f deploy/compose/published.yml up -d --wait --no-build --pull never
  docker compose --env-file .env -p ai-order-assistant -f compose.yaml -f deploy/compose/published.yml ps
)
~~~

发布覆盖禁止 Gateway、Agent、migrate 重新构建，migrate 使用同一个 Gateway 仓库摘要；仅 MySQL、Redis 和 Prometheus 配套镜像从同版源码构建。按实际发布的平台说明使用镜像，Linux amd64 之外不自动假定兼容。启动后按 [README](../README.md#4-访问并登录)检查就绪和多角色界面。后续操作请保留同一项目名与覆盖文件，将两张已验证的摘要保存在本次部署的私有环境配置或再次导入；停止和日志检查使用同一 Compose 参数，不删除业务卷。

## 已有容器的日常直接启动

完成本版正式部署且没有改变配置或版本的情况下，在原目录使用原项目、私有 `.env` 和两个已验证 repoDigest。Windows PowerShell 可在设置本页 Windows 启动命令中的摘要和 $compose 参数后使用：

~~~powershell
docker @compose start
docker @compose ps --all
# 停止服务并保留业务卷：
docker @compose stop --timeout 60
~~~

默认组的五常驻服务与已成功退出的一次性 migrate 都是正常资源。Compose 重新启动组时会按原依赖执行迁移；不要删除 migrate、数据卷或误用历史布局。2026-12-24 在原本机非生产环境实际恢复了缺失的同版 migrate，随后两轮组启动成功，业务数据库逻辑摘要、迁移版本不变。见[发布后日常复验](verification/2026-12-24-v0.4.0.md#发布后日常直接启动复验)。

若修改 `.env` 中进程环境（例如模型配置），仅 `start` 不会应用新配置。先停止业务并确认新配置合法，继续使用原同版摘要和相同 Compose 文件，执行 `docker @compose config --quiet` 后用 `docker @compose up -d --wait --no-build --pull never` 应用配置和核对健康；不切换版本或重建镜像。已有数据的版本升级必须使用以下备份与独立恢复流程；不要直接用首次安装或纯重启替代升级。

## 当前布局的已有数据升级

从已选正式版本的发布说明核对应用和实际配套运行时镜像身份、版本差异及迁移兼容性。旧布局升级前须止住业务写入、核实旧环境实际数据库卷和恢复条件；不可直接启动已失效宿主挂载的旧容器。保留原环境配置和备份停用策略，如需一次性快照使用新的独立私有输出目录。参见[备份恢复](operations.md#备份恢复与清理)。

当前升级入口位于 scripts/operations/release.py，要求匹配实际快照的独立恢复报告；如存在媒体数据还要求对应媒体报告。先构建选定源码的配套镜像，并用新 MySQL 的完整已核 ID 独立恢复、与原源库指纹逐项比较。必须确认备份、恢复与切换条件才能部署；原有业务卷、新旧合法回退材料保留至验收。使用正式 Release 实际两个 repoDigest，不用本地 latest 猜测版本：

~~~powershell
$gatewayImage = Read-Host '选定 Release 的 Gateway 完整 repoDigest'
$agentImage = Read-Host '选定 Release 的 Agent 完整 repoDigest'
python scripts/operations/release.py prepare --project ai-order-assistant --env-file .env --gateway-image $gatewayImage --agent-image $agentImage
# 只在实际备份、独立恢复和兼容性核对通过后替换下方路径并执行
python scripts/operations/release.py deploy --project ai-order-assistant --env-file .env --gateway-image $gatewayImage --agent-image $agentImage --backup-file 实际备份.sql --restore-report 实际独立恢复报告.json
~~~

涉及媒体资产时追加与恢复数据库清单匹配的 --media-restore-report，部署后核对真实服务、版本与数据指纹。此升级维护入口需要宿主 Python；它不替代正式发布前空库安装与业务回归。具体公网、云和告警覆盖及回退约束见[接入指南](integrations.md#9-固定镜像发布与回滚)。不要把 v0.3.1 的固定镜像和旧路径与当前布局混用。

## 已发布版本记录：v0.3.1

本版更新 Agent 的序列化依赖，并同步 Gateway 版本。相较 v0.3.0，交易流程和数据库结构保持不变。MySQL 与备份镜像使用签名的 OpenSSL 3.5.10-1.0.1.el9_9 软件包，数据库使用 Flyway V11。已有数据库先准备备份并独立恢复，再按升级步骤切换。 [已有数据的升级](#已有数据的升级)

## 版本与镜像身份

平台为 **Linux amd64**。`v0.3.1` 标签对应应用源码和部署配置，提交为 `ade9798aa4ef11e142f0b110a60b65b01b063348`。两张应用镜像使用该完整 SHA 作为 GHCR 标签。[分发提交 19183b8](https://github.com/WangJinyangX/AI-Order-Assistant/tree/19183b8fdd4c6a07128d933a05d7d692320f4470) 补充了本版镜像摘要和验收结果。源码标签中的清单仍指向 v0.3.0，请使用[本版清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/19183b8fdd4c6a07128d933a05d7d692320f4470/licenses/ghcr-candidates.json)或下文的固定摘要。

### GHCR 应用镜像

首次安装请按 [Windows](#首次镜像启动) 或 [Linux](#linux-首次部署) 的完整流程操作。先核对镜像仓库和 manifest 摘要，再为 Compose 设置本地别名。拉取后可用 `docker image inspect --format '{{json .RepoDigests}}' <镜像引用>` 核对仓库摘要。

公开 GHCR 包允许匿名获取；需要认证时按 [GitHub Container registry 说明](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)登录，不能把凭据写入仓库、Compose或示例。

拉取不会启动服务或替换现有容器。完整运行仍需 MySQL、Redis、Prometheus、迁移配置和私有 `.env`；这三个配套服务使用项目修补后的 Dockerfile，本项目未发布它们的 GHCR 包。应用镜像不携带业务数据库、账号、媒体或模型密钥，也不代表真实支付、短信或云环境已经验收。

### 镜像身份与使用验收

候选归档包含两张单层镜像。每张镜像保留运行配置、原始通知和对应源码入口。核对来源时分别检查归档、仓库 manifest、配置摘要和解压层摘要。 [本版验收](verification/2026-12-14-v0.3.1.md)

`docker save` 可能重新序列化配置 JSON。即使运行配置相同，配置文件和归档的字节也可能变化。不同存储实现中的镜像 ID 可能对应 manifest 或 config 摘要。拉取和升级时请使用 Release 记录的仓库 manifest 摘要，源码 SHA、config 摘要、diffID 和归档 SHA 各自用于核对不同对象。

发布维护使用 [publish-containers.yml](../.github/workflows/publish-containers.yml) 和 [publish-container-images.py](../scripts/publish-container-images.py)：从审查过的固定候选取得相同制品，校验当前包装提交的 CI/安全结果及原应用 Tag，验证归档的每张镜像、单层文件系统、运行配置和完整摘要，再推送并按 registry 摘要回拉。它不会重新构建应用，也不会部署日常环境。公开可见性和匿名拉取另以 Packages 页面及最终获取回执确认。

## 首次镜像启动

此流程用于全新仓库目录与空业务卷。检出 `v0.3.1` 标签，在仓库根目录运行以下 PowerShell 命令。首次下载与构建需要联网，并需空出 9090 和 19091 端口。 [v0.3.1 Release](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.3.1)

```powershell
$project = 'ai-order-assistant'
$envPath = Join-Path $PWD '.env'
$env:APP_REVISION = git rev-parse HEAD
.\scripts\initialize-env.ps1 -EnvPath $envPath
$gatewayImage = 'ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:ffa54d33065fa6eb0d54466a3902e83cae87e84915e36da2ec83856c74d3c629'
$agentImage = 'ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:285e2fc9fe2b51e65d6b705aa77748bd97013d40dd9e67664d33cf3f68102d73'
docker pull --platform linux/amd64 $gatewayImage
if ($LASTEXITCODE -ne 0) { throw 'Gateway pull failed' }
docker pull --platform linux/amd64 $agentImage
if ($LASTEXITCODE -ne 0) { throw 'Agent pull failed' }
docker tag $gatewayImage "${project}-gateway:latest"
if ($LASTEXITCODE -ne 0) { throw 'Gateway tag failed' }
docker tag $agentImage "${project}-agent:latest"
if ($LASTEXITCODE -ne 0) { throw 'Agent tag failed' }
docker compose --env-file $envPath -p $project -f docker-compose.yml build mysql redis prometheus
if ($LASTEXITCODE -ne 0) { throw 'Infrastructure build failed' }
$images = docker compose --env-file $envPath -p $project -f docker-compose.yml config --images
if ($LASTEXITCODE -ne 0) { throw 'Compose configuration failed' }
foreach ($image in ($images | Sort-Object -Unique)) {
    docker image inspect $image --format '{{.Id}}'
    if ($LASTEXITCODE -ne 0) { throw "Required image missing: $image" }
}
.\start.ps1 -ProjectName $project -EnvPath $envPath
```

这里把同一已拉取镜像赋予 Compose 需要的本地名称，migrate 与 Gateway 使用同一镜像。`latest` 只是启动别名，版本身份仍以 Release 记录的仓库摘要核对。不要给这条镜像路线加 `-Build`；缺少可构建镜像时，即使不加它也可能自动构建，因此先准备全部镜像。源码 Docker 路线直接运行 `$env:APP_REVISION = git rev-parse HEAD` 和 `.\start.ps1 -Build`。

初始化脚本为缺失配置生成独立随机值，保留已有键，已有空值不会被重新生成。自定义 EnvPath 须先创建父目录。模型密钥可留空，普通点餐及模拟支付不依赖模型；`.env` 与生成账号不能公开。

`-ProjectName` 同时决定资源名和镜像前缀，`-p` 优先于 `COMPOSE_PROJECT_NAME`。Agent 的隐式镜像名为 `<项目>-agent:latest`。当前配套镜像为 `<项目>-mysql-runtime:8.4.13.1-security1`、`<项目>-redis-runtime:8.10.5-security1`、`<项目>-prometheus:3.16.0-security1`。换项目名不会自动隔开端口、根 backups 和其他绑定路径。并行环境按运维指南的隔离配置处理。 [隔离配置](operations.md#启动与配置)

### Linux 首次部署

检出 `v0.3.1` 标签后，执行 `cp .env.example .env`，将全部密码和认证密钥换成各自独立的随机值，模型密钥可留空。Linux 路线需自行准备随机配置，已有数据库需先完成备份和恢复验证。全新空库可按以下步骤使用应用镜像。

```bash
export APP_REVISION="$(git rev-parse HEAD)"
gateway='ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:ffa54d33065fa6eb0d54466a3902e83cae87e84915e36da2ec83856c74d3c629'
agent='ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:285e2fc9fe2b51e65d6b705aa77748bd97013d40dd9e67664d33cf3f68102d73'
docker pull --platform linux/amd64 "$gateway" &&
docker pull --platform linux/amd64 "$agent" &&
docker tag "$gateway" ai-order-assistant-gateway:latest &&
docker tag "$agent" ai-order-assistant-agent:latest &&
docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml build mysql redis prometheus &&
docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml up --no-build -d --wait
```

源码 Docker 路线使用 `APP_REVISION="$(git rev-parse HEAD)" docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml up --build -d --wait`。空库由 MySQL 初始化业务和迁移账号，`migrate` 成功后网关才启动。已有卷不能直接套用首次步骤。macOS 和 arm64 未纳入 v0.3.1 验收。

### 检查与停止

使用相同项目和配置执行 `docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml ps --all`；五个常驻服务应正常，`migrate` 应成功退出。打开 `http://127.0.0.1:9090/campus/`，就绪接口为 `/actuator/health/readiness`，Prometheus 为 `http://127.0.0.1:19091/`。真实登录及代表订单按[第一笔订单](../README.md#体验第一笔订单)验证，页面可打开不等于业务通过。

查看日志用 `docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml logs --tail 100 gateway agent migrate`；停止并保留数据用相同前缀执行 `stop`，不要删卷。拉取失败先核对平台、完整标签/摘要和访问条件，不以其他版本裸镜像替代。

## 已有数据的升级

以下命令用于已有数据的本机默认 Compose 部署。进入原部署目录，继续使用原有 `.env`、项目名及数据卷。先停止业务和后台写入，保留旧 MySQL 运行并导出日常库。恢复时用 `-RestoreImage ai-order-assistant-mysql-runtime:8.4.13.1-security1` 指定下方构建的新镜像，用 `-SourceProject ai-order-assistant` 或 `-SourceContainer` 比较源库与恢复库的指纹。使用实际备份文件与对应报告替换下方占位路径。 [v0.3.1 Release](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.3.1) · [备份和独立恢复命令](operations.md#备份恢复与清理)

如果日常备份已停用，使用 `backup-db.ps1 -OutputDirectory <新建的私有目录>` 单独导出一次，保留日常停用标记和监控状态。备份与报告需保留到升级和复验完成。

先构建 MySQL、Redis 和 Prometheus，再用新版 MySQL 镜像独立恢复。恢复验证通过后，按完整仓库摘要部署 Gateway 和 Agent，发布脚本会使用已经构建的配套镜像。

```powershell
$gatewayImage = 'ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:ffa54d33065fa6eb0d54466a3902e83cae87e84915e36da2ec83856c74d3c629'
$agentImage = 'ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:285e2fc9fe2b51e65d6b705aa77748bd97013d40dd9e67664d33cf3f68102d73'
git fetch origin tag v0.3.1
if ($LASTEXITCODE -ne 0) { throw 'Deployment tag fetch failed' }
git switch --detach v0.3.1
if ($LASTEXITCODE -ne 0) { throw 'Deployment tag checkout failed' }
$env:APP_REVISION = git rev-parse HEAD
docker compose --env-file .env -p ai-order-assistant -f docker-compose.yml build mysql redis prometheus
if ($LASTEXITCODE -ne 0) { throw 'Infrastructure build failed' }
# 此处按上文用新版 MySQL 镜像独立恢复并对照源库指纹。
python scripts/release.py prepare --project ai-order-assistant --env-file .env --gateway-image $gatewayImage --agent-image $agentImage
if ($LASTEXITCODE -ne 0) { throw 'Release preparation failed' }
python scripts/release.py deploy --project ai-order-assistant --env-file .env --gateway-image $gatewayImage --agent-image $agentImage --backup-file 实际备份.sql --restore-report 实际独立恢复报告.json
if ($LASTEXITCODE -ne 0) { throw 'Release deployment failed' }
```

存在媒体记录时还需匹配的 `--media-restore-report`。`prepare` 只准备和检查配置。`deploy` 校验备份时效与指纹，复用既有业务卷，执行迁移并启动服务。

本机已有经验证的候选镜像时，也可传入完整 `sha256:<64位镜像ID>`。发布脚本会直接使用本地镜像。仓库镜像使用 `仓库@sha256:<摘要>`，部署时按摘要拉取。两条路径都要求有效备份和独立恢复报告。公网、云配置和回滚见[固定镜像发布与回滚](integrations.md#9-固定镜像发布与回滚)及[配套镜像维护](security-runtimes.md)。

部署后核对全部服务、业务入口及 MySQL、Redis、Prometheus 的实际镜像 ID。MySQL 的 `io.ai-order.gosu.go-version` 应为 `1.27.5`，Prometheus 的 `com.ai-order.security.compress` 应为 `v1.20.3`。如继续用 `start.ps1` 日常启动，验收通过后将已验证的 `$gatewayImage` 和 `$agentImage` 分别以 `docker tag` 同步到 `ai-order-assistant-gateway:latest` 和 `ai-order-assistant-agent:latest`。原环境处于停止状态时，验收结束后恢复停止。 [检查与停止](#检查与停止)

## 历史 Maven 入口迁移

Maven 仅用于 Java 源码构建和测试。v0.1.2 曾发布的薄 JAR、POM 和自身源码 JAR 已清退，回执见 [v0.1.3 Release](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.1.3)。历史标签、发行页、Java ZIP、第三方源码与原始通知继续保留。

## 容器的许可与对应源码

v0.3.1 应用镜像内的 `/licenses` 索引记录实际组件、对应源码和原始许可。Gateway 的 Java 依赖保持不变。Agent 镜像内的 `/licenses/python-v0.3.1/` 包含[本次更新的 Python 包](../licenses/agent-python-0.3.1.json)的源码及许可。两张镜像沿用 v0.2.10 的 Alpine 源码附件和校验清单。配套监控与反代镜像的 Go 1.27.5 输入单独固定。 [Alpine 源码](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.2.10/AI-Order-Assistant-0.2.10-alpine-runtime-sources.tar.gz) · [SHA-256 清单](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.2.10/AI-Order-Assistant-0.2.10-SHA256SUMS.txt) · [Alpine 输入锁](../licenses/runtime-source-20261212.json) · [Go 1.27.5 输入锁](../licenses/runtime-source-20261210.json)

<details>
<summary>历史基础镜像、对应源码与许可核验步骤</summary>

安全 CI 提供下载的 Caddy、Prometheus、Alertmanager 镜像归档也属于分发。历史 7 份工件按层核对，覆盖后续 `COPY` 或包升级替换后仍留在归档中的程序和包。

[container-distribution.lock.json](../licenses/container-distribution.lock.json)固定实际组件与材料。历史基础材料由以下四份互补的Release资产提供，v0.1.3追加基础设施增量，不能只下载其中一份来替代完整清单：

| 标识 | 对应源码与原始通知 |
|---|---|
| `go-base` | [Go 基础材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.2/AI-Order-Assistant-0.1.2-go-base-source-materials.tar.gz)：411 个模块版本项、主要程序源码、重建入口及已有工具链源码 |
| `ui` | [Web UI 材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.2/AI-Order-Assistant-0.1.2-ui-source-materials.tar.gz)：Prometheus/Alertmanager 实际嵌入页面的来源、依赖锁和原始许可通知 |
| `os` | [OS/runtime 材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.2/AI-Order-Assistant-0.1.2-os-source-materials.tar.gz)：基础层、BusyBox/uClibc、25 组 Caddy 系统源版本、Gateway/Agent 系统及语言运行时源码、配方和完整法律文本 |
| `go-additional` | [Go 追加材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.2/AI-Order-Assistant-0.1.2-go-additional-source-materials.tar.gz)：其余 8 个模块版本项和另一版工具链源码 |

这四份历史材料覆盖 419 个 Go 模块版本项及 Go `1.26.8`、`1.26.10`、`1.27.3` 三版标准库源码。v0.1.3 增量归档补充当时新增的 28 个 Go 模块版本项及 Java、OS/runtime 对应材料，源包 SHA-256 为 `a65624290909fbd83c56421f25334da99aa87347a08c6a97819bcb0e3e8243d0`。 [源材料](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.3/AI-Order-Assistant-0.1.3-release-delta-source-materials.tar.gz) · [全文通知](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.3/AI-Order-Assistant-0.1.3-release-delta-NOTICES.txt) · [摘要清单](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.3/AI-Order-Assistant-0.1.3-release-delta-source-materials.manifest.json)

BusyBox材料保留精确上游镜像层映射、配置、补丁、Buildroot和uClibc。v0.1.3的Java实际140个运行依赖中138个与更早材料字节相同，Okio/Kotlin两项升级补充精确材料；Agent的Python依赖、原生扩展及语言运行时按实际镜像核对。不能用基础设施Go清单替代Java/Python分发材料，也不因旧Maven入口清退删除这些材料。

维护时运行 [verify-container-distribution.py](../scripts/verify-container-distribution.py)，从上述固定 URL 下载并校验资产 SHA-256、内部逐文件摘要、原始通知和实际分发层。安全扫描及这项门禁均通过后，CI 才上传镜像归档与 `NOTICES.txt`、`source-materials.json`、`verification.json`；门禁不会因某个下载地址可访问或扫描全绿就跳过组件与源码匹配。

源码与法律材料的生成入口为 [fetch-distribution-materials.py](../scripts/fetch-distribution-materials.py)、[build-distribution-bundle.py](../scripts/build-distribution-bundle.py)及[源码准备工作流](../.github/workflows/prepare-license-materials.yml)。OS 与追加 Go 的原始输入分别由[OS 锁](../licenses/container-os-sources.lock.json)和[追加 Go 锁](../licenses/go-additional-source-inputs.json)固定，正文通知按原始字节去重并保留所有来源路径；JRE 法律例外、Go PATENTS 和系统通用许可证也在收集范围内。

历史 `legacy` scope保留OS/追加Go候选重建语义；v0.1.3历史增量使用 `scope=release-delta`、[增量输入锁](../licenses/release-delta-source-inputs.json)及明确 `--version 0.1.3`。此工作流的手动 `publish=true` 才允许向既有Release追加，可用成功 `prepared_run_id` 推广同仓库、同工作流的原候选，不重建另一份、不自动创建Tag/Release。发布前核对适用锁，同名不同字节必须失败。v0.1.4应用增量使用本文下方列出的独立输入锁与公开资产；各版本对应源码、通知、锁和回执按其覆盖范围保留，不因CI工件到期删除Release资产。

</details>

## 发布维护

1. 对干净的应用源码运行适用测试和质量检查，固定源码标签、制品摘要、对应源码及通知。适用严重级别中的未解决告警和扫描错误均会阻止发布。
2. 分支和标签的 CI、安全及许可检查通过后，将同一候选镜像推送至两个 GHCR 仓库，使用完整源码 SHA 作为标签。保留已有公开版本和附件。
3. 分别按标签和摘要匿名拉取镜像，核对 OCI 描述链、配置和层字节，在隔离环境和约定的本机环境验收。
4. 更新文档，核对远端入口、版本和验收范围。分发文档可以晚于源码提交，无需重打标签或重新发布。权限或材料不足时记录具体阻碍。

<details>
<summary>v0.1.4 应用增量源码与通知</summary>

v0.1.4 应用另提供[固定应用增量源包](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.4/AI-Order-Assistant-0.1.4-application-delta-source-materials.tar.gz)、[完整原始通知](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.4/AI-Order-Assistant-0.1.4-application-delta-NOTICES.txt)及[逐成员摘要清单](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.1.4/AI-Order-Assistant-0.1.4-application-delta-source-materials.manifest.json)。源包 SHA-256 为 `a69e40fe57ce64d76c8cda4a25917771549353404329e993940b3fbc2973fb23`，固定输入见 [application-0.1.4-source-inputs.json](../licenses/application-0.1.4-source-inputs.json)。它补充 Okio 3.18.2、六个升级的 Python 分发以及 pydantic-core 锁中六个新增 Rust crate 版本的精确源码、匹配 wheel 与原始法律文本；其余组件按镜像 `/licenses/inventories/` 继续对应上述历史材料。下载新增量包不能代替历史完整源码和通知，Go 1.27.4 基础设施补件也不能代替本应用增量。

</details>

## v0.2.0 应用增量材料

v0.2.0 的实际组件清单和第三方许可位于两个应用镜像的 `/licenses`。本版增量包含更新的 Java/Python 依赖和 Alpine 源码与配方，来源见[固定输入锁](../licenses/application-0.2.0-source-inputs.json)。镜像所用历史组件的对应材料按镜像内清单获取。

- [应用增量源包](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.2.0/AI-Order-Assistant-0.2.0-application-delta-source-materials.tar.gz)
- [完整原始通知](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.2.0/AI-Order-Assistant-0.2.0-application-delta-NOTICES.txt)
- [逐成员摘要清单](https://github.com/WangJinyangX/AI-Order-Assistant/releases/download/v0.2.0/AI-Order-Assistant-0.2.0-application-delta-source-materials.manifest.json)
