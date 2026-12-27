# 应用分发

应用通过 Gateway、Agent 两张 Docker/OCI 镜像交付。Maven 用于 Java 源码构建和测试。从 [Releases](https://github.com/WangJinyangX/AI-Order-Assistant/releases) 选定已发布标签，以该发布说明提供的同版源码、Compose、镜像摘要、校验清单和许可证材料部署。当前主线以 `compose.yaml` 为默认入口，场景与共享构建分别位于 `deploy/compose/` 和 `deploy/docker/`。旧版部署使用其对应标签内的配置。 [v0.3.1 应用镜像与许可](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.3.1)

旧版候选清单及重复的早期来源输入不再复制到当前工作树。需要追溯时，从 v0.3.1 的固定提交取回 [早期来源清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/container-source-inputs.json)、[v0.2.0 候选清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/historical-v0.2.0-ghcr-candidates.json) 和 [v0.2.1 候选清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/ade9798aa4ef11e142f0b110a60b65b01b063348/licenses/historical-v0.2.1-ghcr-candidates.json)。当前分发门禁、必要的许可证来源锁及原正式发布附件仍独立保留。


## v0.4.0 工程迁移版本的身份

应用源码提交为 [4b7c0ec](https://github.com/WangJinyangX/AI-Order-Assistant/commit/4b7c0ecfcb29934e4b406f3a12b4b17e784b5ecc)，对应不可变候选归档由 [候选清单](https://github.com/WangJinyangX/AI-Order-Assistant/blob/aba375adcb47052fec3dd0d9b125d16e3989579b/licenses/ghcr-candidates.json) 固定。仓库包装提交只更新分发清单与说明，不改变应用源码。候选 OCI manifest ID、配置摘要和正式 GHCR repoDigest 必须分别核对。

经 [原正式镜像推广](https://github.com/WangJinyangX/AI-Order-Assistant/actions/runs/51516920360) 和无凭据实际 Docker 拉取，以下为 v0.4.0 的正式公开 repository digest，均与此前固定 OCI manifest、配置及有序根文件系统层相符，没有重新构建应用镜像。

| 服务 | 正式 repoDigest |
| --- | --- |
| Gateway（含一次性 migrate） | `ghcr.io/wangjinyangx/ai-order-assistant-gateway@sha256:7d2a20f1f5ee096ad7035ee5dd2fbb06a03d6088ff6ffeb91b7672290605d871` |
| Agent | `ghcr.io/wangjinyangx/ai-order-assistant-agent@sha256:81c68aff2edaf8193f3b0d84cd6e5ffed321e9f5f8b71b00c26b8586dd2a29dd` |

同版源材料及不可变归档见 [v0.4.0 Release](https://github.com/WangJinyangX/AI-Order-Assistant/releases/tag/v0.4.0)，[完整验收](verification/2026-12-24-v0.4.0.md)区分候选、正式公开获取、空卷新装与存量数据验证。源标签为 `v0.4.0`，分发包装提交为 [aba375a](https://github.com/WangJinyangX/AI-Order-Assistant/commit/aba375adcb47052fec3dd0d9b125d16e3989579b)；不要混用历史源码、清单或镜像摘要。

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

旧部署请按 [v0.3.1 布局的安装与升级记录](https://github.com/WangJinyangX/AI-Order-Assistant/blob/db17daba266703f940951961d82023bed0bc9c3d/docs/distribution.md#已发布版本记录v031) 操作。旧版使用不同的 Compose 文件名，升级前先核实实际项目名、卷和挂载。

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
