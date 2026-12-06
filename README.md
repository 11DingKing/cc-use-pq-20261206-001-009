# 协作资料外发核验台

跨部门交接资料前，值班人需要知道什么配置获准、合成采集是否显示传给正确端点、有哪些字段不该出现，以及修订后是否补齐了真实复核。这个工具把签名观察当作独立证据，结合冻结的授权目录与发版配置生成审查。它只读本机 JSON 文件，样本使用保留的 `.test` 域名。业务工作区为一个本地 SQLite 文件。

## 运行与验收

使用 Node.js 22.23.4 和 npm 10.9.9。没有第三方依赖。

- `npm test` 检查输入合同、签名和传输证据、复核及发版、恢复和 CLI。
- `npm run build` 检查源文件语法。
- `npm run acceptance` 用合成授权、两条路线和签名观察运行拟发布、发现违规、补测、收到迟到证据、重新审查、正式批准及历史复核。
- `npm run remediation` 用合成资料建立两项整改：例行记录因未重走重试条件被拒、真实重试复测关闭、依赖变更后新代际需重新验证。
- `node operator/main.js --help` 显示 CLI 操作。

## 授权目录与观察资料

授权目录 JSON 包含 `version: 1`、`workspace`、`fields`、`routes` 和 `collectors`。字段字典的成员为 `name` 和 `class`，类别为 `public`、`case` 或 `restricted`。路线包含 `id`、`sender`、`recipient`、`target`、`pin`、`classes`、`mandatory` 和 `scenarios`。端点形如 `{"origin":"https://review.test","path":"/intake"}`，指纹为 64 个十六进制字符。场景采用 `routine`、`retry`、`large`。每个采集方带 `id`、Ed25519 公钥 `key`（SPKI DER 的 base64url）、有权报告的 `routes` 和毫秒时间区间 `from`、`until`。

策略文件包含 `version: 1`、`id` 和 `rules`。每条规则包含 `route`、`target`、`pin`、`method`、`minTls`、`mutual`、`fields` 和 `enabled`。授权要求 TLS 1.3、确认服务端认定身份及客户端认证，并且只允许向所登记的实际接收端披露获准的字段。路线需要以各场景的明确、合规接收证明通过。没有跟随跳转的单次请求可以作为成功样本。已阻断或超时的合成尝试只表明发生过什么。

采集工具可调用 `evidence/signed.js` 的 `signBatch(document, privateKey)` 生成包。资料形状可查看 `operator/example.js` 的合成例子。证据仅记录字段名称、已观测协议标志与合成端点，输入契约拒绝额外属性。采集端签名用于归责及作用域约束，值班台依本人有权信任的采集端数据作决定。节点时钟、目录分发及私钥保存由使用方管理。

## 办理流程

1. `init` 建立工作区，输入授权目录及基准策略。用 `stage` 锁定候选策略的指纹，`preview` 查规则差异和静态问题。
2. `import` 接收签名观察。批次和观测标识有幂等范围，出现重复身份的不同内容时拒绝整个事务。用 `observations` 查收录情况。
3. `review` 输入 `from`、`through`，均为 UTC 毫秒。范围按观测开始时点左闭右开选取，候选观察至少要在该候选登记之后。按场景列出确认、违规和缺证，晚到且落在同窗口的观察会改变重新审查的结果。
4. `approve` 输入 `review`、`expectedActive` 和 `operator`。这一步核对当前候选、原基准和同一窗口下的现有观察，只有当报告仍有效且无阻塞时才推进基准。此操作仅在本地登记已批准策略。
5. `report`、`explain` 和 `compare` 还原过去的报告、看具体路线和复测范围。使用 `export` 导出审查原件，用独立取得的 `registry`、`review` 两个摘要在另一目录执行 `verify-package`。包包含对应签名观察的全部成员，适用于已获准看这些合成材料的完整审查方。`journal` 可分页查登记事件，`verify` 可附上独立保存的账本末端摘要核对。

## 整改复测

一次失败回执后仍被对方在缺字段情况下确认的重试，需要可办理、可结案、可追溯的整改，而不是用一份看起来合格但没经过原办理过程的例行请求充数。重试链在 `evidence/trace.js` 中表达为：首跳收到 `rejected` 或 `timeout` 终态回执后，向同一目的地再发一次；`retryChain` 用来识别一次观测是否真的重走过重试条件。

整改单（`gate/remediation.js`、`ledger/remediation.js`）把对象固定回三处事实：原发版策略与记录该问题的评审（`origin.review`、`origin.release`）、原场景（如 `retry`）、以及受影响的实际外发决定（采集方签名批次与交换标识 `origin.witness`，并留存原判定 findings）。建单时见证记录必须在原策略下被判为违规，否则不允许立项。

1. `open-remediation --input` 立项，输入 `id`、原发 `review`、`route`、`scenario`、`witness`、本版准备发布的 `candidatePolicy` 与 `revisitRule`。续作单可带 `supersedes` 指向上一代已关闭的整改单。
2. `close-remediation --input` 提交关闭申请，绑定一份新采集的签名证据。系统逐条核定五项承诺：规则字段在授权内、确实重走同路线同场景的重试条件、重试的再发被对端确认、强制字段齐全、证据绑定候选策略且为策略准备之后的新包。任一不满足即拒绝，申请仍留痕、票据保持打开；同 `attempt` 重放为幂等。
3. 合格的例行（单跳、`routine`）请求满足不了 `retry-condition-replayed` 与 `retry-attempt-confirmed`，因此无法关闭重试整改；只有包含失败回执加同目的地再发的真实复测才能结案。
4. `approve` 在原有评审无阻塞之外，还过发布门：绑定该候选策略的整改单必须全部关闭（`remediation-open`）。回退或改动重试依赖（method、通道、目的地、对端等）产生新候选后，旧的已关闭整改仍可用 `remediation`/`remediations` 查询，但不归属新候选，不能自动成为新发布的放行依据；需以 `supersedes` 立项并用新依赖下的复测重新验证。
5. 各整改单独立核定：同一份候选里一张单的复测失败不会丢弃另一张单各自的历史，拒绝记录与关闭记录分别保存。
6. `remediation --id` 显示票据、历次申请与每条承诺由哪份证据兑现；`readiness --candidate` 汇总某候选策略下的打开/关闭/拒绝数量及是否阻塞发布；`remediations [--candidate]` 列账。`revisitWhen` 给出后续需要再次验证的条件：候选策略被替换、对应规则或重试依赖再变、回退重置代际。

整改表 `remediations` 的摘要只封存开单时不可变的事实，关闭状态另存，因此结案不会改写票据身份，历史重放始终能对上 journal 哈希链；`verify` 会把整改、关闭和拒绝事件一并投影核对。
