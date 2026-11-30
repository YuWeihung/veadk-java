# Identity、LLM Shield 与工具授权

标准 LLM Shield 以 `veadk-python@812faadfe9952d47d1efc7b0a32595beafa58b91` 为行为基线。AgentSentry V3 的环境变量、请求格式及决策处理对齐 `veadk-python@3a27410b3e032dcdebed00e1bddb1f4ffb54ec05`。两种模式都通过 ADK 的回调接入。

## 接入

```java
IdentityClient identityClient = HttpIdentityClient.fromEnvironment();
IdentityAuthorization authorization = new IdentityAuthorization(identityClient);
IdentityCredentials credentials = new IdentityCredentials(identityClient);

LlmShieldGuardrail shield = LlmShieldGuardrail.fromEnvironment();

AgentSecurity security = new AgentSecurity(authorization, shield);
Agent agent = Agent.builder()
        .beforeAgentCallback(security.beforeAgentCallback())
        .beforeModelCallback(security.beforeModelCallback())
        .afterModelCallback(security.afterModelCallback())
        .beforeToolCallback(security.beforeToolCallback())
        .afterToolCallback(security.afterToolCallback())
        .build();
```

工具实现可通过 `IdentityCredentials.workloadToken(...)`、`apiKey(...)` 或 `oauth2(...)` 获取受管凭证，再注入实际的出站请求。API Key 按 Agent、用户、Provider 缓存；OAuth2 用户联邦可能返回 `AUTHORIZATION_URL`，调用方应展示给用户完成授权。

需要自动完成 OAuth2 授权并恢复函数工具调用时，可包装 ADK `FunctionTool`：

```java
FunctionTool calendarTool = FunctionTool.create(CalendarFunctions.class, "search");
BaseTool authorizedTool = IdentityOAuth2Tool.builder(calendarTool, credentials)
        .providerName("calendar")
        .scopes(List.of("calendar.read"))
        .onAuthorizationUrl(url -> sendAuthorizationUrlToUser(url))
        .build();
```

被包装的函数使用名为 `access_token` 的 `String` 参数接收凭证。包装器会从模型可见的工具声明中移除该参数，并覆盖模型意外传入的同名值。Identity 直接返回 Token 时立即执行原工具；返回授权 URL 时先通知应用，再轮询授权结果。取得 Token 后只执行一次原工具；默认每 2 秒轮询、5 分钟超时，可通过 `pollInterval(...)` 与 `authorizationTimeout(...)` 调整。应用必须提供 URL 回调，避免授权链接被静默丢弃或写入日志。MCP 凭证应通过专用传输层注入请求头，不应放入普通工具参数。

`AgentSecurity` 会先执行工具权限检查；拒绝时不会调用 LLM Shield 或实际工具。通过后再审核工具参数，工具执行后审核结果。

## 配置

Identity 使用以下环境变量：

- `VOLCENGINE_ACCESS_KEY`、`VOLCENGINE_SECRET_KEY`，可选 `VOLCENGINE_SESSION_TOKEN`
- `VEIDENTITY_REGION`，回退到 `REGION`，默认 `cn-beijing`
- `IDENTITY_OPENAPI_HOST`，默认 `open.volcengineapi.com`
- `IDENTITY_OPENAPI_SCHEME`，默认 `https`
- `RUNTIME_IDENTITY_NAMESPACE`，默认 `default`
- `CLOUD_PROVIDER=byteplus` 时使用 `BYTEPLUS_ACCESS_KEY`、`BYTEPLUS_SECRET_KEY`、`BYTEPLUS_SESSION_TOKEN`（可回退到 Volcengine 变量），默认端点为 `id.{region}.byteplusapi.com`

LLM Shield 使用以下环境变量：

- `TOOL_LLM_SHIELD_APP_ID`
- `TOOL_LLM_SHIELD_API_KEY`；未配置时使用上述 AK/SK
- `TOOL_LLM_SHIELD_REGION`，回退到 `REGION`，默认 `cn-beijing`
- `TOOL_LLM_SHIELD_URL`，填写包含协议的服务基地址，默认 `https://{region}.sdk.access.llm-shield.omini-shield.com`。客户端在该服务根路径请求 `/v2/moderate`。

### AgentSentry V3

`LlmShieldGuardrail.fromEnvironment()` 在设置 `AGENTSENTRY_URL` 时选择 V3，否则使用标准 LLM Shield。应用须按上面的方式注册回调。显式使用标准模式时，可以将 `HttpLlmShieldClient.fromEnvironment()` 传给 `LlmShieldGuardrail` 构造函数，并自定义失败策略和工具范围。

| 环境变量 | 值 |
| --- | --- |
| `AGENTSENTRY_URL` | 完整的 `http://` 或 `https://` 地址，路径为 `/OpenTOP/V3/Lumen/Moderate`。客户端使用 `Version=2025-01-01`。 |
| `AGENTSENTRY_ACCOUNT_ID`、`AGENTSENTRY_INSTANCE_ID` | AgentSentry 的账号 ID 和实例 ID。 |
| `AGENTSENTRY_AK`、`AGENTSENTRY_SK` | AgentSentry Endpoint 签名凭据。 |
| `AGENTSENTRY_REGION` | 签名地域，省略时使用 `cn-private`。 |
| `AGENTSENTRY_ENABLED` | 已配置 V3 URL 时默认启用。显式设置 `false` 会关闭审核。 |

V3 在每次调用首次进入模型前审核用户可见文本，并在工具执行前审核模型的可见计划及对应工具参数。计划只在本次调用内使用一次。模型只输出内部思考或工具调用时，工具执行会被阻断。V3 的审核范围为 `before_dispatch` 和 `before_tool_call`。

和当前 Python 一样，成功响应中的 `DecisionType=2` 会阻断，即使响应标记为降级。其他决策允许继续执行。HTTP 或 API 报错、不可解析的响应会停止当前操作，审核请求不会跟随重定向。

Identity 工作负载令牌按 `workload_token:{agent}:{user}` 缓存在 ADK Session state 中，并在到期前 60 秒刷新。JWT 只用于解析 Identity 已签发令牌里的 `sub` 与嵌套 `act` 委托链，不被当作本地认证验证。

## Python 对齐与 Java 差异

- 对齐：Agent 权限的主体、`invoke` 操作、Agent 资源与原始调用链；授权拒绝或异常均 fail-closed。
- 对齐：支持工作负载令牌、受管 API Key，以及返回 Access Token 或 Authorization URL 的 OAuth2 流程。
- 对齐：OAuth2 授权 URL 通知、Token 轮询及授权完成后自动恢复原工具调用；适配 Java ADK 1.9.0 缺少凭证事件的差异，在同一次异步工具调用内完成闭环。
- 对齐：LLM Shield 审核最后一条用户消息、模型输出、工具参数与工具结果；风险文案和 101/103/104/106/107 分类一致。
- 对齐：Shield 网络、配置或响应异常默认 `FailureMode.ALLOW`，保持 Python fail-open；Java 额外提供 `BLOCK`。
- Java 扩展：实现 User → Agent → Tool 的工具级权限检查，工具资源 ID 使用 `BaseTool.name()`；当前 Python 仅直接接入 Agent 检查。
- Java 扩展：`protectedTools` 可只审核指定工具；空集合保持 Python 的“审核全部工具”。
- Java 标准 Shield 支持显式配置 AK/SK 和会话令牌。Python 还支持缺少 AK/SK 时从 VeFaaS IAM 获取凭据，以及私有 Lumen `/OpenTOP/V1/Lumen/Moderate` 分支。
