/** Copyright (c) 2025 Beijing Volcano Engine Technology Co., Ltd. */
package com.volcengine.veadk.security.shield;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.adk.agents.RunConfig;
import com.google.adk.models.BaseLlm;
import com.google.adk.models.BaseLlmConnection;
import com.google.adk.models.LlmRequest;
import com.google.adk.models.LlmResponse;
import com.google.adk.tools.BaseTool;
import com.google.adk.tools.ToolContext;
import com.google.genai.types.Content;
import com.google.genai.types.FunctionCall;
import com.google.genai.types.FunctionDeclaration;
import com.google.genai.types.Part;
import com.sun.net.httpserver.HttpServer;
import com.volcengine.veadk.Agent;
import com.volcengine.veadk.Runner;
import com.volcengine.veadk.security.VolcengineV4Signer;
import io.reactivex.rxjava3.core.Flowable;
import io.reactivex.rxjava3.core.Single;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AgentSentryTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Clock CLOCK =
            Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
    private static final String PASS = "{\"Result\":{\"Decision\":{\"DecisionType\":1}}}";
    private static final String BLOCK =
            "{\"Result\":{\"Degraded\":true,\"Decision\":{\"DecisionType\":\"2\"}}}";
    private final List<Received> received = new CopyOnWriteArrayList<>();
    private volatile Function<JsonNode, String> reply = ignored -> PASS;
    private volatile int status = 200;
    private HttpServer server;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/",
                exchange -> {
                    try (exchange) {
                        JsonNode body = JSON.readTree(exchange.getRequestBody());
                        var headers = exchange.getRequestHeaders();
                        received.add(
                                new Received(
                                        exchange.getRequestURI(),
                                        body,
                                        headers.getFirst("Authorization"),
                                        headers.getFirst("X-Top-Account-Id"),
                                        headers.getFirst("x-api-key")));
                        exchange.getResponseHeaders().set("Location", origin() + "/redirected");
                        byte[] bytes = reply.apply(body).getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(status, bytes.length);
                        exchange.getResponseBody().write(bytes);
                    }
                });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void signsAccountHeaderExactlyLikePythonSigner() {
        String query = "Version=2025-01-01";
        var headers =
                VolcengineV4Signer.sign(
                        URI.create("http://sentry:8444" + AgentSentryV3Client.PATH + "?" + query),
                        query,
                        "{\"test\":\"value\"}".getBytes(StandardCharsets.UTF_8),
                        "cn-private",
                        "clawsentry",
                        "endpoint",
                        "secret",
                        "",
                        CLOCK,
                        Map.of("X-Top-Account-Id", "account"));
        assertThat(headers.get("Authorization"))
                .isEqualTo(
                        "HMAC-SHA256 Credential=endpoint/20260101/cn-private/clawsentry/request,"
                            + " SignedHeaders=content-type;host;x-content-sha256;x-date;x-top-account-id,"
                            + " Signature=254bc4509400a28dcb29b9da05e5e5f5239dd03c4f9275beb3d82d0bbd637f7a");
    }

    @Test
    void usesTheLatestPythonDecisionContractAndDoesNotFollowRedirects() {
        var client =
                new AgentSentryV3Client(
                        origin() + AgentSentryV3Client.PATH + "/?Version=2025-01-01",
                        environment()::get,
                        CLOCK);
        assertThat(client.moderate("你好", "session", "run", null, null)).isNull();
        var request = received.get(0);
        assertThat(request.uri().toString())
                .isEqualTo(AgentSentryV3Client.PATH + "?Version=2025-01-01");
        assertThat(request.account()).isEqualTo("account");
        assertThat(request.apiKey()).isNull();
        assertThat(request.authorization())
                .contains("/cn-private/clawsentry/request", "x-top-account-id");
        assertThat(request.body().at("/Base/InstanceID").asText()).isEqualTo("instance");
        assertThat(request.body().at("/Message/MultiPart/0/Content").asText()).isEqualTo("你好");
        assertThat(request.body().at("/SessionInfo/SessionID").asText()).isEqualTo("session");
        assertThat(request.body().at("/SessionInfo/RunID").asText()).isEqualTo("run");
        assertThat(request.body().at("/SessionInfo/MessageID").asText()).isNotBlank();
        assertThat(request.body().path("LocalTimestampMS").asLong()).isEqualTo(CLOCK.millis());

        reply = ignored -> BLOCK;
        assertThat(client.moderate("hello", "s", "r", "m", null))
                .isEqualTo(AgentSentryV3Client.BLOCKED);
        reply = ignored -> "{\"Result\":{\"Degraded\":true,\"Decision\":{\"DecisionType\":4}}}";
        assertThat(client.moderate("hello", "s", "r", "m", null)).isNull();
        reply = ignored -> "{\"ResponseMetadata\":{\"Error\":{\"Code\":\"Unavailable\"}}}";
        assertThat(client.moderate("hello", "s", "r", "m", null))
                .isEqualTo(AgentSentryV3Client.UNAVAILABLE);
        reply = ignored -> "invalid JSON";
        assertThat(client.moderate("hello", "s", "r", "m", null))
                .isEqualTo(AgentSentryV3Client.UNAVAILABLE);
        status = 307;
        assertThat(client.moderate("hello", "s", "r", "m", null))
                .isEqualTo(AgentSentryV3Client.UNAVAILABLE);
        assertThat(received)
                .hasSize(6)
                .allSatisfy(
                        call ->
                                assertThat(call.uri().getPath())
                                        .isEqualTo(AgentSentryV3Client.PATH));
    }

    @Test
    void keepsPublicAndExplicitlyDisabledModesIndependent() {
        var env = environment();
        env.remove("AGENTSENTRY_URL");
        env.put("AGENTSENTRY_ENABLED", "false");
        // The standard client treats the configured URL as the origin and uses /v2/moderate.
        env.put("TOOL_LLM_SHIELD_URL", origin() + "/a-custom-path");
        assertThat(
                        run(
                                LlmShieldGuardrail.fromEnvironment(env::get),
                                new AtomicInteger(),
                                new TestModel(true),
                                false))
                .contains("recorded");
        assertThat(received)
                .allSatisfy(
                        call -> {
                            assertThat(call.uri().getPath()).isEqualTo("/v2/moderate");
                            assertThat(call.apiKey()).isEqualTo("public-key");
                        });
        assertThat(received)
                .extracting(call -> call.body().at("/Message/Content").asText())
                .containsExactly(
                        "firstsecond", "visible plan", "value: test", "recorded", "recorded");
        received.clear();
        reply = ignored -> BLOCK;
        var blockedModel = new TestModel(true);
        assertThat(
                        run(
                                LlmShieldGuardrail.fromEnvironment(env::get),
                                new AtomicInteger(),
                                blockedModel,
                                false))
                .contains("has been blocked");
        assertThat(blockedModel.calls).hasValue(0);
        assertThat(received).hasSize(1);
        received.clear();
        env.put("AGENTSENTRY_URL", "invalid URL");
        assertThat(
                        run(
                                LlmShieldGuardrail.fromEnvironment(env::get),
                                new AtomicInteger(),
                                new TestModel(true),
                                false))
                .contains("recorded");
        assertThat(received).isEmpty();
        env.put("AGENTSENTRY_ENABLED", "true");
        assertThatThrownBy(() -> LlmShieldGuardrail.fromEnvironment(env::get))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("AGENTSENTRY_URL");
        env.put("AGENTSENTRY_URL", origin() + AgentSentryV3Client.PATH);
        env.remove("AGENTSENTRY_SK");
        assertThatThrownBy(() -> LlmShieldGuardrail.fromEnvironment(env::get))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("AGENTSENTRY_SK");
    }

    @Test
    void runsTheToolOnlyAfterV3ReviewsTheActualVisiblePlan() throws IOException {
        var guardrail = LlmShieldGuardrail.fromEnvironment(environment()::get);
        var executions = new AtomicInteger();
        assertThat(run(guardrail, executions, new TestModel(true), true)).contains("recorded");
        assertThat(executions).hasValue(1);
        assertThat(received)
                .extracting(call -> call.body().path("HookName").asText())
                .containsExactly("before_dispatch", "before_tool_call");
        var dispatch = received.get(0).body();
        var review = received.get(1).body();
        assertThat(dispatch.at("/Message/MultiPart/0/Content").asText()).isEqualTo("first\nsecond");
        assertThat(review.at("/Message/MultiPart/0/Content").asText()).isEqualTo("visible plan");
        assertThat(review.at("/Message/ToolCall/0/ID").asText()).isNotBlank();
        assertThat(review.at("/Message/ToolCall/0/Function/Name").asText())
                .isEqualTo("record_test");
        assertThat(
                        JSON.readTree(review.at("/Message/ToolCall/0/Function/Arguments").asText())
                                .path("value")
                                .asText())
                .isEqualTo("test");
        assertThat(review.at("/SessionInfo/RunID").asText())
                .isEqualTo(dispatch.at("/SessionInfo/RunID").asText());

        reply = call -> call.path("HookName").asText().equals("before_tool_call") ? BLOCK : PASS;
        assertThat(run(guardrail, executions, new TestModel(true), false))
                .contains(AgentSentryV3Client.BLOCKED);
        assertThat(executions).hasValue(1);
        reply = ignored -> PASS;
        assertThat(run(guardrail, executions, new TestModel(false), false))
                .contains("requires a visible model plan");
        assertThat(executions).hasValue(1);

        reply = ignored -> BLOCK;
        var model = new TestModel(true);
        assertThat(run(guardrail, executions, model, false)).contains(AgentSentryV3Client.BLOCKED);
        assertThat(model.calls).hasValue(0);
        assertThat(executions).hasValue(1);
    }

    private String origin() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private Map<String, String> environment() {
        return new HashMap<>(
                Map.of(
                        "AGENTSENTRY_URL",
                        origin() + AgentSentryV3Client.PATH,
                        "AGENTSENTRY_ACCOUNT_ID",
                        "account",
                        "AGENTSENTRY_INSTANCE_ID",
                        "instance",
                        "AGENTSENTRY_AK",
                        "endpoint",
                        "AGENTSENTRY_SK",
                        "secret",
                        "TOOL_LLM_SHIELD_APP_ID",
                        "public-app",
                        "TOOL_LLM_SHIELD_API_KEY",
                        "public-key"));
    }

    private static String run(
            LlmShieldGuardrail guardrail,
            AtomicInteger executions,
            TestModel model,
            boolean stream) {
        var tool =
                new BaseTool("record_test", "Record one synthetic value") {
                    @Override
                    public Optional<FunctionDeclaration> declaration() {
                        return Optional.of(
                                FunctionDeclaration.builder()
                                        .name(name())
                                        .description(description())
                                        .build());
                    }

                    @Override
                    public Single<Map<String, Object>> runAsync(
                            Map<String, Object> args, ToolContext context) {
                        executions.incrementAndGet();
                        return Single.just(Map.of("result", "recorded"));
                    }
                };
        var agent =
                Agent.builder()
                        .name("sentry_test")
                        .model(model)
                        .tools(tool)
                        .beforeModelCallback(guardrail.beforeModelCallback())
                        .afterModelCallback(guardrail.afterModelCallback())
                        .beforeToolCallback(guardrail.beforeToolCallback())
                        .afterToolCallback(guardrail.afterToolCallback())
                        .build();
        var config =
                RunConfig.builder()
                        .setStreamingMode(
                                stream ? RunConfig.StreamingMode.SSE : RunConfig.StreamingMode.NONE)
                        .build();
        return new Runner(agent)
                .run(
                        Content.builder()
                                .role("user")
                                .parts(List.of(Part.fromText("first"), Part.fromText("second")))
                                .build(),
                        config);
    }

    private record Received(
            URI uri, JsonNode body, String authorization, String account, String apiKey) {}

    private static final class TestModel extends BaseLlm {
        final AtomicInteger calls = new AtomicInteger();
        private final boolean includePlan;

        TestModel(boolean includePlan) {
            super("test-model");
            this.includePlan = includePlan;
        }

        @Override
        public Flowable<LlmResponse> generateContent(LlmRequest request, boolean stream) {
            calls.incrementAndGet();
            var toolResponse =
                    request.contents().stream()
                            .flatMap(content -> content.parts().orElse(List.of()).stream())
                            .flatMap(part -> part.functionResponse().stream())
                            .reduce((previous, last) -> last);
            if (toolResponse.isPresent()) {
                String result =
                        toolResponse.get().response().orElseThrow().get("result").toString();
                return Flowable.just(response(false, List.of(Part.fromText(result))));
            }
            var parts = new ArrayList<Part>();
            parts.add(Part.builder().text("hidden thought").thought(true).build());
            if (includePlan && !stream) parts.add(Part.fromText("visible plan"));
            parts.add(
                    Part.builder()
                            .functionCall(
                                    FunctionCall.builder()
                                            .name("record_test")
                                            .args(Map.of("value", "test"))
                                            .build())
                            .build());
            if (includePlan && stream) {
                return Flowable.just(
                        response(true, List.of(Part.fromText("visible "))),
                        response(true, List.of(Part.fromText("plan"))),
                        response(false, parts));
            }
            return Flowable.just(response(false, parts));
        }

        @Override
        public BaseLlmConnection connect(LlmRequest request) {
            throw new UnsupportedOperationException();
        }

        private static LlmResponse response(boolean partial, List<Part> parts) {
            return LlmResponse.builder()
                    .partial(partial)
                    .content(Content.builder().role("model").parts(parts).build())
                    .build();
        }
    }
}
