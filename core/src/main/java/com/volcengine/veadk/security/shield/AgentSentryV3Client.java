/** Copyright (c) 2025 Beijing Volcano Engine Technology Co., Ltd. */
package com.volcengine.veadk.security.shield;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.volcengine.veadk.security.VolcengineV4Signer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Private AgentSentry Moderate V3 transport using Endpoint AK/SK. */
final class AgentSentryV3Client {
    static final String PATH = "/OpenTOP/V3/Lumen/Moderate";
    static final String BLOCKED = "Your request has been blocked by the security policy.";
    static final String UNAVAILABLE =
            "The security service is unavailable. Please try again later.";
    private static final String QUERY = "Version=2025-01-01";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Logger LOGGER = LoggerFactory.getLogger(AgentSentryV3Client.class);

    private final HttpClient http =
            HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    private final URI endpoint;
    private final String accountId;
    private final String instanceId;
    private final String accessKey;
    private final String secretKey;
    private final String region;
    private final Clock clock;

    AgentSentryV3Client(String url, Function<String, String> environment, Clock clock) {
        endpoint = endpoint(url);
        accountId = required(environment.apply("AGENTSENTRY_ACCOUNT_ID"), "AGENTSENTRY_ACCOUNT_ID");
        instanceId =
                required(environment.apply("AGENTSENTRY_INSTANCE_ID"), "AGENTSENTRY_INSTANCE_ID");
        accessKey = required(environment.apply("AGENTSENTRY_AK"), "AGENTSENTRY_AK");
        secretKey = required(environment.apply("AGENTSENTRY_SK"), "AGENTSENTRY_SK");
        region =
                required(
                        Objects.toString(environment.apply("AGENTSENTRY_REGION"), "cn-private"),
                        "AGENTSENTRY_REGION");
        this.clock = clock;
    }

    record ToolCall(String id, String name, JsonNode arguments) {}

    String moderate(String text, String sessionId, String runId, String messageId, ToolCall tool) {
        String hook = tool == null ? "before_dispatch" : "before_tool_call";
        sessionId = idOrNew(sessionId);
        long timestamp = clock.millis();
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("Role", tool == null ? "user" : "assistant");
        message.put("MultiPart", List.of(Map.of("Content", text, "ContentType", 1)));
        if (tool != null) {
            message.put(
                    "ToolCall",
                    List.of(
                            Map.of(
                                    "ID",
                                    tool.id(),
                                    "Type",
                                    "function",
                                    "Function",
                                    Map.of(
                                            "Name",
                                            tool.name(),
                                            "Arguments",
                                            tool.arguments().toString()))));
        }
        Map<String, Object> payload =
                Map.of(
                        "Base",
                        Map.of("InstanceID", instanceId),
                        "Message",
                        message,
                        "SessionInfo",
                        Map.of(
                                "SessionID",
                                sessionId,
                                "RunID",
                                idOrNew(runId),
                                "MessageID",
                                idOrNew(messageId)),
                        "SessionID",
                        sessionId,
                        "LocalTimestamp",
                        timestamp / 1000,
                        "LocalTimestampMS",
                        timestamp,
                        "HookName",
                        hook,
                        "IsGroup",
                        false);

        try {
            byte[] body = JSON.writeValueAsBytes(payload);
            var request =
                    HttpRequest.newBuilder(endpoint)
                            .timeout(Duration.ofSeconds(50))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(body));
            VolcengineV4Signer.sign(
                            endpoint,
                            QUERY,
                            body,
                            region,
                            "clawsentry",
                            accessKey,
                            secretKey,
                            "",
                            clock,
                            Map.of("X-Top-Account-Id", accountId))
                    .forEach(request::header);
            var response = http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                LOGGER.warn("AgentSentry V3 hook={} HTTP status={}", hook, response.statusCode());
                return UNAVAILABLE;
            }
            return readDecision(hook, JSON.readTree(response.body()));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return UNAVAILABLE;
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(
                    "AgentSentry V3 transport or response error ({})",
                    e.getClass().getSimpleName());
            return UNAVAILABLE;
        }
    }

    private static String readDecision(String hook, JsonNode response) {
        if (response == null || !response.isObject()) return UNAVAILABLE;
        JsonNode metadata = response.path("ResponseMetadata");
        JsonNode result = response.path("Result");
        JsonNode decision = result.path("Decision");
        JsonNode error = metadata.path("Error");
        if (invalidObject(metadata)
                || invalidObject(result)
                || invalidObject(decision)
                || (!error.isMissingNode()
                        && !error.isNull()
                        && (!error.isContainerNode() || !error.isEmpty()))) {
            LOGGER.warn(
                    "AgentSentry V3 API error request_id={}", metadata.path("RequestId").asText());
            return UNAVAILABLE;
        }
        JsonNode type = decision.path("DecisionType");
        LOGGER.debug(
                "AgentSentry V3 hook={} request_id={} decision={} degraded={}",
                hook,
                metadata.path("RequestId").asText(),
                type.asText(),
                result.path("Degraded").asText());
        // Match Python: a successful response only interrupts on an explicit BLOCK decision.
        try {
            BigInteger normalized =
                    type.isNumber()
                            ? type.decimalValue().toBigInteger()
                            : type.isTextual()
                                    ? new BigInteger(type.asText().trim())
                                    : BigInteger.ZERO;
            return BigInteger.TWO.equals(normalized) ? BLOCKED : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean invalidObject(JsonNode node) {
        return !node.isObject() && !node.isNull() && !node.isMissingNode();
    }

    private static URI endpoint(String url) {
        try {
            URI parsed = URI.create(url);
            String scheme = Objects.toString(parsed.getScheme(), "").toLowerCase(Locale.ROOT);
            if ((scheme.equals("http") || scheme.equals("https"))
                    && parsed.getHost() != null
                    && parsed.getRawUserInfo() == null
                    && parsed.getRawFragment() == null
                    && PATH.equals(parsed.getRawPath().replaceFirst("/+$", ""))
                    && (parsed.getRawQuery() == null
                            || parsed.getRawQuery().isEmpty()
                            || QUERY.equals(parsed.getRawQuery()))) {
                return URI.create(
                        scheme
                                + "://"
                                + parsed.getRawAuthority().toLowerCase(Locale.ROOT)
                                + PATH
                                + "?"
                                + QUERY);
            }
        } catch (IllegalArgumentException ignored) {
            // Do not surface the invalid URL, which might contain credentials.
        }
        throw new IllegalArgumentException(
                "AGENTSENTRY_URL must point to " + PATH + " over HTTP or HTTPS.");
    }

    private static String required(String value, String name) {
        if (value == null || value.isBlank())
            throw new IllegalArgumentException(name + " must be set.");
        return value.trim();
    }

    private static String idOrNew(String value) {
        return value == null || value.isEmpty() ? UUID.randomUUID().toString() : value;
    }
}
