/** Copyright (c) 2025 Beijing Volcano Engine Technology Co., Ltd. */
package com.volcengine.veadk.security.shield;

import com.google.adk.agents.Callbacks;
import com.google.adk.models.LlmResponse;
import com.google.adk.tools.BaseTool;
import com.google.genai.types.Content;
import com.google.genai.types.Part;
import io.reactivex.rxjava3.core.Maybe;
import java.net.URI;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Four-hook LLM Shield guardrail compatible with veadk-python. */
public final class LlmShieldGuardrail {
    private static final Logger LOGGER = LoggerFactory.getLogger(LlmShieldGuardrail.class);
    private static final String FAILURE =
            "Your request has been blocked because content moderation is unavailable.";
    private final LlmShieldClient client;
    private final FailureMode failureMode;
    private final Set<String> protectedTools;
    private final AgentSentryGuardrail agentSentry;

    public enum FailureMode {
        ALLOW,
        BLOCK
    }

    public LlmShieldGuardrail(LlmShieldClient client) {
        this(client, FailureMode.ALLOW, Set.of());
    }

    public LlmShieldGuardrail(
            LlmShieldClient client, FailureMode failureMode, Set<String> protectedTools) {
        this(client, failureMode, protectedTools, null);
    }

    private LlmShieldGuardrail(
            LlmShieldClient client,
            FailureMode failureMode,
            Set<String> protectedTools,
            AgentSentryGuardrail agentSentry) {
        this.client = Objects.requireNonNull(client);
        this.failureMode = Objects.requireNonNull(failureMode);
        this.protectedTools = protectedTools == null ? Set.of() : Set.copyOf(protectedTools);
        this.agentSentry = agentSentry;
    }

    /** Selects AgentSentry V3 when configured, or standard LLM Shield otherwise. */
    public static LlmShieldGuardrail fromEnvironment() {
        return fromEnvironment(System::getenv);
    }

    static LlmShieldGuardrail fromEnvironment(Function<String, String> environment) {
        String sentryUrl = Objects.toString(environment.apply("AGENTSENTRY_URL"), "").trim();
        if (sentryUrl.isEmpty()) {
            String shieldUrl =
                    Objects.toString(environment.apply("TOOL_LLM_SHIELD_URL"), "").trim();
            if (AgentSentryV3Client.PATH.equals(
                    Objects.toString(URI.create(shieldUrl).getPath(), "")
                            .replaceFirst("/+$", ""))) {
                throw new IllegalArgumentException(
                        "Configure V3 with AGENTSENTRY_URL, not TOOL_LLM_SHIELD_URL.");
            }
            return new LlmShieldGuardrail(HttpLlmShieldClient.fromEnvironment(environment));
        }
        LlmShieldClient inactiveShield =
                (message, role, hook, session, invocation) -> Optional.empty();
        return switch (Objects.toString(environment.apply("AGENTSENTRY_ENABLED"), "true")
                .trim()
                .toLowerCase(Locale.ROOT)) {
            case "1", "true", "yes", "on" ->
                    new LlmShieldGuardrail(
                            inactiveShield,
                            FailureMode.ALLOW,
                            Set.of(),
                            new AgentSentryGuardrail(
                                    new AgentSentryV3Client(
                                            sentryUrl, environment, Clock.systemUTC())));
            case "0", "false", "no", "off" -> new LlmShieldGuardrail(inactiveShield);
            default -> throw new IllegalArgumentException("AGENTSENTRY_ENABLED must be a boolean.");
        };
    }

    public Callbacks.BeforeModelCallback beforeModelCallback() {
        if (agentSentry != null) return agentSentry.beforeModelCallback();
        return (context, request) ->
                Maybe.fromCallable(
                        () -> {
                            List<Content> contents = request.build().contents();
                            if (contents.isEmpty()) return null;
                            Content last = contents.get(contents.size() - 1);
                            if (!"user".equals(last.role().orElse("")) || last.text().isBlank())
                                return null;
                            String blocked =
                                    moderate(
                                            last.text(),
                                            "user",
                                            "before_model",
                                            context.sessionId(),
                                            context.invocationId());
                            return blocked == null ? null : response(blocked);
                        });
    }

    public Callbacks.AfterModelCallback afterModelCallback() {
        if (agentSentry != null) return agentSentry.afterModelCallback();
        return (context, response) ->
                Maybe.fromCallable(
                        () -> {
                            Content content = response.content().orElse(null);
                            if (content == null
                                    || !"model".equals(content.role().orElse(""))
                                    || content.text().isBlank()) return null;
                            String blocked =
                                    moderate(
                                            content.text(),
                                            "assistant",
                                            "after_model",
                                            context.sessionId(),
                                            context.invocationId());
                            return blocked == null ? null : response(blocked);
                        });
    }

    public Callbacks.BeforeToolCallback beforeToolCallback() {
        if (agentSentry != null) return agentSentry.beforeToolCallback();
        return (invocation, tool, args, toolContext) ->
                Maybe.fromCallable(
                        () -> {
                            if (!protects(tool)) return null;
                            List<String> lines = new ArrayList<>();
                            args.forEach((key, value) -> lines.add(key + ": " + value));
                            String blocked =
                                    moderate(
                                            String.join("\n", lines),
                                            "user",
                                            "before_tool_call",
                                            invocation.session().id(),
                                            invocation.invocationId());
                            return blocked == null ? null : Map.of("result", blocked);
                        });
    }

    public Callbacks.AfterToolCallback afterToolCallback() {
        if (agentSentry != null) return (invocation, tool, args, context, result) -> Maybe.empty();
        return (invocation, tool, args, toolContext, toolResponse) ->
                Maybe.fromCallable(
                        () -> {
                            if (!protects(tool)) return null;
                            String message =
                                    toolResponse instanceof Map<?, ?> map
                                            ? String.join(
                                                    "\n",
                                                    map.values().stream()
                                                            .map(String::valueOf)
                                                            .toList())
                                            : String.valueOf(toolResponse);
                            String blocked =
                                    moderate(
                                            message,
                                            "assistant",
                                            "after_tool_call",
                                            invocation.session().id(),
                                            invocation.invocationId());
                            return blocked == null ? null : Map.of("result", blocked);
                        });
    }

    private boolean protects(BaseTool tool) {
        return protectedTools.isEmpty() || protectedTools.contains(tool.name());
    }

    private String moderate(
            String message, String role, String hook, String sessionId, String invocationId) {
        if (message == null || message.isBlank()) return null;
        try {
            return client.moderate(message, role, hook, sessionId, invocationId).orElse(null);
        } catch (Exception e) {
            LOGGER.warn("LLM Shield {} failed; failure mode is {}.", hook, failureMode, e);
            return failureMode == FailureMode.BLOCK ? FAILURE : null;
        }
    }

    private static LlmResponse response(String text) {
        Content content =
                Content.builder().role("model").parts(List.of(Part.fromText(text))).build();
        // ADK treats partial events as unfinished and would call the model again after a block.
        return LlmResponse.builder().content(content).build();
    }
}
