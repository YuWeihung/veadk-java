/** Copyright (c) 2025 Beijing Volcano Engine Technology Co., Ltd. */
package com.volcengine.veadk.security.shield;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.adk.agents.CallbackContext;
import com.google.adk.agents.Callbacks;
import com.google.adk.models.LlmResponse;
import com.google.genai.types.Content;
import com.google.genai.types.Part;
import io.reactivex.rxjava3.core.Maybe;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** AgentSentry V3 reviews user text and visible model plans before tool execution. */
final class AgentSentryGuardrail {
    private static final String UNSUPPORTED_INPUT =
            "Unsupported input: AgentSentry text moderation requires visible text.";
    private static final String MISSING_PLAN =
            "Tool execution requires a visible model plan; none was provided.";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final AgentSentryV3Client client;

    AgentSentryGuardrail(AgentSentryV3Client client) {
        this.client = client;
    }

    Callbacks.BeforeModelCallback beforeModelCallback() {
        return (context, request) ->
                Maybe.fromCallable(
                        () -> {
                            InvocationState state = state(context);
                            synchronized (state) {
                                state.plans.clear();
                                state.partialText.setLength(0);
                                if (!state.dispatchChecked) {
                                    Content input =
                                            context.userContent()
                                                    .orElseGet(
                                                            () ->
                                                                    latestUserContent(
                                                                            request.build()
                                                                                    .contents()));
                                    if (input != null) {
                                        String text = visibleText(input);
                                        state.dispatchBlock =
                                                text.isBlank()
                                                        ? UNSUPPORTED_INPUT
                                                        : review(context, text, null);
                                    }
                                    state.dispatchChecked = true;
                                }
                                return state.dispatchBlock == null
                                        ? null
                                        : LlmResponse.builder()
                                                .content(
                                                        Content.builder()
                                                                .role("model")
                                                                .parts(
                                                                        Part.fromText(
                                                                                state.dispatchBlock))
                                                                .build())
                                                .build();
                            }
                        });
    }

    Callbacks.AfterModelCallback afterModelCallback() {
        return (context, response) ->
                Maybe.fromAction(
                        () -> {
                            Content content = response.content().orElse(null);
                            if (content == null) return;
                            InvocationState state = state(context);
                            String text = visibleText(content);
                            synchronized (state) {
                                if (response.partial().orElse(false)) {
                                    state.partialText.append(text);
                                    return;
                                }
                                String partial = state.partialText.toString();
                                String plan = text.startsWith(partial) ? text : partial + text;
                                if (plan.isBlank()) return;
                                for (Part part : content.parts().orElse(List.of())) {
                                    part.functionCall()
                                            .ifPresent(
                                                    call ->
                                                            call.name()
                                                                    .ifPresent(
                                                                            name -> {
                                                                                CallKey key =
                                                                                        new CallKey(
                                                                                                name,
                                                                                                JSON
                                                                                                        .valueToTree(
                                                                                                                call.args()
                                                                                                                        .orElse(
                                                                                                                                Map
                                                                                                                                        .of())));
                                                                                state.plans.put(
                                                                                        key, plan);
                                                                            }));
                                }
                            }
                        });
    }

    Callbacks.BeforeToolCallback beforeToolCallback() {
        return (invocation, tool, args, context) ->
                Maybe.fromCallable(
                        () -> {
                            InvocationState state = state(context);
                            JsonNode arguments = JSON.valueToTree(args);
                            String plan;
                            synchronized (state) {
                                plan = state.plans.remove(new CallKey(tool.name(), arguments));
                            }
                            if (plan == null) {
                                return Map.of(
                                        "result",
                                        MISSING_PLAN,
                                        "reason",
                                        "missing_visible_execution_plan");
                            }
                            var call =
                                    new AgentSentryV3Client.ToolCall(
                                            context.functionCallId().orElse(""),
                                            tool.name(),
                                            arguments);
                            String block = review(context, plan, call);
                            return block == null ? null : Map.of("result", block);
                        });
    }

    private String review(CallbackContext context, String text, AgentSentryV3Client.ToolCall tool) {
        return client.moderate(
                text, context.sessionId(), context.invocationId(), context.eventId(), tool);
    }

    private static InvocationState state(CallbackContext context) {
        // ADK shares callback data within the invocation, without persisting it in the session.
        String key =
                "veadk:agentsentry:v3:" + context.agentName() + ":" + context.branch().orElse("");
        return (InvocationState)
                context.invocationContext()
                        .callbackContextData()
                        .computeIfAbsent(key, ignored -> new InvocationState());
    }

    private static Content latestUserContent(List<Content> contents) {
        for (int i = contents.size() - 1; i >= 0; i--) {
            Content content = contents.get(i);
            if ("user".equals(content.role().orElse(""))
                    && content.parts().orElse(List.of()).stream()
                            .noneMatch(part -> part.functionResponse().isPresent())) return content;
        }
        return null;
    }

    private static String visibleText(Content content) {
        return content.parts().orElse(List.of()).stream()
                .filter(part -> !part.thought().orElse(false))
                .flatMap(part -> part.text().stream())
                .filter(text -> !text.isEmpty())
                .collect(Collectors.joining("\n"));
    }

    private record CallKey(String name, JsonNode arguments) {}

    private static final class InvocationState {
        final Map<CallKey, String> plans = new HashMap<>();
        final StringBuilder partialText = new StringBuilder();
        boolean dispatchChecked;
        String dispatchBlock;
    }
}
