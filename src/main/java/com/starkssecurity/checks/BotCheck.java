package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.network.Event;
import java.util.Map;

/**
 * Bot detection check with 5 sub-checks for monitoring bot-like behavior.
 * Evaluates for automated interactions, suspicious patterns, and bot activity.
 * <p>
 * Sub-checks:
 * 1. evaluateInteractionPattern - detects bot-like interaction patterns
 * 2. evaluateMovementPattern - detects suspicious movement patterns
 * 3. evaluateInventoryPattern - detects inventory manipulation patterns
 * 4. evaluateChatPattern - detects bot-like chat patterns
 * 5. evaluateTiming - detects timing-based bot indicators
 */
public class BotCheck extends AbstractDetectionCheck {

    /**
     * Constructs a BotCheck with a unique check ID and category.
     * Initializes with default configuration parameters optimized for bot detection.
     */
    public BotCheck() {
        super("bot", "bot");
        this.configuration = new CheckConfiguration(0.50f, 0.40f, 3, 0.88f, 15000L, 20);
    }

    /**
     * Constructs a BotCheck with custom configuration.
     *
     * @param configuration the check configuration
     */
    public BotCheck(CheckConfiguration configuration) {
        super("bot", "bot");
        this.configuration = configuration != null ? configuration : new CheckConfiguration();
    }

    @Override
    protected DetectionResult evaluateOverride(Event event, String playerId) {
        if (event == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Null event", new HashMap<>());
        }

        Map<String, Object> reading = event.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "No reading available", new HashMap<>());
        }

        // Sub-check 1: Interaction pattern evaluation
        float interactionScore = evaluateInteractionPattern(reading);
        if (interactionScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, interactionScore, severityThreshold,
                    checkId, category,
                    "Bot interaction pattern triggered: " + String.format("%.2f", interactionScore),
                    Map.of("interactionScore", interactionScore, "subCheck", "interactionPattern"));
        }

        // Sub-check 2: Movement pattern evaluation
        float movementScore = evaluateMovementPattern(reading);
        if (movementScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, movementScore, severityThreshold,
                    checkId, category,
                    "Bot movement pattern triggered: " + String.format("%.2f", movementScore),
                    Map.of("movementScore", movementScore, "subCheck", "movementPattern"));
        }

        // Sub-check 3: Inventory pattern evaluation
        float inventoryScore = evaluateInventoryPattern(reading);
        if (inventoryScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, inventoryScore, severityThreshold,
                    checkId, category,
                    "Bot inventory pattern triggered: " + String.format("%.2f", inventoryScore),
                    Map.of("inventoryScore", inventoryScore, "subCheck", "inventoryPattern"));
        }

        // Sub-check 4: Chat pattern evaluation
        float chatScore = evaluateChatPattern(reading);
        if (chatScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, chatScore, severityThreshold,
                    checkId, category,
                    "Bot chat pattern triggered: " + String.format("%.2f", chatScore),
                    Map.of("chatScore", chatScore, "subCheck", "chatPattern"));
        }

        // Sub-check 5: Timing-based bot detection
        float timingScore = evaluateTiming(reading);
        if (timingScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, timingScore, severityThreshold,
                    checkId, category,
                    "Bot timing anomaly triggered: " + String.format("%.2f", timingScore),
                    Map.of("timingScore", timingScore, "subCheck", "timing"));
        }

        // No sub-check triggered - return no violation
        return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                "Bot-like activity within normal parameters", new HashMap<>());
    }

    /**
     * Evaluates interaction pattern - detects bot-like interaction patterns.
     *
     * @param reading the reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateInteractionPattern(Map<String, Object> reading) {
        Integer interactionCount = (Integer) reading.get("interactionCount");
        Boolean isAutomated = (Boolean) reading.get("isAutomated");

        if (interactionCount == null) {
            return 0.0f;
        }

        // High interaction count may indicate botting
        if (interactionCount > 50) {
            return Math.min(1.0f, 0.3f + (interactionCount - 50) * 0.01f);
        }

        if (interactionCount > 20 && isAutomated != null && isAutomated) {
            return 0.5f;
        }

        return 0.0f;
    }

    /**
     * Evaluates movement pattern - detects suspicious movement patterns.
     *
     * @param reading the reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateMovementPattern(Map<String, Object> reading) {
        String movementType = (String) reading.get("movementType");
        Float speed = (Float) reading.get("speed");

        if (movementType == null) {
            return 0.0f;
        }

        // Known bot-like movement patterns
        String[] botMovementPatterns = {"scripted", "patterned", "circular", "figure8",
                "repetitive", "orbit"};

        for (String botPattern : botMovementPatterns) {
            if (movementType.contains(botPattern)) {
                if (speed != null && speed > 0.5f) {
                    return Math.min(1.0f, 0.3f + speed * 0.4f);
                }
                return 0.3f;
            }
        }

        return 0.0f;
    }

    /**
     * Evaluates inventory pattern - detects inventory manipulation patterns.
     *
     * @param reading the reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateInventoryPattern(Map<String, Object> reading) {
        Integer inventoryChangeCount = (Integer) reading.get("inventoryChangeCount");
        Integer slotChangeCount = (Integer) reading.get("slotChangeCount");

        if (inventoryChangeCount == null) {
            return 0.0f;
        }

        // High inventory change count may indicate automated inventory manipulation
        if (inventoryChangeCount > 30) {
            return Math.min(1.0f, 0.2f + (inventoryChangeCount - 30) * 0.02f);
        }

        if (slotChangeCount != null && slotChangeChange > 20) {
            return Math.min(1.0f, 0.3f + (slotChangeCount - 20) * 0.025f);
        }

        return 0.0f;
    }

    /**
     * Evaluates chat pattern - detects bot-like chat patterns.
     *
     * @param reading the reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateChatPattern(Map<String, Object> reading) {
        Integer messageCount = (Integer) reading.get("messageCount");
        Long timeWindow = (Long) reading.get("timeWindowMs");
        Boolean rapidFire = (Boolean) reading.get("rapidFire");

        if (messageCount == null || timeWindow == null) {
            return 0.0f;
        }

        // Calculate messages per time window
        float mps = (float) messageCount / (timeWindow.floatValue() / 1000.0f);

        // Rapid fire chatting
        if (rapidFire != null && rapidFire && mps > 5.0f) {
            return Math.min(1.0f, 0.3f + (mps - 5.0f) * 0.1f);
        }

        // High message count in short time
        if (messageCount > 20 && timeWindow < 60000L) {
            return 0.4f;
        }

        return 0.0f;
    }

    /**
     * Evaluates timing-based bot detection.
     *
     * @param reading the reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateTiming(Map<String, Object> reading) {
        Long eventTime1 = (Long) reading.get("eventTime1");
        Long eventTime2 = (Long) reading.get("eventTime2");

        if (eventTime1 == null || eventTime2 == null) {
            return 0.0f;
        }

        long interval = eventTime2 - eventTime1;

        // Very consistent intervals suggest automated behavior
        if (interval > 0) {
            // Check for regular patterns across multiple events
            if (interval < 500L) {
                return 0.3f; // Very fast, possibly automated
            }
            if (interval < 1000L) {
                return 0.2f; // Fast pacing
            }
        }

        return 0.0f;
    }
}