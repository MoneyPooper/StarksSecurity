package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.network.ChatEvent;
import java.util.Map;

/**
 * Chat detection check with 5 sub-checks for monitoring chat-related security issues.
 * Evaluates for spam, profanity, bot-like messaging, and chat exploit patterns.
 * <p>
 * Sub-checks:
 * 1. evaluateSpam - detects chat spam patterns
 * 2. evaluateProfanity - detects profanity or inappropriate language
 * 3. evaluateBotPattern - detects bot-like messaging patterns
 * 4. evaluateThreat - detects threats or harmful content
 * 5. evaluateTiming - detects chat timing anomalies
 */
public class ChatCheck extends AbstractDetectionCheck {

    /**
     * Constructs a ChatCheck with a unique check ID and category.
     * Initializes with default configuration parameters optimized for chat security.
     */
    public ChatCheck() {
        super("chat", "chat");
        this.configuration = new CheckConfiguration(0.55f, 0.40f, 5, 0.85f, 15000L, 20);
    }

    /**
     * Constructs a ChatCheck with custom configuration.
     *
     * @param configuration the check configuration
     */
    public ChatCheck(CheckConfiguration configuration) {
        super("chat", "chat");
        this.configuration = configuration != null ? configuration : new CheckConfiguration();
    }

    @Override
    protected DetectionResult evaluateOverride(ChatEvent event, String playerId) {
        if (event == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Null chat event", new HashMap<>());
        }

        Map<String, Object> reading = event.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "No chat reading available", new HashMap<>());
        }

        // Sub-check 1: Spam detection
        float spamScore = evaluateSpam(reading);
        if (spamScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, spamScore, severityThreshold,
                    checkId, category,
                    "Chat spam detection triggered: " + String.format("%.2f", spamScore),
                    Map.of("spamScore", spamScore, "subCheck", "spam"));
        }

        // Sub-check 2: Profanity detection
        float profanityScore = evaluateProfanity(reading);
        if (profanityScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, profanityScore, severityThreshold,
                    checkId, category,
                    "Profanity detection triggered: " + String.format("%.2f", profanityScore),
                    Map.of("profanityScore", profanityScore, "subCheck", "profanity"));
        }

        // Sub-check 3: Bot pattern detection
        float botPatternScore = evaluateBotPattern(reading);
        if (botPatternScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, botPatternScore, severityThreshold,
                    checkId, category,
                    "Bot pattern detection triggered: " + String.format("%.2f", botPatternScore),
                    Map.of("botPatternScore", botPatternScore, "subCheck", "botPattern"));
        }

        // Sub-check 4: Threat detection
        float threatScore = evaluateThreat(reading);
        if (threatScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, threatScore, severityThreshold,
                    checkId, category,
                    "Threat detection triggered: " + String.format("%.2f", threatScore),
                    Map.of("threatScore", threatScore, "subCheck", "threat"));
        }

        // Sub-check 5: Timing anomaly detection
        float timingScore = evaluateChatTiming(reading);
        if (timingScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, timingScore, severityThreshold,
                    checkId, category,
                    "Chat timing anomaly triggered: " + String.format("%.2f", timingScore),
                    Map.of("timingScore", timingScore, "subCheck", "timing"));
        }

        // No sub-check triggered - return no violation
        return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                "Chat within normal parameters", new HashMap<>());
    }

    /**
     * Evaluates spam detection - detects chat spam patterns.
     *
     * @param reading the chat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateSpam(Map<String, Object> reading) {
        Integer messageCount = (Integer) reading.get("messageCount");
        Long timeWindow = (Long) reading.get("timeWindowMs");
        Boolean isSameContent = (Boolean) reading.get("isSameContent");

        if (messageCount == null || timeWindow == null || timeWindow <= 0) {
            return 0.0f;
        }

        // Calculate messages per time window
        float mps = (float) messageCount / (timeWindow.floatValue() / 1000.0f);

        // Threshold: more than 5 messages per second = spam
        float mpsThreshold = 5.0f;

        if (mps > mpsThreshold) {
            // Confidence scales with messages per second
            float confidence = Math.min(1.0f, 0.3f + (mps - mpsThreshold) * 0.12f);
            return Math.max(0.3f, confidence);
        }

        // Same content repetition
        if (isSameContent != null && isSameContent && messageCount > 3) {
            return 0.5f;
        }

        return 0.0f;
    }

    /**
     * Evaluates profanity detection - detects profanity or inappropriate language.
     *
     * @param reading the chat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateProfanity(Map<String, Object> reading) {
        String message = (String) reading.get("message");
        Boolean isFlagged = (Boolean) reading.get("isFlagged");

        if (message == null) {
            return 0.0f;
        }

        // Simple profanity check - list of common profane words
        String[] profaneWords = {"badword1", "badword2", "badword3", "shit", "damn", "ass", "bitch"};
        String lowerMessage = message.toLowerCase();

        for (String profaneWord : profaneWords) {
            if (lowerMessage.contains(profaneWord.toLowerCase())) {
                // Confidence based on position and frequency
                float confidence = 0.4f;
                // If flagged by server, increase confidence
                if (isFlagged != null && isFlagged) {
                    confidence = Math.min(1.0f, confidence + 0.3f);
                }
                return confidence;
            }
        }

        return 0.0f;
    }

    /**
     * Evaluates bot pattern detection - detects bot-like messaging patterns.
     *
     * @param reading the chat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateBotPattern(Map<String, Object> reading) {
        Integer messageCount = (Integer) reading.get("messageCount");
        Long lastMessageTime = (Long) reading.get("lastMessageTime");
        Long firstMessageTime = (Long) reading.get("firstMessageTime");
        Boolean rapidFire = (Boolean) reading.get("rapidFire");

        if (messageCount == null || lastMessageTime == null || firstMessageTime == null) {
            return 0.0f;
        }

        // Calculate message duration
        long duration = lastMessageTime - firstMessageTime;
        if (duration <= 0) {
            duration = 1; // Avoid division by zero
        }

        // Messages per second
        float mps = (float) messageCount / (duration / 1000.0f);

        // If rapid fire messaging
        if (rapidFire != null && rapidFire && mps > 3.0f) {
            return Math.min(1.0f, 0.3f + (mps - 3.0f) * 0.15f);
        }

        // If too many messages in short time regardless of rapid fire flag
        if (messageCount > 15 && duration < 30000L) {
            return 0.4f;
        }

        return 0.0f;
    }

    /**
     * Evaluates threat detection - detects threats or harmful content.
     *
     * @param reading the chat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateThreat(Map<String, Object> reading) {
        String message = (String) reading.get("message");
        Boolean isThreat = (Boolean) reading.get("isThreat");

        if (message == null) {
            return 0.0f;
        }

        // Simple threat pattern matching
        String[] threatPatterns = {"kill", "hurt", "harm", "die", "weapon", "bomb", "attack"};
        String lowerMessage = message.toLowerCase();

        for (String threatPattern : threatPatterns) {
            if (lowerMessage.contains(threatPattern.toLowerCase())) {
                return 0.5f; // Moderate confidence for threat keyword
            }
        }

        // If explicitly flagged as threat
        if (isThreat != null && isThreat) {
            return 0.8f;
        }

        return 0.0f;
    }

    /**
     * Evaluates chat timing anomaly detection.
     *
     * @param reading the chat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateChatTiming(Map<String, Object> reading) {
        Long messageTime1 = (Long) reading.get("messageTime1");
        Long messageTime2 = (Long) reading.get("messageTime2");
        Long messageTime3 = (Long) reading.get("messageTime3");

        if (messageTime1 == null || messageTime2 == null || messageTime3 == null) {
            return 0.0f;
        }

        // Calculate intervals
        long interval1 = messageTime2 - messageTime1;
        long interval2 = messageTime3 - messageTime2;

        // If intervals are extremely consistent (bot-like)
        if (Math.abs(interval1 - interval2) <= 5L) {
            return 0.55f; // Very consistent = likely bot
        }

        // If intervals are very short and regular
        if (interval1 < 200L && interval2 < 200L) {
            return 0.4f;
        }

        return 0.0f;
    }
}