package com.starkssecurity.detection.checks;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bot detection check with 5 sub-checks:
 * 1. evaluateBotMovement - detects bot-like movement patterns
 * 2. evaluateChatAnalysis - detects bot-like chat patterns
 * 3. evaluateResponseTime - detects inhuman response times
 * 4. evaluateTaskAutomation - detects task automation patterns
 * 5. evaluateInventoryPatterns - detects bot-like inventory manipulation
 *
 * Uses MovementEvent and ChatEvent for bot detection
 */
public class BotCheck extends DetectionCheck {

    /**
     * Constructs a BotCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public BotCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("bot", "bot", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.65;
        this.severityThreshold = 0.50;
        this.punishThreshold = 4;
        this.violationDecayRate = 0.88;
        this.decayIntervalMs = 10000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        // Bot check can evaluate both MovementEvent and ChatEvent
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        if (event instanceof MovementEvent) {
            MovementEvent movementEvent = (MovementEvent) event;
            MovementEvent.MovementReading reading = movementEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate bot movement patterns
                boolean botMovement = evaluateBotMovement(reading);
                if (botMovement) {
                    confidence += 0.30;
                    violations.add("botMovement");
                    evidence.put("botMovement", true);
                }

                // Evaluate response time (based on movement timing)
                boolean responseTime = evaluateResponseTime(reading);
                if (responseTime) {
                    confidence += 0.20;
                    violations.add("responseTime");
                    evidence.put("responseTime", true);
                }
            }
        } else if (event instanceof ChatEvent) {
            ChatEvent chatEvent = (ChatEvent) event;
            ChatEvent.ChatReading reading = chatEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate chat analysis for bot patterns
                boolean chatAnalysis = evaluateChatAnalysis(reading);
                if (chatAnalysis) {
                    confidence += 0.35;
                    violations.add("chatAnalysis");
                    evidence.put("chatAnalysis", true);
                }

                // Evaluate task automation patterns
                boolean taskAutomation = evaluateTaskAutomation(reading);
                if (taskAutomation) {
                    confidence += 0.20;
                    violations.add("taskAutomation");
                    evidence.put("taskAutomation", true);
                }
            }
        }

        // Determine if this is a violation
        boolean isViolation = confidence >= alertThreshold;
        if (isViolation) {
            totalViolations.incrementAndGet();
        }

        // Decay confidence based on history and decay rate
        decayConfidence(playerUniqueId, confidence);

        // Build description based on violations found
        String description;
        if (violations.isEmpty()) {
            description = "No bot anomalies detected";
        } else {
            description = "Bot anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate bot movement.
     * Detects movement patterns consistent with bots.
     */
    private boolean evaluateBotMovement(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 5) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        // Check for perfectly straight-line movement (bot-like)
        int straightLineCount = 0;
        for (int i = 2; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev2 = entries.get(i - 2);
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);

            // Calculate vectors
            double v1x = prev.getX() - prev2.getX();
            double v1y = prev.getY() - prev2.getY();
            double v1z = prev.getZ() - prev2.getZ();
            double v2x = curr.getX() - prev.getX();
            double v2y = curr.getY() - prev.getY();
            double v2z = curr.getZ() - prev.getZ();

            // Dot product to check if directions are similar
            double dot = v1x * v2x + v1y * v2y + v1z * v2z;
            double mag1 = Math.sqrt(v1x * v1x + v1y * v1y + v1z * v1z);
            double mag2 = Math.sqrt(v2x * v2x + v2y * v2y + v2z * v2z);

            if (mag1 > 0 && mag2 > 0) {
                double cosTheta = dot / (mag1 * mag2);
                // Very similar directions (cosine close to 1) suggest straight-line/bot movement
                if (cosTheta > 0.9) {
                    straightLineCount++;
                }
            }
        }

        // More than 60% of transitions are straight-line suggests bot movement
        return straightLineCount > entries.size() * 0.6;
    }

    /**
     * Sub-check 2: Evaluate chat analysis for bot patterns.
     * Detects bot-like chat behavior.
     */
    private boolean evaluateChatAnalysis(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        // Analyze chat patterns for bot indicators
        int commandCount = 0;
        int repeatedMessageCount = 0;
        Set<String> uniqueMessages = new HashSet<>();

        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null) {
                uniqueMessages.add(message);
                if (message.startsWith("/")) {
                    commandCount++;
                }
                // Check for repeated messages
                if (entries.stream().anyMatch(e -> e.getMessage() != null && e.getMessage().equals(message))) {
                    repeatedMessageCount++;
                }
            }
        }

        // Bot patterns: high command usage + low uniqueness + repeated messages
        double uniqueness = (double) uniqueMessages.size() / entries.size();
        double commandRatio = (double) commandCount / entries.size();
        double repeatRatio = (double) repeatedMessageCount / entries.size();

        // Bot-like: low uniqueness (< 0.4), some commands, some repetition
        return uniqueness < 0.4 && commandRatio > 0.1 && repeatRatio > 0.1;
    }

    /**
     * Sub-check 3: Evaluate response time.
     * Detects inhuman response times (too fast for human reaction).
     */
    private boolean evaluateResponseTime(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        long totalTime = 0;
        int count = 0;

        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);
            long timeDiff = curr.getTimestamp() - prev.getTimestamp();
            if (timeDiff > 0) {
                totalTime += timeDiff;
                count++;
            }
        }

        if (count == 0) return false;

        long averageTime = totalTime / count;
        // Human response times are typically > 100ms; bots can be < 50ms
        return averageTime < 50L;
    }

    /**
     * Sub-check 4: Evaluate task automation.
     * Detects patterns consistent with automated task execution.
     */
    private boolean evaluateTaskAutomation(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        // Check for very regular time intervals between messages
        long totalInterval = 0;
        int intervalCount = 0;

        for (int i = 1; i < entries.size(); i++) {
            long currTime = entries.get(i).getTimestamp();
            long prevTime = entries.get(i - 1).getTimestamp();
            long interval = currTime - prevTime;
            if (interval > 0) {
                totalInterval += interval;
                intervalCount++;
            }
        }

        if (intervalCount == 0) return false;

        long averageInterval = totalInterval / intervalCount;
        // Very consistent/regular intervals suggest automation (e.g., exactly 1000ms, 2000ms, etc.)
        // Bots tend to have very consistent timing
        return intervalCount > 3 && averageInterval > 0 && averageInterval < 2000;
    }

    /**
     * Sub-check 5: Evaluate inventory patterns.
     * Detects bot-like inventory manipulation patterns.
     * (Simplified - would need actual inventory data in full implementation)
     */
    private boolean evaluateInventoryPatterns(MovementEvent.MovementReading reading) {
        // Simplified check - in full implementation would analyze inventory changes
        // For now, check movement patterns that suggest inventory botting
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        int stationeryCount = 0;

        // Players botting often move in very specific patterns
        for (MovementEvent.MovementReading.Entry entry : entries) {
            // Check for repetitive X/Z movement without Y changes (mining/ farming bots)
            if (Math.abs(entry.getVelocityX()) > 0.1 && Math.abs(entry.getVelocityZ()) > 0.1
                    && Math.abs(entry.getVelocityY()) < 0.1) {
                stationeryCount++;
            }
        }

        // More than 50% of entries show botting movement patterns
        double ratio = (double) stationeryCount / entries.size();
        return ratio > 0.5;
    }

    @Override
    protected void storeViolationRecord(PunishmentRecord record) {
        // Store violation record via storage manager
        if (storageManager != null) {
            Map<String, Object> recordMap = new HashMap<>();
            recordMap.put("playerName", record.getPlayerName());
            recordMap.put("checkId", record.getCheckId());
            recordMap.put("severity", record.getSeverity());
            recordMap.put("actionTaken", record.getActionTaken());
            recordMap.put("timestamp", record.getFormattedTimestamp());
            recordMap.put("buildSummary", record.buildSummary());
            storageManager.storeConfig("bot_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new BotCheck(storageManager, permissionManager);
    }
}