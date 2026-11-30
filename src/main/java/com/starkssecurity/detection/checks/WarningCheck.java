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
 * Warning detection check with 5 sub-checks:
 * 1. evaluateSpamWarning - detects mild chat spam
 * 2. evaluateSuspiciousPatternWarning - detects suspicious but non-critical patterns
 * 3. evaluateMildFlightWarning - detects mild flight anomalies
 * 4. evaluateMildSpeedWarning - detects mild speed anomalies
 * 5. evaluateMildCombatWarning - detects mild combat anomalies
 *
 * Configuration: alertThreshold 0.50, severityThreshold 0.30, punishThreshold 2,
 * violationDecayRate 0.85, decayIntervalMs 10000
 */
public class WarningCheck extends DetectionCheck {

    /**
     * Constructs a WarningCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public WarningCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("warning", "warning", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.50;
        this.severityThreshold = 0.30;
        this.punishThreshold = 2;
        this.violationDecayRate = 0.85;
        this.decayIntervalMs = 10000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        // Warning check is flexible - it can evaluate various event types
        // For now, evaluate based on event type detection
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        // Determine what type of event we have and evaluate accordingly
        if (event instanceof MovementEvent) {
            MovementEvent movementEvent = (MovementEvent) event;
            MovementEvent.MovementReading reading = movementEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate mild movement warnings
                boolean mildFlight = evaluateMildFlightWarning(reading);
                if (mildFlight) {
                    confidence += 0.20;
                    violations.add("mildFlight");
                    evidence.put("mildFlight", true);
                }

                boolean mildSpeed = evaluateMildSpeedWarning(reading);
                if (mildSpeed) {
                    confidence += 0.20;
                    violations.add("mildSpeed");
                    evidence.put("mildSpeed", true);
                }
            }
        } else if (event instanceof CombatEvent) {
            CombatEvent combatEvent = (CombatEvent) event;
            CombatEvent.CombatReading reading = combatEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                boolean mildCombat = evaluateMildCombatWarning(reading);
                if (mildCombat) {
                    confidence += 0.25;
                    violations.add("mildCombat");
                    evidence.put("mildCombat", true);
                }
            }
        } else if (event instanceof ChatEvent) {
            ChatEvent chatEvent = (ChatEvent) event;
            ChatEvent.ChatReading reading = chatEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                boolean spamWarning = evaluateSpamWarning(reading);
                if (spamWarning) {
                    confidence += 0.25;
                    violations.add("spamWarning");
                    evidence.put("spamWarning", true);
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
            description = "No warning anomalies detected";
        } else {
            description = "Warning anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate spam warning.
     * Detects mild chat spam patterns.
     */
    private boolean evaluateSpamWarning(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        // Simple spam check: many short messages
        int shortMessageCount = 0;
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null && message.length() < 10) {
                shortMessageCount++;
            }
        }

        // More than half short messages suggests mild spam
        double ratio = (double) shortMessageCount / entries.size();
        return ratio > 0.5;
    }

    /**
     * Sub-check 2: Evaluate suspicious pattern warning.
     * Detects suspicious but non-critical patterns.
     */
    private boolean evaluateSuspiciousPatternWarning(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.isEmpty()) return false;

        // Check for patterns that are suspicious but not severe
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null) {
                // Suspicious but not threatening: caps lock, repeated chars, etc.
                if (message.equals(message.toUpperCase()) && message.length() > 10) {
                    return true; // Caps lock usage
                }
                // Repeated characters pattern
                if (message.matches("(.)\\1{3,}")) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Sub-check 3: Evaluate mild flight warning.
     * Detects mild flight anomalies (less severe than full flight check).
     */
    private boolean evaluateMildFlightWarning(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        double maxYChange = 0.0;

        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);
            double yDiff = Math.abs(curr.getY() - prev.getY());
            maxYChange = Math.max(maxYChange, yDiff);
        }

        // Mild flight: moderate Y changes (1.0-1.5)
        return maxYChange >= 1.0 && maxYChange < 1.5;
    }

    /**
     * Sub-check 4: Evaluate mild speed warning.
     * Detects mild speed anomalies.
     */
    private boolean evaluateMildSpeedWarning(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        double totalSpeed = 0.0;

        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);
            double dx = curr.getX() - prev.getX();
            double dy = curr.getY() - prev.getY();
            double dz = curr.getZ() - prev.getZ();
            double distance = Math.sqrt(dx * dx + dy * dy + dz * dz);
            totalSpeed += distance;
        }

        double averageSpeed = totalSpeed / (entries.size() - 1);
        // Mild speed: above normal but not extreme (1.5-2.0)
        return averageSpeed > 1.5 && averageSpeed < 2.0;
    }

    /**
     * Sub-check 5: Evaluate mild combat warning.
     * Detects mild combat anomalies.
     */
    private boolean evaluateMildCombatWarning(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        int headshotCount = 0;
        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            if (entry.isHeadshot()) {
                headshotCount++;
            }
        }

        // Mild combat: some headshots but not overwhelming (20-50%)
        double ratio = (double) headshotCount / entries.size();
        return ratio >= 0.2 && ratio < 0.5;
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
            storageManager.storeConfig("warning_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new WarningCheck(storageManager, permissionManager);
    }
}