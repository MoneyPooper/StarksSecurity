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
 * Movement detection check with 5 sub-checks:
 * 1. evaluateFlightAnomaly - detects unnatural flight patterns
 * 2. evaluateSpeedAnomaly - detects abnormal speed changes
 * 3. evaluateInvalidMovement - detects impossible movement vectors
 * 4. evaluateSuspiciousVelocity - detects suspicious velocity patterns
 * 5. evaluateMovementConsistency - detects inconsistent movement over time
 *
 * Configuration: alertThreshold 0.65, severityThreshold 0.50, punishThreshold 5,
 * violationDecayRate 0.95, decayIntervalMs 5000, maxConfidenceHistory 20
 */
public class MovementCheck extends DetectionCheck {

    /**
     * Constructs a MovementCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public MovementCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("movement", "movement", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.65;
        this.severityThreshold = 0.50;
        this.punishThreshold = 5;
        this.violationDecayRate = 0.95;
        this.decayIntervalMs = 5000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        if (!(event instanceof MovementEvent)) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "Invalid event type: expected MovementEvent, got " + (event != null ? event.getClass().getSimpleName() : "null"), new HashMap<>());
        }

        MovementEvent movementEvent = (MovementEvent) event;
        MovementEvent.MovementReading reading = movementEvent.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "No movement reading available", new HashMap<>());
        }

        incrementEvaluations();
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        // Sub-check 1: evaluateFlightAnomaly
        boolean flightAnomaly = evaluateFlightAnomaly(reading);
        if (flightAnomaly) {
            confidence += 0.2;
            violations.add("flightAnomaly");
            evidence.put("flightAnomaly", true);
        }

        // Sub-check 2: evaluateSpeedAnomaly
        boolean speedAnomaly = evaluateSpeedAnomaly(reading);
        if (speedAnomaly) {
            confidence += 0.2;
            violations.add("speedAnomaly");
            evidence.put("speedAnomaly", true);
        }

        // Sub-check 3: evaluateInvalidMovement
        boolean invalidMovement = evaluateInvalidMovement(reading);
        if (invalidMovement) {
            confidence += 0.2;
            violations.add("invalidMovement");
            evidence.put("invalidMovement", true);
        }

        // Sub-check 4: evaluateSuspiciousVelocity
        boolean suspiciousVelocity = evaluateSuspiciousVelocity(reading);
        if (suspiciousVelocity) {
            confidence += 0.2;
            violations.add("suspiciousVelocity");
            evidence.put("suspiciousVelocity", true);
        }

        // Sub-check 5: evaluateMovementConsistency
        boolean movementConsistency = evaluateMovementConsistency(reading);
        if (movementConsistency) {
            confidence += 0.2;
            violations.add("movementConsistency");
            evidence.put("movementConsistency", true);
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
            description = "No movement anomalies detected";
        } else {
            description = "Movement anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate flight anomaly.
     * Detects unnatural flight patterns (flying when should be on ground, etc.)
     */
    private boolean evaluateFlightAnomaly(MovementEvent.MovementReading reading) {
        // Check for flight without proper movement basis
        if (reading.getEntryCount() < 2) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        double maxYChange = 0.0;

        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);
            double yDiff = Math.abs(curr.getY() - prev.getY());
            maxYChange = Math.max(maxYChange, yDiff);
        }

        // Unnatural large Y changes suggest flight
        return maxYChange > 1.5;
    }

    /**
     * Sub-check 2: Evaluate speed anomaly.
     * Detects abnormal speed changes that suggest movement hacks.
     */
    private boolean evaluateSpeedAnomaly(MovementEvent.MovementReading reading) {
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
        // Abnormally high speed suggests hacking
        return averageSpeed > 2.0;
    }

    /**
     * Sub-check 3: Evaluate invalid movement.
     * Detects impossible movement vectors (teleportation, no-clip, etc.)
     */
    private boolean evaluateInvalidMovement(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 2) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        List<MovementEvent.MovementReading.Entry> recentEntries = reading.getRecentEntries(10);

        // Check for large position jumps (teleportation)
        for (MovementEvent.MovementReading.Entry entry : recentEntries) {
            // Entries with extreme coordinates or sudden jumps
            double positionMagnitude = Math.sqrt(entry.getX() * entry.getX()
                    + entry.getY() * entry.getY()
                    + entry.getZ() * entry.getZ());
            if (positionMagnitude > 50.0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Sub-check 4: Evaluate suspicious velocity.
     * Detects suspicious velocity patterns that suggest hacks.
     */
    private boolean evaluateSuspiciousVelocity(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        if (entries.size() < 2) return false;

        // Check velocity consistency - sudden changes suggest hacks
        MovementEvent.MovementReading.Entry first = entries.get(0);
        MovementEvent.MovementReading.Entry last = entries.get(entries.size() - 1);

        double velocityChangeX = Math.abs(last.getVelocityX() - first.getVelocityX());
        double velocityChangeY = Math.abs(last.getVelocityY() - first.getVelocityY());
        double velocityChangeZ = Math.abs(last.getVelocityZ() - first.getVelocityZ());

        // Sudden velocity changes are suspicious
        return velocityChangeX > 5.0 || velocityChangeY > 5.0 || velocityChangeZ > 5.0;
    }

    /**
     * Sub-check 5: Evaluate movement consistency.
     * Detects inconsistent movement patterns over time.
     */
    private boolean evaluateMovementConsistency(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 5) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        // Calculate direction consistency between consecutive entries
        int inconsistentCount = 0;
        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);

            // Calculate direction vectors
            double dxPrev = prev.getX();
            double dyPrev = prev.getY();
            double dzPrev = prev.getZ();
            double dxCurr = curr.getX();
            double dyCurr = curr.getY();
            double dzCurr = curr.getZ();

            // Dot product to check direction consistency
            double dotProduct = dxPrev * dxCurr + dyPrev * dyCurr + dzPrev * dzCurr;
            double magnitudePrev = Math.sqrt(dxPrev * dxPrev + dyPrev * dyPrev + dzPrev * dzPrev);
            double magnitudeCurr = Math.sqrt(dxCurr * dxCurr + dyCurr * dyCurr + dzCurr * dzCurr);

            if (magnitudePrev > 0 && magnitudeCurr > 0) {
                double cosAngle = dotProduct / (magnitudePrev * magnitudeCurr);
                // Large angle change (cosine close to 0 or negative) suggests inconsistency
                if (cosAngle < 0.5) {
                    inconsistentCount++;
                }
            }
        }

        // More than half the transitions are inconsistent
        return inconsistentCount > entries.size() / 2;
    }

    @Override
    protected void storeViolationRecord(PunishmentRecord record) {
        // Store violation record via storage manager
        // In a full implementation, would write to YAML/JSON file
        if (storageManager != null) {
            Map<String, Object> recordMap = new HashMap<>();
            recordMap.put("playerName", record.getPlayerName());
            recordMap.put("checkId", record.getCheckId());
            recordMap.put("severity", record.getSeverity());
            recordMap.put("actionTaken", record.getActionTaken());
            recordMap.put("timestamp", record.getFormattedTimestamp());
            recordMap.put("buildSummary", record.buildSummary());
            storageManager.storeConfig("movement_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new MovementCheck(storageManager, permissionManager);
    }
}