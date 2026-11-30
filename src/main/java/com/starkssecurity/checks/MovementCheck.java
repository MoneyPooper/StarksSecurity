package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.network.MovementEvent;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Movement detection check with 5 sub-checks for monitoring player movement patterns.
 * Evaluates for flight, speed hacks, teleportation, and other movement anomalies.
 * <p>
 * Sub-checks:
 * 1. evaluateFlightDetection - detects impossible flight patterns
 * 2. evaluateSpeedHack - detects abnormal movement speed
 * 3. evaluateTeleportation - detects impossible teleportation events
 * 4. evaluateNoFall - detects bypass of no-fall damage
 * 5. evaluateFlightDuration - detects flight duration anomalies
 */
public class MovementCheck extends AbstractDetectionCheck {

    /**
     * Constructs a MovementCheck with a unique check ID and category.
     * Initializes with default configuration parameters optimized for movement security.
     */
    public MovementCheck() {
        super("movement", "movement");
        this.configuration = new CheckConfiguration(0.65f, 0.50f, 4, 0.88f, 10000L, 20);
    }

    /**
     * Constructs a MovementCheck with custom configuration.
     *
     * @param configuration the check configuration
     */
    public MovementCheck(CheckConfiguration configuration) {
        super("movement", "movement");
        this.configuration = configuration != null ? configuration : new CheckConfiguration();
    }

    @Override
    protected DetectionResult evaluateOverride(MovementEvent event, String playerId) {
        if (event == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Null movement event", new HashMap<>());
        }

        Map<String, Object> reading = event.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "No movement reading available", new HashMap<>());
        }

        // Sub-check 1: Flight detection
        float flightScore = evaluateFlightDetection(reading);
        if (flightScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, flightScore, severityThreshold,
                    checkId, category,
                    "Flight detection triggered: " + String.format("%.2f", flightScore),
                    Map.of("flightScore", flightScore, "subCheck", "flight"));
        }

        // Sub-check 2: Speed hack detection
        float speedScore = evaluateSpeedHack(reading);
        if (speedScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, speedScore, severityThreshold,
                    checkId, category,
                    "Speed hack detection triggered: " + String.format("%.2f", speedScore),
                    Map.of("speedScore", speedScore, "subCheck", "speedHack"));
        }

        // Sub-check 3: Teleportation detection
        float teleportScore = evaluateTeleportation(reading);
        if (teleportScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, teleportScore, severityThreshold,
                    checkId, category,
                    "Teleportation detection triggered: " + String.format("%.2f", teleportScore),
                    Map.of("teleportScore", teleportScore, "subCheck", "teleportation"));
        }

        // Sub-check 4: No-Fall bypass detection
        float noFallScore = evaluateNoFall(reading);
        if (noFallScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, noFallScore, severityThreshold,
                    checkId, category,
                    "No-Fall bypass detection triggered: " + String.format("%.2f", noFallScore),
                    Map.of("noFallScore", noFallScore, "subCheck", "noFall"));
        }

        // Sub-check 5: Flight duration anomaly detection
        float flightDurationScore = evaluateFlightDuration(reading);
        if (flightDurationScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, flightDurationScore, severityThreshold,
                    checkId, category,
                    "Flight duration anomaly triggered: " + String.format("%.2f", flightDurationScore),
                    Map.of("flightDurationScore", flightDurationScore, "subCheck", "flightDuration"));
        }

        // No sub-check triggered - return no violation
        return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                "Movement within normal parameters", new HashMap<>());
    }

    /**
     * Evaluates flight detection - detects impossible flight patterns.
     *
     * @param reading the movement reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateFlightDetection(Map<String, Object> reading) {
        Double yPos = (Double) reading.get("yPosition");
        Double velocityY = (Double) reading.get("velocityY");
        Boolean isFlying = (Boolean) reading.get("isFlying");

        if (yPos == null || velocityY == null || isFlying == null) {
            return 0.0f;
        }

        // If flying with positive Y velocity, check for impossible heights
        if (isFlying && velocityY > 0.5) {
            // Calculate confidence based on velocity and height
            float confidence = Math.min(1.0f, (float) (velocityY * 2.0));
            return Math.max(0.1f, confidence - 0.1f);
        }

        // If flying without legitimate movement signs
        if (isFlying && velocityY == 0.0) {
            return 0.75f; // High confidence for stationary flight
        }

        return 0.0f;
    }

    /**
     * Evaluates speed hack detection - detects abnormal movement speed.
     *
     * @param reading the movement reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateSpeedHack(Map<String, Object> reading) {
        Double speed = (Double) reading.get("speed");
        Double maxAllowed = (Double) reading.get("maxAllowedSpeed");

        if (speed == null || maxAllowed == null) {
            return 0.0f;
        }

        // If speed exceeds maximum allowed
        if (speed > maxAllowed) {
            float ratio = (float) (speed / maxAllowed);
            // Exponential scaling: small overages = low confidence, large overages = high confidence
            return Math.min(1.0f, (float) (0.5 + 0.5 * Math.log1p(ratio - 1.0)));
        }

        // Slight speed variations are normal
        if (speed > 0 && speed < maxAllowed * 0.8) {
            return 0.1f; // Minor concern
        }

        return 0.0f;
    }

    /**
     * Evaluates teleportation detection - detects impossible teleportation events.
     *
     * @param reading the movement reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateTeleportation(Map<String, Object> reading) {
        Double prevX = (Double) reading.get("prevX");
        Double prevY = (Double) reading.get("prevY");
        Double prevZ = (Double) reading.get("prevZ");
        Double currX = (Double) reading.get("currX");
        Double currY = (Double) reading.get("currY");
        Double currZ = (Double) reading.get("currZ");
        Long timestampDiff = (Long) reading.get("timestampDiff");

        if (prevX == null || prevY == null || prevZ == null
                || currX == null || currY == null || currZ == null
                || timestampDiff == null) {
            return 0.0f;
        }

        // Calculate Euclidean distance
        double dx = currX - prevX;
        double dy = currY - prevY;
        double dz = currZ - prevZ;
        double distance = Math.sqrt(dx * dx + dy * dy + dz * dz);

        // If distance traveled exceeds reasonable speed given timestamp
        double maxReasonableDistance = timestampDiff > 0 ? 0.1 * timestampDiff : 0;

        if (distance > maxReasonableDistance * 10.0) {
            // Calculate confidence based on how much the distance exceeds reasonable
            float ratio = (float) (distance / (maxReasonableDistance * 10.0));
            return Math.min(1.0f, 0.5f + ratio * 0.5f);
        }

        return 0.0f;
    }

    /**
     * Evaluates no-fall bypass detection.
     *
     * @param reading the movement reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateNoFall(Map<String, Object> reading) {
        Boolean isOnGround = (Boolean) reading.get("isOnGround");
        Float fallDistance = (Float) reading.get("fallDistance");
        Boolean isTakingDamage = (Boolean) reading.get("isTakingDamage");

        if (isOnGround == null || fallDistance == null || isTakingDamage == null) {
            return 0.0f;
        }

        // If player was falling and took no damage while on ground
        if (!isOnGround && fallDistance != null && fallDistance > 3.0f && !isTakingDamage) {
            // Significant fall without damage - potential no-fall bypass
            return Math.min(1.0f, (float) (fallDistance * 0.15));
        }

        // If on ground after long fall without damage
        if (isOnGround && fallDistance != null && fallDistance > 5.0) {
            return 0.6f; // Clear no-fall bypass indicator
        }

        return 0.0f;
    }

    /**
     * Evaluates flight duration anomaly detection.
     *
     * @param reading the movement reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateFlightDuration(Map<String, Object> reading) {
        Long flightStart = (Long) reading.get("flightStartTime");
        Long flightEnd = (Long) reading.get("flightEndTime");
        Long totalFlightTime = (Long) reading.get("totalFlightTime");

        if (flightStart == null || flightEnd == null || totalFlightTime == null) {
            return 0.0f;
        }

        // If total flight time exceeds reasonable limits (e.g., 30 minutes continuous)
        long durationMs = flightEnd - flightStart;
        if (durationMs > 1800000L) { // 30 minutes
            // Confidence increases with duration
            float confidence = Math.min(1.0f, 0.2f + (float) (Math.log10(durationMs / 1800000.0 + 1.0) * 0.15));
            return Math.max(0.3f, confidence);
        }

        return 0.0f;
    }
}