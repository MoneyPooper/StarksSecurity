package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.network.Event;
import java.util.Map;

/**
 * Server detection check with 5 sub-checks for monitoring server stability and integrity.
 * Evaluates for entity spam, protocol violations, fake player patterns, and server timing anomalies.
 * <p>
 * Sub-checks:
 * 1. evaluateEntitySpam - detects entity spam affecting server performance
 * 2. evaluateProtocolViolation - detects protocol violations impacting server
 * 3. evaluateFakePlayerPattern - detects fake player connections
 * 4. evaluateEntitySpam (packet sub-check) - packet-level entity spam detection
 * 5. evaluateTimingAnomaly - detects timing anomalies in server packets
 */
public class ServersCheck extends AbstractDetectionCheck {

    /**
     * Constructs a ServersCheck with a unique check ID and category.
     * Initializes with default configuration parameters optimized for server security.
     */
    public ServersCheck() {
        super("servers", "servers");
        this.configuration = new CheckConfiguration(0.60f, 0.45f, 3, 0.90f, 60000L, 20);
    }

    /**
     * Constructs a ServersCheck with custom configuration.
     *
     * @param configuration the check configuration
     */
    public ServersCheck(CheckConfiguration configuration) {
        super("servers", "servers");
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

        // Sub-check 1: Entity spam detection
        float entitySpamScore = evaluateEntitySpam(reading);
        if (entitySpamScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, entitySpamScore, severityThreshold,
                    checkId, category,
                    "Entity spam triggered: " + String.format("%.2f", entitySpamScore),
                    Map.of("entitySpamScore", entitySpamScore, "subCheck", "entitySpam"));
        }

        // Sub-check 2: Protocol violation detection
        float protocolScore = evaluateProtocolViolation(reading);
        if (protocolScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, protocolScore, severityThreshold,
                    checkId, category,
                    "Protocol violation triggered: " + String.format("%.2f", protocolScore),
                    Map.of("protocolScore", protocolScore, "subCheck", "protocolViolation"));
        }

        // Sub-check 3: Fake player pattern detection
        float fakePlayerScore = evaluateFakePlayerPattern(reading);
        if (fakePlayerScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, fakePlayerScore, severityThreshold,
                    checkId, category,
                    "Fake player pattern triggered: " + String.format("%.2f", fakePlayerScore),
                    Map.of("fakePlayerScore", fakePlayerScore, "subCheck", "fakePlayer"));
        }

        // Sub-check 4: Packet entity spam detection (second entity spam check for packets)
        float packetEntitySpamScore = evaluatePacketEntitySpam(reading);
        if (packetEntitySpamScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, packetEntitySpamScore, severityThreshold,
                    checkId, category,
                    "Packet entity spam triggered: " + String.format("%.2f", packetEntitySpamScore),
                    Map.of("packetEntitySpamScore", packetEntitySpamScore, "subCheck", "packetEntitySpam"));
        }

        // Sub-check 5: Timing anomaly detection
        float timingScore = evaluateTimingAnomaly(reading);
        if (timingScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, timingScore, severityThreshold,
                    checkId, category,
                    "Timing anomaly triggered: " + String.format("%.2f", timingScore),
                    Map.of("timingScore", timingScore, "subCheck", "timingAnomaly"));
        }

        // No sub-check triggered - return no violation
        return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                "Server conditions within normal parameters", new HashMap<>());
    }

    /**
     * Evaluates entity spam detection - detects entity spam affecting server performance.
     *
     * @param reading the event reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateEntitySpam(Map<String, Object> reading) {
        Integer entityCount = (Integer) reading.get("entityCount");
        Long lastUpdate = (Long) reading.get("lastEntityUpdate");
        Boolean isPerformanceDegraded = (Boolean) reading.get("isPerformanceDegraded");

        if (entityCount == null || lastUpdate == null) {
            return 0.0f;
        }

        // High entity count indicates spam
        if (entityCount > 100) {
            return Math.min(1.0f, 0.2f + (entityCount - 100) * 0.006f);
        }

        // Medium entity count
        if (entityCount > 50) {
            return 0.3f;
        }

        // If performance is degraded
        if (isPerformanceDegraded != null && isPerformanceDegraded) {
            return 0.4f;
        }

        return 0.0f;
    }

    /**
     * Evaluates protocol violation detection.
     *
     * @param reading the event reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateProtocolViolation(Map<String, Object> reading) {
        String protocolVersion = (String) reading.get("protocolVersion");
        Boolean isLegitimate = (Boolean) reading.get("isLegitimateProtocol");

        if (protocolVersion == null || isLegitimate == null) {
            return 0.0f;
        }

        // Check for outdated or modified protocol versions
        if (!"1.8".equals(protocolVersion) && !"1.8.9".equals(protocolVersion)
                && !"1.9".equals(protocolVersion) && !"1.10".equals(protocolVersion)
                && !"1.11".equals(protocolVersion) && !"1.12".equals(protocolVersion)
                && !"1.13".equals(protocolVersion) && !"1.14".equals(protocolVersion)
                && !"1.15".equals(protocolVersion) && !"1.16".equals(protocolVersion)
                && !"1.17".equals(protocolVersion) && !"1.18".equals(protocolVersion)
                && !"1.19".equals(protocolVersion) && !"1.20".equals(protocolVersion)) {
            return 0.4f; // Non-standard protocol version
        }

        // If claiming legitimate but showing suspicious flags
        if (isLegitimate && protocolVersion.contains("modified")) {
            return 0.5f;
        }

        return 0.0f;
    }

    /**
     * Evaluates fake player pattern detection.
     *
     * @param reading the event reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateFakePlayerPattern(Map<String, Object> reading) {
        String playerName = (String) reading.get("playerName");
        Boolean isFake = (Boolean) reading.get("isFakePlayer");
        Integer joinRate = (Integer) reading.get("joinRate");

        if (playerName == null || isFake == null) {
            return 0.0f;
        }

        // If explicitly marked as fake player
        if (isFake && joinRate != null && joinRate > 10) {
            return Math.min(1.0f, 0.3f + (joinRate - 10) * 0.05f);
        }

        // If player name looks suspicious (random characters, etc.)
        if (playerName != null && !isFake) {
            // Simple check: name with too many special characters or very long
            if (playerName.length() > 32) {
                return 0.3f;
            }
            // Names with only random-looking characters
            if (playerName.matches("[a-zA-Z0-9]{2,32}")) {
                // Could be generated, but not necessarily fake
                return 0.1f;
            }
        }

        return 0.0f;
    }

    /**
     * Evaluates packet entity spam detection (second entity spam check for packets).
     *
     * @param reading the event reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluatePacketEntitySpam(Map<String, Object> reading) {
        Integer spawnCount = (Integer) reading.get("spawnCount");
        Long timeWindow = (Long) reading.get("timeWindowMs");

        if (spawnCount == null || timeWindow == null || timeWindow <= 0) {
            return 0.0f;
        }

        // High spawn count in time window
        if (spawnCount > 20) {
            return Math.min(1.0f, 0.2f + (spawnCount - 20) * 0.04f);
        }

        return 0.0f;
    }

    /**
     * Evaluates timing anomaly detection.
     *
     * @param reading the event reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateTimingAnomaly(Map<String, Object> reading) {
        Long packetTime1 = (Long) reading.get("packetTime1");
        Long packetTime2 = (Long) reading.get("packetTime2");
        Long packetTime3 = (Long) reading.get("packetTime3");

        if (packetTime1 == null || packetTime2 == null || packetTime3 == null) {
            return 0.0f;
        }

        // Calculate intervals
        long interval1 = packetTime2 - packetTime1;
        long interval2 = packetTime3 - packetTime2;

        // If intervals are extremely consistent (automated)
        if (Math.abs(interval1 - interval2) <= 2L) {
            return 0.6f; // Very consistent = likely automated
        }

        // If intervals are very short and regular
        if (interval1 < 100L && interval2 < 100L) {
            return 0.4f;
        }

        return 0.0f;
    }
}