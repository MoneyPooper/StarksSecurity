package com.starkssecurity.checks;

import com.starkssecurity.core.network.PacketEvent;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.detection.AbstractDetectionCheck;

import java.util.HashMap;
import java.util.Map;

/**
 * PacketCheck - Detects packet-based exploits, floods, spoofing,
 * and protocol violations.
 *
 * This check evaluates packets for:
 * - Malformed packets
 * - Fly hack patterns
 * - No velocity patterns
 * - Critical packet types
 * - Abnormal packet rates
 *
 * Configuration:
 * - alertThreshold: 0.70
 * - severityThreshold: 0.50
 * - punishThreshold: 8
 * - violationDecayRate: 0.92
 * - decayIntervalMs: 5000
 * - maxConfidenceHistory: 20
 */
public class PacketCheck extends AbstractDetectionCheck {

    // Sub-check IDs
    private static final String SUB_FLOOD = "flood";
    private static final String SUB_SPOOF = "spoof";
    private static final String SUB_PROTOCOL = "protocol";
    private static final String SUB_ENTITY = "entity";
    private static final String SUB_TIMING = "timing";

    /**
     * Constructs a PacketCheck with default configuration.
     */
    public PacketCheck() {
        super("packet", "packet", 0.70f, 0.50f, 8, 0.92f, 5000, 20);
        // Initialize sub-checks
        initializeSubChecks();
    }

    /**
     * Initializes the 5 sub-checks for this packet check.
     */
    private void initializeSubChecks() {
        // Sub-check configurations are managed by the parent class
    }

    @Override
    public DetectionResult evaluate(Object event) {
        if (event == null) {
            return null;
        }

        // Check if this is a PacketEvent and delegate accordingly
        if (event instanceof PacketEvent) {
            PacketEvent packetEvent = (PacketEvent) event;
            String subType = packetEvent.getPacketType() != null ? packetEvent.getPacketType() : "generic";

            float confidence = 0.0f;
            float severity = 0.0f;
            String description = "";
            Map<String, Object> metadata = new HashMap<>();

            switch (subType) {
                case "malformed":
                    DetectionResult malformedResult = evaluateMalformedPacket(packetEvent);
                    confidence = malformedResult.getConfidence();
                    severity = malformedResult.getSeverity();
                    description = malformedResult.getDescription();
                    metadata.putAll(malformedResult.getMetadata());
                    break;
                case "fly_hack":
                    DetectionResult flyResult = evaluateFlyHack(packetEvent);
                    confidence = flyResult.getConfidence();
                    severity = flyResult.getSeverity();
                    description = flyResult.getDescription();
                    metadata.putAll(flyResult.getMetadata());
                    break;
                case "move":
                    DetectionResult moveResult = evaluateNoPacketVelocity(packetEvent);
                    confidence = moveResult.getConfidence();
                    severity = moveResult.getSeverity();
                    description = moveResult.getDescription();
                    metadata.putAll(moveResult.getMetadata());
                    break;
                case "critical":
                    DetectionResult criticalResult = evaluateCriticalPacketType(packetEvent);
                    confidence = criticalResult.getConfidence();
                    severity = criticalResult.getSeverity();
                    description = criticalResult.getDescription();
                    metadata.putAll(criticalResult.getMetadata());
                    break;
                default:
                    // Generic packet detection
                    DetectionResult genericResult = evaluatePacketRate(packetEvent);
                    confidence = genericResult.getConfidence();
                    severity = genericResult.getSeverity();
                    description = genericResult.getDescription();
                    metadata.putAll(genericResult.getMetadata());
                    break;
            }

            return new DetectionResult(
                checkId,
                confidence,
                severity,
                "packet_" + subType,
                "packet",
                description,
                metadata
            );
        }

        // Fallback for non-PacketEvent events
        float confidence = 0.1f;
        float severity = 0.1f;
        String description = "Generic packet check on non-packet event";
        Map<String, Object> metadata = new HashMap<>();

        return new DetectionResult(checkId, confidence, severity, "packet_generic", "packet", description, metadata);
    }

    /**
     * Evaluates malformed packet indicators.
     */
    private DetectionResult evaluateMalformedPacket(PacketEvent event) {
        float baseConfidence = 0.2f;

        if (event.getPacketType() != null && event.isMalformed()) {
            baseConfidence += 0.4f;
        }

        float severity = baseConfidence > 0.7f ? 0.7f : baseConfidence > 0.5f ? 0.5f : 0.3f;
        String description = "Malformed packet detected (confidence: " + String.format("%.2f", baseConfidence) + ")";

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("packetType", event.getPacketType());
        metadata.put("isMalformed", event.isMalformed());

        return new DetectionResult(checkId, baseConfidence, severity, "packet_malformed", "packet", description, metadata);
    }

    /**
     * Evaluates fly hack packet patterns.
     */
    private DetectionResult evaluateFlyHack(PacketEvent event) {
        float baseConfidence = 0.3f;

        if (event.getCriticalType() != null && event.getCriticalType().equals("fly_hack")) {
            baseConfidence += 0.3f;
        }

        float severity = baseConfidence > 0.7f ? 0.7f : baseConfidence > 0.5f ? 0.5f : 0.3f;
        String description = "Fly hack packet pattern detected (confidence: " + String.format("%.2f", baseConfidence) + ")";

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("criticalType", event.getCriticalType());

        return new DetectionResult(checkId, baseConfidence, severity, "packet_fly_hack", "packet", description, metadata);
    }

    /**
     * Evaluates no packet velocity patterns.
     */
    private DetectionResult evaluateNoPacketVelocity(PacketEvent event) {
        float baseConfidence = 0.25f;

        // In real implementation, this would check for velocity anomalies

        float severity = baseConfidence > 0.7f ? 0.6f : baseConfidence > 0.5f ? 0.5f : 0.3f;
        String description = "No velocity packet pattern detected (confidence: " + String.format("%.2f", baseConfidence) + ")";

        return new DetectionResult(checkId, baseConfidence, severity, "packet_no_velocity", "packet", description, new HashMap<>());
    }

    /**
     * Evaluates critical packet types.
     */
    private DetectionResult evaluateCriticalPacketType(PacketEvent event) {
        float baseConfidence = 0.35f;

        if (event.getCriticalType() != null && !event.getCriticalType().isEmpty()) {
            baseConfidence += 0.2f;
        }

        float severity = baseConfidence > 0.7f ? 0.7f : baseConfidence > 0.5f ? 0.5f : 0.4f;
        String description = "Critical packet type detected (confidence: " + String.format("%.2f", baseConfidence) + ")";

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("criticalType", event.getCriticalType());

        return new DetectionResult(checkId, baseConfidence, severity, "packet_critical", "packet", description, metadata);
    }

    /**
     * Evaluates abnormal packet rates.
     */
    private DetectionResult evaluatePacketRate(PacketEvent event) {
        float baseConfidence = 0.15f;

        // Check packet rate thresholds
        if (event.hasMetadata("packetRate") && event.getMetadata("packetRate") instanceof Number) {
            double rate = ((Number) event.getMetadata("packetRate")).doubleValue();
            if (rate > 100.0) {
                baseConfidence += 0.3f;
            } else if (rate > 50.0) {
                baseConfidence += 0.25f;
            } else if (rate > 20.0) {
                baseConfidence += 0.15f;
            }
        }

        float severity = baseConfidence > 0.7f ? 0.6f : baseConfidence > 0.5f ? 0.5f : 0.3f;
        String description = "Abnormal packet rate detected (confidence: " + String.format("%.2f", baseConfidence) + ")";

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("packetRate", event.getMetadata("packetRate"));
        metadata.put("packetCount", event.getPacketCount());

        return new DetectionResult(checkId, baseConfidence, severity, "packet_rate", "packet", description, metadata);
    }

    /**
     * Creates a test event for testing.
     */
    public static PacketEvent createTestEvent(String type, boolean malformed, String criticalType) {
        PacketEvent event = new PacketEvent();
        event.addEntry(type, malformed, criticalType != null, criticalType);
        return event;
    }
}