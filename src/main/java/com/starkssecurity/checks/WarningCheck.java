package com.starkssecurity.checks;

import com.starkssecurity.core.network.Event;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.detection.AbstractDetectionCheck;

/**
 * WarningCheck - Detects warning-worthy behavior including chat spam,
 * profanity, bot patterns, and other policy violations.
 *
 * This check has 5 sub-checks:
 * - evaluateBehavior: Detects general suspicious behavior patterns
 * - evaluateWarningFlags: Detects warning flag triggers
 * - evaluateProgression: Detects escalation progression patterns
 * - evaluatePattern: Detects pattern-based violations
 * - evaluateTiming: Detects timing-based anomalies (30s decay)
 *
 * Configuration:
 * - alertThreshold: 0.50
 * - severityThreshold: 0.35
 * - punishThreshold: 6
 * - violationDecayRate: 0.80
 * - decayIntervalMs: 30000
 * - maxConfidenceHistory: 20
 */
public class WarningCheck extends AbstractDetectionCheck {

    // Sub-check IDs
    private static final String SUB_BEHAVIOR = "behavior";
    private static final String SUB_FLAGS = "flags";
    private static final String SUB_PROGRESSION = "progression";
    private static final String SUB_PATTERN = "pattern";
    private static final String SUB_TIMING = "timing";

    /**
     * Constructs a WarningCheck with default configuration.
     */
    public WarningCheck() {
        super("warning", "warning", 0.50f, 0.35f, 6, 0.80f, 30000, 20);
        // Initialize sub-checks
        initializeSubChecks();
    }

    /**
     * Initializes the 5 sub-checks for this warning check.
     */
    private void initializeSubChecks() {
        // Sub-check configurations are managed by the parent class
    }

    @Override
    public DetectionResult evaluate(Object event) {
        if (event == null) {
            return null;
        }

        // Determine event type and delegate to appropriate sub-check
        String eventType = event.getEventType();

        float confidence = 0.0f;
        float severity = 0.0f;
        String description = "";
        Map<String, Object> metadata = new HashMap<>();

        switch (eventType) {
            case "behavior":
                DetectionResult behaviorResult = evaluateBehavior(event);
                confidence = behaviorResult.getConfidence();
                severity = behaviorResult.getSeverity();
                description = behaviorResult.getDescription();
                metadata.putAll(behaviorResult.getMetadata());
                break;
            case "flags":
                DetectionResult flagsResult = evaluateWarningFlags(event);
                confidence = flagsResult.getConfidence();
                severity = flagsResult.getSeverity();
                description = flagsResult.getDescription();
                metadata.putAll(flagsResult.getMetadata());
                break;
            case "progression":
                DetectionResult progressionResult = evaluateProgression(event);
                confidence = progressionResult.getConfidence();
                severity = progressionResult.getSeverity();
                description = progressionResult.getDescription();
                metadata.putAll(progressionResult.getMetadata());
                break;
            case "pattern":
                DetectionResult patternResult = evaluatePattern(event);
                confidence = patternResult.getConfidence();
                severity = patternResult.getSeverity();
                description = patternResult.getDescription();
                metadata.putAll(patternResult.getMetadata());
                break;
            case "timing":
                DetectionResult timingResult = evaluateTiming(event);
                confidence = timingResult.getConfidence();
                severity = timingResult.getSeverity();
                description = timingResult.getDescription();
                metadata.putAll(timingResult.getMetadata());
                break;
            default:
                // Generic warning detection
                confidence = evaluateGenericWarning(event);
                severity = 0.2f;
                description = "General warning detection triggered";
                metadata.put("eventType", eventType);
                break;
        }

        return new DetectionResult(
            checkId,
            confidence,
            severity,
            "warning_" + eventType,
            "warning",
            description,
            metadata
        );
    }

    /**
     * Evaluates general behavior patterns for warning indicators.
     */
    private DetectionResult evaluateBehavior(Event event) {
        // Analyze behavior patterns for warning indicators
        float baseConfidence = 0.2f;

        // Check for rapid successive actions
        if (event.hasMetadata("actionCount") && event.getMetadata("actionCount") instanceof Number) {
            int actionCount = ((Number) event.getMetadata("actionCount")).intValue();
            if (actionCount > 10) {
                baseConfidence += 0.3f;
            } else if (actionCount > 5) {
                baseConfidence += 0.15f;
            }
        }

        // Check for duration anomalies
        if (event.hasMetadata("duration") && event.getMetadata("duration") instanceof Number) {
            double duration = ((Number) event.getMetadata("duration")).doubleValue();
            if (duration > 30.0) {
                baseConfidence += 0.2f;
            }
        }

        float severity = baseConfidence > 0.4f ? 0.4f : 0.25f;
        String description = "Behavior pattern analysis (confidence: " + String.format("%.2f", baseConfidence) + ")";

        return new DetectionResult(checkId, baseConfidence, severity, "warning_behavior", "warning", description, new HashMap<>());
    }

    /**
     * Evaluates warning flag triggers.
     */
    private DetectionResult evaluateWarningFlags(Event event) {
        // Detect warning flag triggers
        float baseConfidence = 0.25f;

        // Check for specific warning flag types
        if (event.hasMetadata("flagType") && event.getMetadata("flagType") != null) {
            String flagType = event.getMetadata("flagType").toString();
            // Common warning flags
            if (flagType.contains("spam") || flagType.contains("flood")) {
                baseConfidence += 0.3f;
            }
            if (flagType.contains("caps") || flagType.contains("SPAM")) {
                baseConfidence += 0.2f;
            }
            if (flagType.contains("profanity") || flagType.contains("bad")) {
                baseConfidence += 0.3f;
            }
        }

        // Check for message frequency
        if (event.hasMetadata("messageFrequency") && event.getMetadata("messageFrequency") instanceof Number) {
            float freq = ((Number) event.getMetadata("messageFrequency")).floatValue();
            if (freq > 5.0f) {
                baseConfidence += 0.25f;
            } else if (freq > 2.0f) {
                baseConfidence += 0.15f;
            }
        }

        float severity = baseConfidence > 0.5f ? 0.4f : 0.3f;
        String description = "Warning flags analysis (confidence: " + String.format("%.2f", baseConfidence) + ")";

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("flagType", event.getMetadata("flagType"));

        return new DetectionResult(checkId, baseConfidence, severity, "warning_flags", "warning", description, metadata);
    }

    /**
     * Evaluates progression patterns (escalation over time).
     */
    private DetectionResult evaluateProgression(Event event) {
        // Detect escalation progression patterns
        float baseConfidence = 0.2f;

        // Check for progression flags
        if (event.hasMetadata("progressionLevel") && event.getMetadata("progressionLevel") instanceof Number) {
            int level = ((Number) event.getMetadata("progressionLevel")).intValue();
            baseConfidence += level * 0.1f;
        }

        // Check for escalation timing
        if (event.hasMetadata("escalationInterval") && event.getMetadata("escalationInterval") instanceof Number) {
            double interval = ((Number) event.getMetadata("escalationInterval")).doubleValue();
            if (interval > 0 && interval < 60.0) {
                baseConfidence += 0.2f; // Rapid escalation
            }
        }

        float severity = baseConfidence > 0.5f ? 0.45f : 0.35f;
        String description = "Progression pattern analysis (confidence: " + String.format("%.2f", baseConfidence) + ")";

        return new DetectionResult(checkId, baseConfidence, severity, "warning_progression", "warning", description, new HashMap<>());
    }

    /**
     * Evaluates pattern-based violations.
     */
    private DetectionResult evaluatePattern(Event event) {
        // Detect pattern-based violations
        float baseConfidence = 0.2f;

        // Check for repeating patterns
        if (event.hasMetadata("repeatCount") && event.getMetadata("repeatCount") instanceof Number) {
            int repeatCount = ((Number) event.getMetadata("repeatCount")).intValue();
            if (repeatCount > 5) {
                baseConfidence += 0.3f;
            } else if (repeatCount > 2) {
                baseConfidence += 0.15f;
            }
        }

        // Check for pattern duration
        if (event.hasMetadata("patternDuration") && event.getMetadata("patternDuration") instanceof Number) {
            double duration = ((Number) event.getMetadata("patternDuration")).doubleValue();
            if (duration > 60.0) {
                baseConfidence += 0.2f;
            }
        }

        float severity = baseConfidence > 0.5f ? 0.4f : 0.3f;
        String description = "Pattern detection analysis (confidence: " + String.format("%.2f", baseConfidence) + ")";

        return new DetectionResult(checkId, baseConfidence, severity, "warning_pattern", "warning", description, new HashMap<>());
    }

    /**
     * Evaluates timing-based anomalies.
     */
    private DetectionResult evaluateTiming(Event event) {
        // Detect timing-based anomalies (30s decay interval)
        float baseConfidence = 0.2f;

        // Check for timing anomalies
        if (event.hasMetadata("timingDelta") && event.getMetadata("timingDelta") instanceof Number) {
            double timingDelta = ((Number) event.getMetadata("timingDelta")).doubleValue();
            // Small timing delays may indicate botting
            if (Math.abs(timingDelta) < 10.0 && Math.abs(timingDelta) > 1.0) {
                baseConfidence += 0.3f;
            }
        }

        // Check for interval patterns
        if (event.hasMetadata("actionInterval") && event.getMetadata("actionInterval") instanceof Number) {
            double interval = ((Number) event.getMetadata("actionInterval")).doubleValue();
            if (interval > 0 && interval < 2.0) {
                baseConfidence += 0.25f; // Very short intervals
            } else if (interval > 2.0 && interval < 5.0) {
                baseConfidence += 0.15f; // Short intervals
            }
        }

        float severity = baseConfidence > 0.5f ? 0.4f : 0.3f;
        String description = "Timing anomaly detection (confidence: " + String.format("%.2f", baseConfidence) + ")";

        return new DetectionResult(checkId, baseConfidence, severity, "warning_timing", "warning", description, new HashMap<>());
    }

    /**
     * Generic warning evaluation for unknown event types.
     */
    private float evaluateGenericWarning(Event event) {
        // Generic fall-back warning detection
        float confidence = 0.1f;

        // Basic message length check
        if (event.hasMetadata("messageLength") && event.getMetadata("messageLength") instanceof Number) {
            int length = ((Number) event.getMetadata("messageLength")).intValue();
            if (length > 200) {
                confidence += 0.2f; // Very long messages
            } else if (length > 100) {
                confidence += 0.1f; // Long messages
            }
        }

        return Math.min(confidence, 1.0f);
    }

    /**
     * Creates a behavior event for testing.
     */
    public Event createBehaviorEvent(String behaviorType) {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("actionCount", 15);
        return new Event("behavior", metadata);
    }

    /**
     * Creates a warning flags event for testing.
     */
    public Event createWarningFlagsEvent(String flagType) {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("flagType", flagType);
        metadata.put("messageFrequency", 3.5f);
        return new Event("flags", metadata);
    }

    /**
     * Creates a progression event for testing.
     */
    public Event createProgressionEvent(String progressionType) {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("progressionLevel", 3);
        metadata.put("escalationInterval", 30.0);
        return new Event("progression", metadata);
    }

    /**
     * Creates a pattern event for testing.
     */
    public Event createPatternEvent(String patternType) {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("repeatCount", 4);
        metadata.put("patternDuration", 120.0);
        return new Event("pattern", metadata);
    }

    /**
     * Creates a timing event for testing.
     */
    public Event createTimingEvent(String timingType) {
        java.util.Map<String, Object> metadata = new java.util.HashMap<>();
        metadata.put("timingDelta", 5.0);
        metadata.put("actionInterval", 1.5);
        return new Event("timing", metadata);
    }
}