package com.starkssecurity.models;

/**
 * Standardized detection result model.
 * Represents the result of a detection check evaluation.
 */
public class DetectionResult {

    private final boolean isViolation;
    private final float confidence; // 0.0 to 1.0
    private final float severity; // 0.0 to 1.0
    private final String checkId;
    private final String category;
    private final String description;
    private final Map<String, Object> evidence;
    private final Map<String, Object> metadata;

    /**
     * Constructs a DetectionResult with the specified parameters.
     *
     * @param isViolation whether this is a violation
     * @param confidence  the confidence value (0.0 to 1.0)
     * @param severity    the severity value (0.0 to 1.0)
     * @param checkId     the check ID
     * @param category    the check category
     * @param description the description of the result
     * @param evidence    the evidence map
     * @param metadata    the metadata map
     */
    public DetectionResult(boolean isViolation, float confidence, float severity,
                           String checkId, String category, String description,
                           Map<String, Object> evidence, Map<String, Object> metadata) {
        this.isViolation = isViolation;
        this.confidence = confidence;
        this.severity = severity;
        this.checkId = checkId;
        this.category = category;
        this.description = description;
        this.evidence = evidence != null ? evidence : new HashMap<>();
        this.metadata = metadata != null ? metadata : new HashMap<>();
    }

    /**
     * Default constructor with empty evidence and metadata.
     *
     * @param isViolation whether this is a violation
     * @param confidence  the confidence value
     * @param severity    the severity value
     * @param checkId     the check ID
     * @param category    the check category
     * @param description the description
     */
    public DetectionResult(boolean isViolation, float confidence, float severity,
                           String checkId, String category, String description) {
        this(isViolation, confidence, severity, checkId, category, description, new HashMap<>(), new HashMap<>());
    }

    // Getters

    public boolean isViolation() {
        return isViolation;
    }

    public float getConfidence() {
        return confidence;
    }

    public float getSeverity() {
        return severity;
    }

    public String getCheckId() {
        return checkId;
    }

    public String getCategory() {
        return category;
    }

    public String getDescription() {
        return description;
    }

    public Map<String, Object> getEvidence() {
        return evidence;
    }

    public Map<String, Object> getMetadata() {
        return metadata;
    }

    /**
     * Check if the result represents a violation based on the alert threshold.
     *
     * @return true if isViolation
     */
    public boolean isViolation() {
        return isViolation;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != getClass()) return false;
        DetectionResult that = (DetectionResult) o;
        return isViolation == that.isViolation
                && Float.compare(that.confidence, confidence) == 0
                && Float.compare(that.severity, severity) == 0
                && Objects.equals(checkId, that.checkId)
                && Objects.equals(category, that.category)
                && Objects.equals(description, that.description)
                && Objects.equals(evidence, that.evidence)
                && Objects.equals(metadata, that.metadata);
    }

    @Override
    public int hashCode() {
        return Objects.hash(isViolation, confidence, severity, checkId, category, description, evidence, metadata);
    }

    @Override
    public String toString() {
        return "DetectionResult{"
                + "isViolation=" + isViolation
                + ", confidence=" + confidence
                + ", severity=" + severity
                + ", checkId='" + checkId + '\''
                + ", category='" + category + '\''
                + ", description='" + description + '\''
                + '}';
    }
}