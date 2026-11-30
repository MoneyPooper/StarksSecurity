package com.starkssecurity.core.detection.results;

/**
 * DetectionResult - Standardized model for detection check results.
 * Contains isViolation flag, confidence (0-1), severity (0-1),
 * checkId, category, description, evidence map, and metadata map.
 * Used by all detection checks to report findings consistently.
 */
public class DetectionResult {

    /** Whether this result represents a violation */
    private final boolean isViolation;

    /** Confidence value between 0.0 and 1.0 */
    private final double confidence;

    /** Severity value between 0.0 and 1.0 */
    private final double severity;

    /** The check ID that produced this result */
    private final String checkId;

    /** The category of the check */
    private final String category;

    /** Human-readable description */
    private final String description;

    /** Evidence map containing detailed information */
    private final Map<String, Object> evidence;

    /** Metadata map containing additional context */
    private final Map<String, Object> metadata;

    /**
     * Constructor for a violation result.
     *
     * @param isViolation  whether this is a violation
     * @param confidence   confidence value (0.0 to 1.0)
     * @param severity     severity value (0.0 to 1.0)
     * @param checkId      the check ID
     * @param category     the check category
     * @param description  human-readable description
     * @param evidence     evidence map (can be null)
     * @param metadata     metadata map (can be null)
     */
    public DetectionResult(boolean isViolation, double confidence, double severity,
                           String checkId, String category, String description,
                           Map<String, Object> evidence, Map<String, Object> metadata) {
        this.isViolation = isViolation;
        this.confidence = confidence;
        this.severity = severity;
        this.checkId = checkId;
        this.category = category;
        this.description = description;
        this.evidence = evidence != null ? evidence : new java.util.HashMap<>();
        this.metadata = metadata != null ? metadata : new java.util.HashMap<>();
    }

    /**
     * Constructor for a non-violation result (simplified).
     *
     * @param isViolation  whether this is a violation
     * @param confidence   confidence value
     * @param severity     severity value
     * @param checkId      the check ID
     * @param category     the check category
     * @param description  human-readable description
     * @param check        the DetectionCheck that produced this result
     */
    public DetectionResult(boolean isViolation, double confidence, double severity,
                           String checkId, String category, String description,
                           DetectionCheck check) {
        this(isViolation, confidence, severity, checkId, category, description, null, null);
        // If check is provided, we could extract more info, but we'll keep it simple
    }

    /**
     * Default constructor (for deserialization or reflection).
     * Creates a non-violation result with default values.
     */
    public DetectionResult() {
        this.isViolation = false;
        this.confidence = 0.0;
        this.severity = 0.0;
        this.checkId = "";
        this.category = "";
        this.description = "";
        this.evidence = new java.util.HashMap<>();
        this.metadata = new java.util.HashMap<>();
    }

    /**
     * Check if this result is a violation.
     *
     * @return true if violation, false otherwise
     */
    public boolean isViolation() {
        return isViolation;
    }

    /**
     * Get the confidence value.
     *
     * @return confidence (0.0 to 1.0)
     */
    public double getConfidence() {
        return confidence;
    }

    /**
     * Get the severity value.
     *
     * @return severity (0.0 to 1.0)
     */
    public double getSeverity() {
        return severity;
    }

    /**
     * Get the check ID.
     *
     * @return check ID string
     */
    public String getCheckId() {
        return checkId;
    }

    /**
     * Get the category.
     *
     * @return category string
     */
    public String getCategory() {
        return category;
    }

    /**
     * Get the human-readable description.
     *
     * @return description string
     */
    public String getDescription() {
        return description;
    }

    /**
     * Get the evidence map.
     *
     * @return unmodifiable evidence map
     */
    public Map<String, Object> getEvidence() {
        return java.util.Collections.unmodifiableMap(evidence);
    }

    /**
     * Get metadata value by key.
     *
     * @param key the metadata key
     * @return the metadata value, or null if not found
     */
    public Object getMetadata(String key) {
        return metadata.get(key);
    }

    /**
     * Get all metadata entries.
     *
     * @return unmodifiable metadata map
     */
    public Map<String, Object> getMetadata() {
        return java.util.Collections.unmodifiableMap(metadata);
    }

    /**
     * Check if metadata contains a specific key.
     *
     * @param key the key to check
     * @return true if key exists
     */
    public boolean hasMetadata(String key) {
        return metadata.containsKey(key);
    }

    /**
     * Get a string representation of the evidence.
     *
     * @return evidence summary string
     */
    public String getEvidenceSummary() {
        if (evidence.isEmpty()) {
            return "No evidence";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Object> entry : evidence.entrySet()) {
            sb.append(entry.getKey()).append(": ").append(entry.getValue()).append("; ");
        }
        return sb.toString();
    }

    /**
     * Get a string representation of the metadata.
     *
     * @return metadata summary string
     */
    public String getMetadataSummary() {
        if (metadata.isEmpty()) {
            return "No metadata";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Object> entry : metadata.entrySet()) {
            sb.append(entry.getKey()).append(": ").append(entry.getValue()).append("; ");
        }
        return sb.toString();
    }

    /**
     * Check if two DetectionResults are equal.
     *
     * @param o the object to compare
     * @return true if equal
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        DetectionResult that = (DetectionResult) o;
        return isViolation == that.isViolation &&
                Double.compare(confidence, that.confidence) == 0 &&
                Double.compare(severity, that.severity) == 0 &&
                Objects.equals(checkId, that.checkId) &&
                Objects.equals(category, that.category) &&
                Objects.equals(description, that.description) &&
                Objects.equals(evidence, that.evidence) &&
                Objects.equals(metadata, that.metadata);
    }

    /**
     * Generate hash code.
     *
     * @return hash code
     */
    @Override
    public int hashCode() {
        return Objects.hash(isViolation, confidence, severity, checkId, category, description, evidence, metadata);
    }

    /**
     * Return a string summary of this detection result.
     *
     * @return formatted string
     */
    @Override
    public String toString() {
        return "DetectionResult{" +
                "isViolation=" + isViolation +
                ", confidence=" + String.format("%.2f", confidence) +
                ", severity=" + String.format("%.2f", severity) +
                ", checkId='" + checkId + '\'' +
                ", category='" + category + '\'' +
                ", description='" + description + '\'' +
                '}';
    }
}