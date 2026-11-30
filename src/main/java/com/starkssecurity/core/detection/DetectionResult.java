package com.starkssecurity.core.detection;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Standardized DetectionResult model for all detection checks.
 * Represents the result of a detection check evaluation.
 */
public class DetectionResult {

    private final boolean isViolation;
    private final double confidence; // 0.0 - 1.0
    private final double severity; // 0.0 - 1.0
    private final String checkId;
    private final String category;
    private final String description;
    private final Map<String, String> evidence;
    private final Map<String, String> metadata;

    /**
     * Constructs a new DetectionResult.
     *
     * @param isViolation  whether this is a violation
     * @param confidence   confidence level (0.0 - 1.0)
     * @param severity     severity level (0.0 - 1.0)
     * @param checkId      the check ID
     * @param category     the check category
     * @param description  human-readable description
     * @param evidence     evidence map
     * @param metadata     metadata map
     */
    public DetectionResult(boolean isViolation, double confidence, double severity,
                           String checkId, String category, String description,
                           Map<String, String> evidence, Map<String, String> metadata) {
        this.isViolation = isViolation;
        this.confidence = Math.max(0.0, Math.min(1.0, confidence));
        this.severity = Math.max(0.0, Math.min(1.0, severity));
        this.checkId = checkId != null ? checkId : "unknown";
        this.category = category != null ? category : "general";
        this.description = description != null ? description : "No description";
        this.evidence = evidence != null ? new HashMap<>(evidence) : new HashMap<>();
        this.metadata = metadata != null ? new HashMap<>(metadata) : new HashMap<>();
    }

    /**
     * Checks if this is a violation.
     *
     * @return true if violation
     */
    public boolean isViolation() {
        return isViolation;
    }

    /**
     * Gets the confidence level.
     *
     * @return confidence (0.0 - 1.0)
     */
    public double getConfidence() {
        return confidence;
    }

    /**
     * Gets the severity level.
     *
     * @return severity (0.0 - 1.0)
     */
    public double getSeverity() {
        return severity;
    }

    /**
     * Gets the check ID.
     *
     * @return check ID
     */
    public String getCheckId() {
        return checkId;
    }

    /**
     * Gets the category.
     *
     * @return category
     */
    public String getCategory() {
        return category;
    }

    /**
     * Gets the description.
     *
     * @return description
     */
    public String getDescription() {
        return description;
    }

    /**
     * Gets the evidence map.
     *
     * @return evidence map
     */
    public Map<String, String> getEvidence() {
        return new HashMap<>(evidence);
    }

    /**
     * Gets the metadata map.
     *
     * @return metadata map
     */
    public Map<String, String> getMetadata() {
        return new HashMap<>(metadata);
    }

    /**
     * Get a specific evidence value by key.
     *
     * @param key the evidence key
     * @return the evidence value, or null if not found
     */
    public String getEvidence(String key) {
        return evidence.get(key);
    }

    /**
     * Get a specific metadata value by key.
     *
     * @param key the metadata key
     * @return the metadata value, or null if not found
     */
    public String getMetadata(String key) {
        return metadata.get(key);
    }

    /**
     * Returns a string representation of the detection result.
     *
     * @return string representation
     */
    @Override
    public String toString() {
        return "DetectionResult{" +
                "isViolation=" + isViolation +
                ", confidence=" + String.format("%.2f", confidence) +
                ", severity=" + String.format("%.2f", severity) +
                ", checkId='" + checkId + '\'' +
                ", category='" + category + '\'' +
                ", description='" + description.substring(Math.min(description.length(), 50)) + "..." +
                '}';
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        DetectionResult that = (DetectionResult) o;
        return isViolation == that.isViolation &&
                Double.compare(that.confidence, confidence) == 0 &&
                Double.compare(that.severity, severity) == 0 &&
                Objects.equals(checkId, that.checkId) &&
                Objects.equals(category, that.category) &&
                Objects.equals(description, that.description) &&
                Objects.equals(evidence, that.evidence) &&
                Objects.equals(metadata, that.metadata);
    }

    @Override
    public int hashCode() {
        return Objects.hash(isViolation, confidence, severity, checkId, category, description, evidence, metadata);
    }

    /**
     * Creates a builder for DetectionResult.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for DetectionResult.
     */
    public static class Builder {
        private boolean isViolation;
        private double confidence;
        private double severity;
        private String checkId;
        private String category;
        private String description;
        private Map<String, String> evidence;
        private Map<String, String> metadata;

        private Builder() {
            // Default values
            this.confidence = 0.0;
            this.severity = 0.0;
            this.evidence = new HashMap<>();
            this.metadata = new HashMap<>();
        }

        public Builder setViolation(boolean isViolation) {
            this.isViolation = isViolation;
            return this;
        }

        public Builder setConfidence(double confidence) {
            this.confidence = Math.max(0.0, Math.min(1.0, confidence));
            return this;
        }

        public Builder setSeverity(double severity) {
            this.severity = Math.max(0.0, Math.min(1.0, severity));
            return this;
        }

        public Builder setCheckId(String checkId) {
            this.checkId = checkId;
            return this;
        }

        public Builder setCategory(String category) {
            this.category = category;
            return this;
        }

        public Builder setDescription(String description) {
            this.description = description;
            return this;
        }

        public Builder setEvidence(Map<String, String> evidence) {
            this.evidence = evidence != null ? new HashMap<>(evidence) : new HashMap<>();
            return this;
        }

        public Builder setMetadata(Map<String, String> metadata) {
            this.metadata = metadata != null ? new HashMap<>(metadata) : new HashMap<>();
            return this;
        }

        public DetectionResult build() {
            return new DetectionResult(isViolation, confidence, severity, checkId, category,
                    description, evidence, metadata);
        }
    }
}