package com.starkssecurity.api;

/**
 * SecurityStatusSummary - Summary of a player's security status.
 * Provides a convenient view of violation counts, check counts, and investigation state.
 */
public class SecurityStatusSummary {

    private final SecurityStatus status;
    private final int totalViolations;
    private final int totalChecks;
    private final java.util.List<String> investigationTriggers;

    public SecurityStatusSummary(SecurityStatus status, int totalViolations, int totalChecks,
                                 java.util.List<String> investigationTriggers) {
        this.status = status;
        this.totalViolations = totalViolations;
        this.totalChecks = totalChecks;
        this.investigationTriggers = investigationTriggers != null
                ? new java.util.ArrayList<>(investigationTriggers)
                : new java.util.ArrayList<>();
    }

    /**
     * Get the security status.
     *
     * @return SecurityStatus enum value
     */
    public SecurityStatus getStatus() {
        return status;
    }

    /**
     * Get the total number of violations.
     *
     * @return violation count
     */
    public int getTotalViolations() {
        return totalViolations;
    }

    /**
     * Get the total number of checks performed.
     *
     * @return check count
     */
    public int getTotalChecks() {
        return totalChecks;
    }

    /**
     * Get the investigation trigger reasons.
     *
     * @return unmodifiable list of trigger reasons
     */
    public java.util.List<String> getInvestigationTriggers() {
        return java.util.Collections.unmodifiableList(investigationTriggers);
    }

    /**
     * Check if the player is under investigation.
     *
     * @return true if totalViolations >= 3 OR !investigationTriggers.isEmpty()
     */
    public boolean isUnderInvestigation() {
        return totalViolations >= 3 || !investigationTriggers.isEmpty();
    }

    /**
     * Get a human-readable status description.
     *
     * @return status description string
     */
    public String getStatusDescription() {
        switch (status) {
            case CLEAN:
                return "Clean - No violations detected";
            case SUSPICIOUS:
                return "Suspicious - Minor anomalies detected";
            case FLAGGED:
                return "Flagged - Significant violations detected";
            case INVESTIGATED:
                return "Investigated - Under investigation";
            default:
                return "Unknown status";
        }
    }

    @Override
    public String toString() {
        return "SecurityStatusSummary{" +
                "status=" + status +
                ", totalViolations=" + totalViolations +
                ", totalChecks=" + totalChecks +
                ", investigationTriggers=" + investigationTriggers +
                '}';
    }
}