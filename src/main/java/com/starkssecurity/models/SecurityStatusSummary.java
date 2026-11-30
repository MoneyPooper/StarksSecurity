package com.starkssecurity.models;

/**
 * Summary class providing a status overview of the security system.
 * Contains aggregated statistics about violations, checks, and investigation state.
 */
public class SecurityStatusSummary {

    private String status; // "HEALTHY", "WARNING", "CRITICAL", "INVESTIGATING"
    private int totalViolations;
    private int totalChecks;
    private int investigationTriggers;
    private boolean isUnderInvestigation;

    /**
     * Default constructor - creates a healthy status summary.
     */
    public SecurityStatusSummary() {
        this.status = "HEALTHY";
        this.totalViolations = 0;
        this.totalChecks = 0;
        this.investigationTriggers = 0;
        this.isUnderInvestigation = false;
    }

    /**
     * Construct a SecurityStatusSummary with specified values.
     *
     * @param status             the status string
     * @param totalViolations    the total number of violations
     * @param totalChecks        the total number of checks
     * @param investigationTriggers the number of investigation triggers
     * @param isUnderInvestigation whether the system is under investigation
     */
    public SecurityStatusSummary(String status, int totalViolations, int totalChecks,
                                  int investigationTriggers, boolean isUnderInvestigation) {
        this.status = status != null ? status : "HEALTHY";
        this.totalViolations = totalViolations;
        this.totalChecks = totalChecks;
        this.investigationTriggers = investigationTriggers;
        this.isUnderInvestigation = isUnderInvestigation;
    }

    // Getters

    public String getStatus() {
        return status;
    }

    public int getTotalViolations() {
        return totalViolations;
    }

    public int getTotalChecks() {
        return totalChecks;
    }

    public int getInvestigationTriggers() {
        return investigationTriggers;
    }

    public boolean isUnderInvestigation() {
        return isUnderInvestigation;
    }

    /**
     * Get the status description based on the current status.
     *
     * @return the status description
     */
    public String getStatusDescription() {
        switch (status) {
            case "HEALTHY":
                return "Server is operating normally with no security issues.";
            case "WARNING":
                return "Server has detected security anomalies requiring attention.";
            case "CRITICAL":
                return "Server has detected critical security threats requiring immediate action.";
            case "INVESTIGATING":
                return "Server is currently investigating security anomalies.";
            default:
                return "Unknown status: " + status;
        }
    }

    /**
     * Check if the status indicates a warning state.
     *
     * @return true if warning status
     */
    public boolean isWarning() {
        return "WARNING".equals(status) || "CRITICAL".equals(status);
    }

    /**
     * Check if the status indicates a critical state.
     *
     * @return true if critical status
     */
    public boolean isCritical() {
        return "CRITICAL".equals(status);
    }

    /**
     * Increment the total violations count.
     */
    public void incrementViolations() {
        totalViolations++;
    }

    /**
     * Increment the investigation triggers count.
     */
    public void incrementInvestigationTriggers() {
        investigationTriggers++;
    }

    /**
     * Set the status.
     *
     * @param status the new status
     */
    public void setStatus(String status) {
        this.status = status != null ? status : "HEALTHY";
        // Auto-adjust investigation state based on status
        this.isUnderInvestigation = "INVESTIGATING".equals(status) || "CRITICAL".equals(status);
    }

    /**
     * Set the investigation triggers count.
     *
     * @param count the new count
     */
    public void setInvestigationTriggers(int count) {
        this.investigationTriggers = count;
    }

    /**
     * Toggle the under investigation state.
     */
    public void toggleInvestigation() {
        isUnderInvestigation = !isUnderInvestigation;
        // Update status based on investigation state
        if (isUnderInvestigation) {
            status = "INVESTIGATING";
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != getClass()) return false;
        SecurityStatusSummary that = (SecurityStatusSummary) o;
        return totalViolations == that.totalViolations
                && totalChecks == that.totalChecks
                && investigationTriggers == that.investigationTriggers
                && isUnderInvestigation == that.isUnderInvestigation
                && Objects.equals(status, that.status);
    }

    @Override
    public int hashCode() {
        return Objects.hash(status, totalViolations, totalChecks, investigationTriggers, isUnderInvestigation);
    }

    @Override
    public String toString() {
        return "SecurityStatusSummary{"
                + "status='" + status + '\''
                + ", totalViolations=" + totalViolations
                + ", totalChecks=" + totalChecks
                + ", investigationTriggers=" + investigationTriggers
                + ", isUnderInvestigation=" + isUnderInvestigation
                + '}';
    }
}