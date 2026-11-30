package com.starkssecurity.core.detection.results;

/**
 * SecurityStatusSummary - Summary class with status, totalViolations, totalChecks,
 * investigationTriggers, and investigation state.
 * Provides status description and toString() for player status reporting.
 */
public class SecurityStatusSummary {

    private final String status;        // "clean", "investigation", "violation"
    private final int totalViolations;   // total violations across all check types
    private final int totalChecks;       // total checks performed
    private final int investigationTriggers; // number of investigation triggers
    private final boolean underInvestigation; // whether player is under investigation

    /**
     * Constructor for SecurityStatusSummary.
     *
     * @param status             the status string
     * @param totalViolations    total violation count
     * @param totalChecks        total check count
     * @param investigationTriggers number of investigation triggers
     * @param underInvestigation whether the player is under investigation
     */
    public SecurityStatusSummary(String status, int totalViolations, int totalChecks,
                                 int investigationTriggers, boolean underInvestigation) {
        this.status = status;
        this.totalViolations = totalViolations;
        this.totalChecks = totalChecks;
        this.investigationTriggers = investigationTriggers;
        this.underInvestigation = underInvestigation;
    }

    /**
     * Get the status string.
     *
     * @return status ("clean", "investigation", "violation")
     */
    public String getStatus() {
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
     * Get the number of investigation triggers.
     *
     * @return trigger count
     */
    public int getInvestigationTriggers() {
        return investigationTriggers;
    }

    /**
     * Check if the player is under investigation.
     *
     * @return true if under investigation
     */
    public boolean isUnderInvestigation() {
        return underInvestigation;
    }

    /**
     * Get a human-readable status description.
     *
     * @return description string
     */
    public String getStatusDescription() {
        if (underInvestigation) {
            return "§cINVESTIGATION: Player under investigation (" +
                    investigationTriggers + " triggers, " +
                    totalViolations + " violations)";
        } else if (totalViolations > 0) {
            return "§cVIOLATION: " + totalViolations + " violation(s) detected";
        } else {
            return "§aCLEAN: No violations detected";
        }
    }

    /**
     * Get status color code prefix.
     *
     * @return Minecraft color code ("§a", "§c", "§e", etc.)
     */
    public String getStatusColor() {
        if (underInvestigation) {
            return "§c";
        } else if (totalViolations > 0) {
            return "§c";
        } else {
            return "§a";
        }
    }

    /**
     * Return a string summary of the security status.
     *
     * @return formatted status string
     */
    @Override
    public String toString() {
        return "SecurityStatusSummary{" +
                "status='" + status + '\'' +
                ", totalViolations=" + totalViolations +
                ", totalChecks=" + totalChecks +
                ", investigationTriggers=" + investigationTriggers +
                ", underInvestigation=" + underInvestigation +
                '}';
    }
}