package com.starkssecurity.checks;

/**
 * Configuration model for a DetectionCheck.
 * Contains thresholds and decay parameters that drive check behavior.
 */
public class CheckConfiguration {

    private double alertThreshold;
    private double severityThreshold;
    private double punishThreshold;
    private double violationDecayRate;
    private long decayIntervalMs;
    private int maxConfidenceHistory;

    /**
     * Default constructor with standard values for a movement check.
     * alertThreshold: 0.65, severityThreshold: 0.50, punishThreshold: 5,
     * violationDecayRate: 0.95, decayIntervalMs: 5000, maxConfidenceHistory: 20
     */
    public CheckConfiguration() {
        this.alertThreshold = 0.65;
        this.severityThreshold = 0.50;
        this.punishThreshold = 5;
        this.violationDecayRate = 0.95;
        this.decayIntervalMs = 5000;
        this.maxConfidenceHistory = 20;
    }

    /**
     * Constructs a CheckConfiguration with specified values.
     *
     * @param alertThreshold   threshold for triggering alerts (0.0 to 1.0)
     * @param severityThreshold threshold for determining violation severity (0.0 to 1.0)
     * @param punishThreshold  number of violations before punishment action
     * @param violationDecayRate rate at which confidence decays (0.0 to 1.0)
     * @param decayIntervalMs  interval in milliseconds between decay operations
     * @param maxConfidenceHistory maximum number of confidence entries to track
     */
    public CheckConfiguration(double alertThreshold, double severityThreshold, double punishThreshold,
            double violationDecayRate, long decayIntervalMs, int maxConfidenceHistory) {
        this.alertThreshold = alertThreshold;
        this.severityThreshold = severityThreshold;
        this.punishThreshold = punishThreshold;
        this.violationDecayRate = violationDecayRate;
        this.decayIntervalMs = decayIntervalMs;
        this.maxConfidenceHistory = maxConfidenceHistory;
    }

    // Getters and setters for all fields

    public double getAlertThreshold() {
        return alertThreshold;
    }

    public void setAlertThreshold(double alertThreshold) {
        this.alertThreshold = alertThreshold;
    }

    public double getSeverityThreshold() {
        return severityThreshold;
    }

    public void setSeverityThreshold(double severityThreshold) {
        this.severityThreshold = severityThreshold;
    }

    public double get punishThreshold() {
        return punishThreshold;
    }

    public void set punishThreshold(double punishThreshold) {
        this.punishThreshold = punishThreshold;
    }

    public double getViolationDecayRate() {
        return violationDecayRate;
    }

    public void setViolationDecayRate(double violationDecayRate) {
        this.violationDecayRate = violationDecayRate;
    }

    public long getDecayIntervalMs() {
        return decayIntervalMs;
    }

    public void setDecayIntervalMs(long decayIntervalMs) {
        this.decayIntervalMs = decayIntervalMs;
    }

    public int getMaxConfidenceHistory() {
        return maxConfidenceHistory;
    }

    public void setMaxConfidenceHistory(int maxConfidenceHistory) {
        this.maxConfidenceHistory = maxConfidenceHistory;
    }

    /**
     * Checks if a given confidence value exceeds the alert threshold.
     *
     * @param confidence the confidence value to check
     * @return true if confidence exceeds alert threshold
     */
    public boolean exceedsAlertThreshold(double confidence) {
        return confidence >= alertThreshold;
    }

    /**
     * Checks if a given severity value exceeds the severity threshold.
     *
     * @param severity the severity value to check
     * @return true if severity exceeds severity threshold
     */
    public boolean exceedsSeverityThreshold(double severity) {
        return severity >= severityThreshold;
    }

    /**
     * Checks if the violation count meets or exceeds the punishment threshold.
     *
     * @param count the violation count to check
     * @return true if count meets or exceeds punishThreshold
     */
    public boolean meetsPunishThreshold(long count) {
        return count >= punishThreshold;
    }
}