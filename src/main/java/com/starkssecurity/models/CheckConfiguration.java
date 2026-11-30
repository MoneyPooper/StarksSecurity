package com.starkssecurity.models;

import java.util.Objects;

/**
 * Configuration model for detection checks.
 * Defines thresholds and parameters that govern check behavior,
 * including alert/severity/punish thresholds, decay rates, and history limits.
 */
public class CheckConfiguration {

    private float alertThreshold;      // Threshold for triggering alerts (0.0 to 1.0)
    private float severityThreshold;   // Threshold for punishment severity (0.0 to 1.0)
    private int punishThreshold;       // Number of violations before punishment
    private float violationDecayRate;  // Rate at which confidence decays (0.0 to 1.0)
    private long decayIntervalMs;      // Interval between decay operations (milliseconds)
    private int maxConfidenceHistory;  // Maximum entries in confidence history

    /**
     * Default constructor with sensible defaults for security checking.
     */
    public CheckConfiguration() {
        this.alertThreshold = 0.6f;
        this.severityThreshold = 0.5f;
        this.punishThreshold = 5;
        this.violationDecayRate = 0.9f;
        this.decayIntervalMs = 30000L;
        this.maxConfidenceHistory = 20;
    }

    /**
     * Construct a CheckConfiguration with specified values.
     *
     * @param alertThreshold       alert threshold (0.0 to 1.0)
     * @param severityThreshold    severity threshold (0.0 to 1.0)
     * @param punishThreshold      punishment threshold (violations before action)
     * @param violationDecayRate   confidence decay rate (0.0 to 1.0)
     * @param decayIntervalMs      decay interval in milliseconds
     * @param maxConfidenceHistory maximum entries in confidence history
     */
    public CheckConfiguration(float alertThreshold, float severityThreshold,
                              int punishThreshold, float violationDecayRate,
                              long decayIntervalMs, int maxConfidenceHistory) {
        this.alertThreshold = alertThreshold;
        this.severityThreshold = severityThreshold;
        this.punishThreshold = punishThreshold;
        this.violationDecayRate = violationDecayRate;
        this.decayIntervalMs = decayIntervalMs;
        this.maxConfidenceHistory = maxConfidenceHistory;
    }

    // Getters and setters

    public float getAlertThreshold() {
        return alertThreshold;
    }

    public void setAlertThreshold(float alertThreshold) {
        this.alertThreshold = alertThreshold;
    }

    public float getSeverityThreshold() {
        return severityThreshold;
    }

    public void setSeverityThreshold(float severityThreshold) {
        this.severityThreshold = severityThreshold;
    }

    public int getPunishThreshold() {
        return punishThreshold;
    }

    public void setPunishThreshold(int punishThreshold) {
        this.punishThreshold = punishThreshold;
    }

    public float getViolationDecayRate() {
        return violationDecayRate;
    }

    public void setViolationDecayRate(float violationDecayRate) {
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
     * Validates the configuration values.
     *
     * @return true if configuration is valid, false otherwise
     */
    public boolean isValid() {
        return alertThreshold >= 0.0f && alertThreshold <= 1.0f
                && severityThreshold >= 0.0f && severityThreshold <= 1.0f
                && punishThreshold > 0
                && violationDecayRate > 0.0f && violationDecayRate <= 1.0f
                && decayIntervalMs > 0
                && maxConfidenceHistory > 0;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != getClass()) return false;
        CheckConfiguration that = (CheckConfiguration) o;
        return Float.compare(that.alertThreshold, alertThreshold) == 0
                && Float.compare(that.severityThreshold, severityThreshold) == 0
                && punishThreshold == that.punishThreshold
                && Float.compare(that.violationDecayRate, violationDecayRate) == 0
                && decayIntervalMs == that.decayIntervalMs
                && maxConfidenceHistory == that.maxConfidenceHistory;
    }

    @Override
    public int hashCode() {
        return Objects.hash(alertThreshold, severityThreshold, punishThreshold,
                violationDecayRate, decayIntervalMs, maxConfidenceHistory);
    }

    @Override
    public String toString() {
        return "CheckConfiguration{"
                + "alertThreshold=" + alertThreshold
                + ", severityThreshold=" + severityThreshold
                + ", punishThreshold=" + punishThreshold
                + ", violationDecayRate=" + violationDecayRate
                + ", decayIntervalMs=" + decayIntervalMs
                + ", maxConfidenceHistory=" + maxConfidenceHistory
                + '}';
    }
}