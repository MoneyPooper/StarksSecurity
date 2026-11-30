package com.starkssecurity.core.detection.checks;

import com.starkssecurity.core.detection.results.DetectionResult;
import org.bukkit.entity.Player;

import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * Base class for all detection checks.
 * Each check implements specific security monitoring logic.
 */
public abstract class DetectionCheck implements Cloneable {

    private final String checkId;
    private String category;
    private boolean enabled;
    private CheckConfiguration configuration;
    private long lastExecutionTime;
    private int executionCount;
    private long lastViolationTime;
    private int violationCount;
    private double avgConfidence;
    private final Deque<Double> confidenceHistory;
    private Player lastPlayer;

    public DetectionCheck(String checkId, String category) {
        this.checkId = checkId;
        this.category = category;
        this.enabled = true;
        this.configuration = CheckConfiguration.defaultConfiguration();
        this.lastExecutionTime = System.currentTimeMillis();
        this.executionCount = 0;
        this.violationCount = 0;
        this.lastViolationTime = 0;
        this.avgConfidence = 0.0;
        this.confidenceHistory = new ArrayDeque<>(20);
    }

    /**
     * Evaluate this check against the given event
     */
    public abstract DetectionResult evaluate(Object event);

    /**
     * Determine if this check applies to the given event type
     */
    public boolean appliesTo(Object event) {
        return true;
    }

    /**
     * Get the unique check identifier
     */
    public String getCheckId() {
        return checkId;
    }

    /**
     * Get the check category
     */
    public String getCategory() {
        return category;
    }

    /**
     * Check if the check is enabled
     */
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Enable or disable the check
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /**
     * Get the check configuration
     */
    public CheckConfiguration getConfiguration() {
        return configuration;
    }

    /**
     * Reload configuration from plugin config
     */
    public CheckConfiguration reloadConfiguration() {
        // Will be implemented by plugin reload
        return configuration;
    }

    /**
     * Get the last player that triggered this check
     */
    public Player getLastPlayer() {
        return lastPlayer;
    }

    /**
     * Set the last player (called by concrete checks)
     */
    protected void setLastPlayer(Player player) {
        this.lastPlayer = player;
    }

    /**
     * Get execution count
     */
    public int getExecutionCount() {
        return executionCount;
    }

    /**
     * Increment execution count
     */
    protected void incrementExecutionCount() {
        this.executionCount++;
        this.lastExecutionTime = System.currentTimeMillis();
    }

    /**
     * Get violation count
     */
    public int getViolationCount() {
        return violationCount;
    }

    /**
     * Increment violation count
     */
    protected void incrementViolationCount() {
        this.violationCount++;
    }

    /**
     * Get average confidence
     */
    public double getAvgConfidence() {
        return avgConfidence;
    }

    /**
     * Add confidence to history
     */
    protected void addConfidence(double confidence) {
        confidenceHistory.add(confidence);
        if (confidenceHistory.size() > 20) {
            confidenceHistory.pollFirst();
        }
        updateAverageConfidence();
    }

    /**
     * Update average confidence from history
     */
    private void updateAverageConfidence() {
        if (confidenceHistory.isEmpty()) {
            avgConfidence = 0.0;
            return;
        }
        double sum = 0.0;
        for (Double c : confidenceHistory) {
            sum += c;
        }
        avgConfidence = sum / confidenceHistory.size();
    }

    /**
     * Get last execution time
     */
    public long getLastExecutionTime() {
        return lastExecutionTime;
    }

    /**
     * Get time since last execution (ms)
     */
    public long getTimeSinceLastExecution() {
        return System.currentTimeMillis() - lastExecutionTime;
    }

    /**
     * Get last violation time
     */
    public long getLastViolationTime() {
        return lastViolationTime;
    }

    /**
     * Set last violation time
     */
    protected void setLastViolationTime(long time) {
        this.lastViolationTime = time;
    }

    /**
     * Check if check has fired recently
     */
    public boolean hasFiredRecently(long thresholdMs) {
        return System.currentTimeMillis() - lastViolationTime < thresholdMs;
    }

    /**
     * Get confidence history size
     */
    public int getConfidenceHistorySize() {
        return confidenceHistory.size();
    }

    /**
     * Get confidence history (defensive copy)
     */
    public Collection<Double> getConfidenceHistory() {
        return new ArrayList<>(confidenceHistory);
    }

    /**
     * Check if configuration is valid
     */
    public boolean isConfigurationValid() {
        return configuration != null && configuration.isValid();
    }

    /**
     * Get the alert threshold from configuration
     */
    public double getAlertThreshold() {
        return configuration != null ? configuration.getAlertThreshold() : 0.5;
    }

    /**
     * Get the punish threshold from configuration
     */
    public int getPunishThreshold() {
        return configuration != null ? configuration.getPunishThreshold() : 5;
    }

    /**
     * Get decay rate for violation tracking
     */
    public double getViolationDecayRate() {
        return configuration != null ? configuration.getViolationDecayRate() : 0.95;
    }

    /**
     * Format this check for display
     */
    public String toString() {
        return "Check{" + checkId + ":" + category + " enabled=" + enabled + "}";
    }

    /**
     * Clone the check (defensive copy)
     */
    @Override
    @SuppressWarnings("CloneDoesNotCallSuperInit")
    protected Object clone() {
        try {
            DetectionCheck clone = (DetectionCheck) super.clone();
            clone.confidenceHistory = new ArrayDeque<>(this.confidenceHistory);
            return clone;
        } catch (CloneNotSupportedException e) {
            return super.clone();
        }
    }
}