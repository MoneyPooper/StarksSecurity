package com.starkssecurity.core.detection.APIs;

import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;

/**
 * DetectionCheckAPI - Public interface for detection check operations.
 * Provides methods for checking, evaluating, and managing detection checks.
 */
public interface DetectionCheckAPI {

    /**
     * Get the check ID for this check.
     *
     * @return the check ID string
     */
    String getCheckId();

    /**
     * Get the check category.
     *
     * @return the category string
     */
    String getCategory();

    /**
     * Check if the check is enabled.
     *
     * @return true if enabled, false if disabled
     */
    boolean isEnabled();

    /**
     * Enable or disable the check.
     *
     * @param enabled true to enable, false to disable
     */
    void setEnabled(boolean enabled);

    /**
     * Evaluate the check against an event.
     *
     * @param event the event to evaluate against
     * @return the DetectionResult containing evaluation results
     */
    DetectionResult evaluate(Object event);

    /**
     * Get the CheckConfiguration for this check.
     *
     * @return the CheckConfiguration object
     */
    CheckConfiguration getConfiguration();

    /**
     * Set the CheckConfiguration for this check.
     *
     * @param configuration the CheckConfiguration to set
     */
    void setConfiguration(CheckConfiguration configuration);

    /**
     * Add confidence to this check's history.
     *
     * @param confidence the confidence value (0.0 to 1.0)
     */
    void addConfidence(double confidence);

    /**
     * Get the average confidence from history.
     *
     * @return average confidence (0.0 to 1.0)
     */
    double getAverageConfidence();

    /**
     * Get the violation count for this check.
     *
     * @return number of violations
     */
    int getViolationCount();

    /**
     * Get the time of the last violation.
     *
     * @return timestamp of last violation in milliseconds, or 0 if none
     */
    long getLastViolationTime();

    /**
     * Get the confidence history (recent confidence values).
     *
     * @return unmodifiable list of confidence history entries
     */
    java.util.List<Double> getConfidenceHistory();

    /**
     * Get the time of the last execution.
     *
     * @return timestamp of last execution in milliseconds, or 0 if never
     */
    long getLastExecutionTime();

    /**
     * Get the number of times this check has been executed.
     *
     * @return execution count
     */
    int getExecutionCount();

    /**
     * Clone this check with a defensive copy of all state.
     *
     * @return a new DetectionCheck instance with copied state
     */
    DetectionCheck clone();
}