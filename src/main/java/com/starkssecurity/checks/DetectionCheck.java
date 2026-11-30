package com.starkssecurity.checks;

import com.starkssecurity.models.DetectionResult;

/**
 * DetectionCheck - Interface for all detection checks.
 * Defines the contract for check evaluation, confidence tracking,
 * and punishment decision support.
 * <p>
 * All concrete check implementations must extend AbstractDetectionCheck
 * and implement the evaluate() method.
 */
public interface DetectionCheck {

    /**
     * Evaluates the given event and returns a DetectionResult.
     * The result contains violation status, confidence, severity, and evidence.
     *
     * @param event the event to evaluate
     * @return DetectionResult containing evaluation findings
     */
    DetectionResult evaluate(Object event);

    /**
     * Adds a confidence value to the check's tracking history.
     * This is called after each evaluation to maintain confidence decay
     * and violation tracking.
     *
     * @param confidence the confidence value (0.0 to 1.0) from the last evaluation
     */
    void addConfidence(double confidence);

    /**
     * Gets the check ID uniquely identifying this check.
     *
     * @return check ID string
     */
    String getCheckId();

    /**
     * Gets the category of this check (movement, combat, packet, chat, etc.).
     *
     * @return category string
     */
    String getCategory();

    /**
     * Checks if this check is currently enabled.
     *
     * @return true if the check is enabled, false otherwise
     */
    boolean isEnabled();

    /**
     * Sets the enabled state of this check.
     *
     * @param enabled true to enable, false to disable
     */
    void setEnabled(boolean enabled);

    /**
     * Gets the CheckConfiguration for this check.
     * Contains threshold values and decay parameters.
     *
     * @return CheckConfiguration instance
     */
    CheckConfiguration getConfiguration();

    /**
     * Registers this check with the DetectionEngine.
     * Called when the check is first loaded/added to the system.
     */
    void registerWithEngine();

    /**
     * Unregisters this check from the DetectionEngine.
     * Called when the check is removed from the system.
     */
    void unregisterFromEngine();

    /**
     * Applies this check to a specific player/check context.
     * Some checks may only apply to certain player types or scenarios.
     *
     * @param checkId the check ID to apply to
     * @return true if this check applies, false otherwise
     */
    boolean appliesTo(String checkId);

    /**
     * Returns a string representation of this check.
     *
     * @return check description string
     */
    @Override
    String toString();
}