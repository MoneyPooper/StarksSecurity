package com.starkssecurity.api;

/**
 * Interface for detection check-related API operations.
 * Provides methods for check management, evaluation, and configuration.
 */
public interface DetectionCheckAPI {

    /**
     * Gets all registered check IDs.
     *
     * @return set of check IDs
     */
    Set<String> getCheckIds();

    /**
     * Gets a specific check by ID.
     *
     * @param checkId the check ID
     * @return the AbstractDetectionCheck, or null if not found
     */
    AbstractDetectionCheck getCheck(String checkId);

    /**
     * Checks if a check exists.
     *
     * @param checkId the check ID
     * @return true if the check exists
     */
    boolean checkExists(String checkId);

    /**
     * Gets the total number of registered checks.
     *
     * @return check count
     */
    int getCheckCount();

    /**
     * Evaluates a specific check for a player.
     *
     * @param checkId the check ID
     * @param event the event to evaluate
     * @param playerId the player ID
     * @return the DetectionResult
     */
    DetectionResult evaluateCheck(String checkId, Event event, String playerId);

    /**
     * Gets configuration for a specific check.
     *
     * @param checkId the check ID
     * @return the CheckConfiguration, or null if not found
     */
    CheckConfiguration getConfiguration(String checkId);

    /**
     * Enables or disables a specific check.
     *
     * @param checkId the check ID
     * @param enabled true to enable, false to disable
     */
    void setCheckEnabled(String checkId, boolean enabled);

    /**
     * Gets the configuration for a specific check.
     *
     * @param checkId the check ID
     * @return the CheckConfiguration
     */
    CheckConfiguration getCheckConfiguration(String checkId);

    /**
     * Reloads all checks from configuration files.
     */
    void reloadChecks();

    /**
     * Gets checks by category.
     *
     * @param category the category filter
     * @return set of check IDs matching the category
     */
    Set<String> getChecksByCategory(String category);
}