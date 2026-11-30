package com.starkssecurity.api;

/**
 * Interface for alert-related API operations.
 * Provides methods for alert generation, retrieval, and management.
 */
public interface AlertAPI {

    /**
     * Generates an alert context from a detection result.
     *
     * @param checkId the check ID that triggered the alert
     * @param confidence the confidence score (0-1)
     * @param severity the punishment severity
     * @param playerName the player name associated with the alert
     * @return the generated AlertContext
     */
    AlertContext generateAlert(String checkId, float confidence, PunishmentSeverity severity,
            String playerName);

    /**
     * Gets alert history for a specific player.
     *
     * @param playerName the player name
     * @return list of alert contexts
     */
    List<AlertContext> getAlertHistory(String playerName);

    /**
     * Gets alert statistics.
     *
     * @return map of alert statistics
     */
    Map<String, Object> getAlertStatistics();

    /**
     * Clears alerts for a specific player.
     *
     * @param playerName the player name
     */
    void clearAlerts(String playerName);

    /**
     * Gets the total number of alerts generated.
     *
     * @return total alert count
     */
    long getTotalAlerts();
}