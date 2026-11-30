package com.starkssecurity.core.alert.APIs;

import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;

/**
 * AlertAPI - Public interface for alert system operations.
 * Provides methods for sending alerts, managing cooldowns, and retrieving alert data.
 */
public interface AlertAPI {

    /**
     * Send an alert for a detection result.
     *
     * @param result    the DetectionResult containing violation data
     * @param player    the player involved (can be null for system alerts)
     */
    void sendAlert(DetectionResult result, Player player);

    /**
     * Get the alert context for a specific check and player.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return the AlertContext or null if no alert exists
     */
    AlertContext getAlertContext(String playerUniqueId, String checkId);

    /**
     * Get the list of alerts for a specific player.
     *
     * @param playerUniqueId the player's unique ID
     * @return unmodifiable list of AlertContext objects
     */
    java.util.List<AlertContext> getPlayerAlerts(String playerUniqueId);

    /**
     * Check if a player is on cooldown for alerts.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return true if on cooldown, false otherwise
     */
    boolean isOnCooldown(String playerUniqueId, String checkId);

    /**
     * Get the remaining cooldown time in milliseconds.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return remaining cooldown in milliseconds
     */
    long getRemainingCooldown(String playerUniqueId, String checkId);

    /**
     * Get the total number of alerts sent.
     *
     * @return total alert count
     */
    int getTotalAlertsSent();

    /**
     * Get the alerts sent for a specific check.
     *
     * @param checkId the check ID
     * @return list of alerts for this check
     */
    java.util.List<AlertContext> getAlertsForCheck(String checkId);

    /**
     * Reload the alert configuration from storage.
     */
    void reloadConfig();

    /**
     * Check if the sender has staff permission to receive alerts.
     *
     * @param player the player to check
     * @return true if has staff permission, false otherwise
     */
    boolean hasStaffPermission(Player player);
}