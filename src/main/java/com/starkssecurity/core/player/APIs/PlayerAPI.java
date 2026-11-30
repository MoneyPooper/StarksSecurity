package com.starkssecurity.core.player.APIs;

import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;
import org.bukkit.entity.Player as BukkitPlayer;

/**
 * PlayerAPI - Public interface for player security state queries.
 * Provides methods for querying security status, violation history, and investigation state.
 */
public interface PlayerAPI {

    /**
     * Get the security status for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return SecurityStatusSummary containing status information
     */
    SecurityStatusSummary getSecurityStatus(String playerUniqueId);

    /**
     * Get a human-readable security status summary string.
     *
     * @param playerUniqueId the player's unique ID
     * @return status description string
     */
    String getSecurityStatusSummary(String playerUniqueId);

    /**
     * Get the violation history for a player and check type.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkType      the check type (movement, combat, packet, chat)
     * @return unmodifiable list of DetectionResult violations
     */
    java.util.List<DetectionResult> getViolationHistory(String playerUniqueId, String checkType);

    /**
     * Get the total number of violations for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return total violation count
     */
    int getTotalViolations(String playerUniqueId);

    /**
     * Get the total number of checks performed on a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return total check count
     */
    int getTotalChecks(String playerUniqueId);

    /**
     * Check if a player is currently under investigation.
     *
     * @param playerUniqueId the player's unique ID
     * @return true if under investigation, false otherwise
     */
    boolean isUnderInvestigation(String playerUniqueId);

    /**
     * Get the investigation triggers for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return unmodifiable list of investigation trigger reasons
     */
    java.util.List<String> getInvestigationTriggers(String playerUniqueId);

    /**
     * Get the time of the last check for a specific check type.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkType      the check type
     * @return last check timestamp in milliseconds, or 0 if never
     */
    long getLastCheckTime(String playerUniqueId, String checkType);

    /**
     * Default method: get security status for a Bukkit Player object.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return SecurityStatusSummary
     */
    default SecurityStatusSummary getSecurityStatus(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return new SecurityStatusSummary("offline", 0, 0, 0, false);
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getSecurityStatus(playerUniqueId);
    }

    /**
     * Default method: get security status summary string for a Bukkit Player.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return status description string
     */
    default String getSecurityStatusSummary(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return "Player is offline or null";
        }
        SecurityStatusSummary summary = getSecurityStatus(bukkitPlayer);
        return summary.getStatusDescription();
    }

    /**
     * Default method: get violation history for a Bukkit Player and check type.
     *
     * @param bukkitPlayer the Bukkit player object
     * @param checkType    the check type
     * @return unmodifiable list of DetectionResult violations
     */
    default java.util.List<DetectionResult> getViolationHistory(BukkitPlayer bukkitPlayer, String checkType) {
        if (bukkitPlayer == null) {
            return new java.util.ArrayList<>();
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getViolationHistory(playerUniqueId, checkType);
    }

    /**
     * Default method: get total violations for a Bukkit Player.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return total violation count
     */
    default int getTotalViolations(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return 0;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getTotalViolations(playerUniqueId);
    }

    /**
     * Default method: get total checks for a Bukkit Player.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return total check count
     */
    default int getTotalChecks(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return 0;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getTotalChecks(playerUniqueId);
    }

    /**
     * Default method: check if player is under investigation for a Bukkit Player.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return true if under investigation, false otherwise
     */
    default boolean isUnderInvestigation(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return false;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return isUnderInvestigation(playerUniqueId);
    }

    /**
     * Default method: get investigation triggers for a Bukkit Player.
     *
     * @param bukkitPlayer the Bukkit player object
     * @return unmodifiable list of investigation trigger reasons
     */
    default java.util.List<String> getInvestigationTriggers(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return new java.util.ArrayList<>();
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getInvestigationTriggers(playerUniqueId);
    }
}