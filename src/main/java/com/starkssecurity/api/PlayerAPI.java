package com.starkssecurity.api;

/**
 * Interface for player-related API operations.
 * Provides methods for player state retrieval, security status, and management.
 */
public interface PlayerAPI {

    /**
     * Gets the security status for a specific player.
     *
     * @param playerName the player name
     * @return the player's SecurityStatusSummary
     */
    SecurityStatusSummary getSecurityStatus(String playerName);

    /**
     * Gets the violation history for a specific player.
     *
     * @param playerName the player name
     * @return list of violation records
     */
    List<DetectionResult> getViolationHistory(String playerName);

    /**
     * Gets the investigation status for a specific player.
     *
     * @param playerName the player name
     * @return true if the player is under investigation
     */
    boolean isUnderInvestigation(String playerName);

    /**
     * Gets the total number of violations for a specific player.
     *
     * @param playerName the player name
     * @total violation count
     */
    int getTotalViolations(String playerName);

    /**
     * Gets the detection history for a specific check and player.
     *
     * @param checkId the check ID
     * @param playerName the player name
     * @return list of detection results
     */
    List<DetectionResult> getDetectionHistory(String checkId, String playerName);

    /**
     * Checks if a player has any active violations.
     *
     * @param playerName the player name
     * @return true if the player has active violations
     */
    boolean hasActiveViolations(String playerName);

    /**
     * Gets the most recent detection result for a player.
     *
     * @param playerName the player name
     * @return the most recent DetectionResult, or null
     */
    DetectionResult getMostRecentViolation(String playerName);
}