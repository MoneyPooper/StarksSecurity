package com.starkssecurity.api;

/**
 * StorageAPI - Public interface for storage operations.
 * Provides read-only access to stored violation and alert data.
 */
public interface StorageAPI {

    /**
     * Get the storage directory path.
     *
     * @return the absolute path to the storage directory
     */
    String getStorageDirectory();

    /**
     * Get the total number of violation records stored.
     *
     * @return violation count
     */
    long getViolationCount();

    /**
     * Get the violation count for a specific player.
     *
     * @param playerName the player name
     * @return violation count for this player
     */
    long getViolationCount(String playerName);

    /**
     * Get the total number of alerts stored.
     *
     * @return alert count
     */
    long getAlertCount();

    /**
     * Get the alert count for a specific player and check.
     *
     * @param playerName the player name
     * @param checkId the check ID
     * @return alert count for this player-check combination
     */
    long getAlertCount(String playerName, String checkId);

    /**
     * Get violation records for a specific player.
     *
     * @param playerName the player name
     * @return list of DetectionResult or ViolationRecord instances
     */
    java.util.List<java.util.Map<String, Object>> getViolationsForPlayer(String playerName);

    /**
     * Get alert contexts for a specific player.
     *
     * @param playerName the player name
     * @return list of AlertContext data maps
     */
    java.util.List<java.util.Map<String, Object>> getAlertsForPlayer(String playerName);

    /**
     * Check if a storage file exists.
     *
     * @param fileName the storage file name (without .json/.yaml extension)
     * @return true if the file exists
     */
    boolean fileExists(String fileName);

    /**
     * Get the last modified time for a storage file.
     *
     * @param fileName the storage file name
     * @return last modified time in milliseconds since epoch
     */
    long getFileLastModified(String fileName);

    /**
     * Get backup files for a storage file.
     *
     * @param fileName the storage file name
     * @return list of backup file paths
     */
    java.util.List<String> getBackups(String fileName);

    /**
     * Get the corruption status for a storage file.
     *
     * @param fileName the storage file name
     * @return true if the file is marked as corrupted
     */
    boolean isCorrupted(String fileName);

    /**
     * Reload all storage data from files.
     */
    void reload();

    /**
     * Get the path to a specific storage backup.
     *
     * @param fileName the storage file name
     * @param backupIndex the backup index (1 = most recent, up to 10)
     * @return the backup file path, or null if not available
     */
    String getBackupPath(String fileName, int backupIndex);
}