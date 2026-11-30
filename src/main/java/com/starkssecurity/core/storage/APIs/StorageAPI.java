package com.starkssecurity.core.storage.APIs;

import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;

import java.io.File;
import java.util.*;

/**
 * StorageAPI - Public interface for storage operations.
 * Provides methods for file-based JSON/YAML storage with backup and corruption recovery.
 */
public interface StorageAPI {

    /**
     * Get the storage directory for all plugin data files.
     *
     * @return the storage directory File
     */
    File getStorageDirectory();

    /**
     * Get the violation count from storage.
     *
     * @return total violation count
     */
    int getViolationCount();

    /**
     * Get the alert count from storage.
     *
     * @return total alert count
     */
    int getAlertCount();

    /**
     * Get the violations for a specific player from storage.
     *
     * @param playerUniqueId the player's unique ID
     * @return map of check types to violation lists
     */
    java.util.Map<String, java.util.List<DetectionResult>> getViolationsForPlayer(String playerUniqueId);

    /**
     * Get the alerts for a specific player from storage.
     *
     * @param playerUniqueId the player's unique ID
     * @return list of alerts for this player
     */
    java.util.List<Map<String, Object>> getAlertsForPlayer(String playerUniqueId);

    /**
     * Check if a file exists in storage.
     *
     * @param fileName the name of the file (without directory prefix)
     * @return true if file exists, false otherwise
     */
    boolean fileExists(String fileName);

    /**
     * Get the last modified timestamp for a file.
     *
     * @param fileName the name of the file (without directory prefix)
     * @return last modified timestamp in milliseconds, or 0 if file not found
     */
    long getFileLastModified(String fileName);

    /**
     * Get the backup files for a storage file, sorted newest first.
     *
     * @param fileName the name of the file (without directory prefix)
     * @return list of backup file paths
     */
    java.util.List<String> getBackups(String fileName);

    /**
     * Check if a storage file is corrupted.
     *
     * @param fileName the name of the file (without directory prefix)
     * @return true if corrupted, false otherwise
     */
    boolean isCorrupted(String fileName);

    /**
     * Reload all storage files from disk.
     */
    void reload();

    /**
     * Save a DetectionResult to storage.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @param result         the DetectionResult to save
     */
    void saveViolation(String playerUniqueId, String checkId, DetectionResult result);

    /**
     * Save an alert to storage.
     *
     * @param alert the alert data map to save
     */
    void saveAlert(Map<String, Object> alert);
}