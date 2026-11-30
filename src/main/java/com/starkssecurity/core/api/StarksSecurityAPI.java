package com.starkssecurity.core.api;

import com.starkssecurity.core.detection.APIs.DetectionCheckAPI;
import com.starkssecurity.core.alert.APIs.AlertAPI;
import com.starkssecurity.core.player.APIs.PlayerAPI;
import com.starkssecurity.core.storage.APIs.StorageAPI;

/**
 * StarksSecurityAPI - Unified public API interface aggregating all sub-APIs.
 * Provides a single entry point for all StarksSecurity plugin operations.
 */
public interface StarksSecurityAPI {

    /**
     * Get the detection check API for managing and evaluating checks.
     *
     * @return DetectionCheckAPI instance
     */
    DetectionCheckAPI getDetectionCheckAPI();

    /**
     * Get the alert API for managing alerts and cooldowns.
     *
     * @return AlertAPI instance
     */
    AlertAPI getAlertAPI();

    /**
     * Get the player security API for querying player state.
     *
     * @return PlayerAPI instance
     */
    PlayerAPI getPlayerAPI();

    /**
     * Get the storage API for file-based data operations.
     *
     * @return StorageAPI instance
     */
    StorageAPI getStorageAPI();

    /**
     * Check if the plugin is initialized and ready.
     *
     * @return true if initialized, false otherwise
     */
    boolean isInitialized();

    /**
     * Get the reference to the main StarksSecurity plugin instance.
     *
     * @return the StarksSecurityMain instance
     */
    Object getPlugin();
}