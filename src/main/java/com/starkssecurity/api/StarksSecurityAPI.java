package com.starkssecurity.api;

/**
 * StarksSecurityAPI - Unified public API interface for the StarksSecurity plugin.
 * Aggregates all sub-APIs and provides a single access point for developers and
 * external systems to interact with the plugin's functionality.
 */
public interface StarksSecurityAPI {

    // Detection Check API
    DetectionCheckAPI getDetectionCheckAPI();

    // Alert API
    AlertAPI getAlertAPI();

    // Player API
    PlayerAPI getPlayerAPI();

    // Storage API
    StorageAPI getStorageAPI();

    // Check if the API is properly initialized
    boolean isInitialized();

    // Get the plugin instance
    JavaPlugin getPlugin();
}

/**
 * StarksSecurityAPIImpl - Default implementation of the unified API interface.
 * Holds references to all manager classes and delegates API calls.
 */
class StarksSecurityAPIImpl implements StarksSecurityAPI {

    private final JavaPlugin plugin;
    private final DetectionCheckAPI detectionCheckAPI;
    private final AlertAPI alertAPI;
    private final PlayerAPI playerAPI;
    private final StorageAPI storageAPI;
    private volatile boolean initialized = false;

    public StarksSecurityAPIImpl(JavaPlugin plugin,
                                 com.starkssecurity.core.detection.DetectionCheckAPI checkAPI,
                                 com.starkssecurity.core.alerts.AlertAPI alertAPI,
                                 com.starkssecurity.core.player.PlayerAPI playerAPI,
                                 com.starkssecurity.core.storage.StorageAPI storageAPI) {
        this.plugin = plugin;
        this.detectionCheckAPI = checkAPI;
        this.alertAPI = alertAPI;
        this.playerAPI = playerAPI;
        this.storageAPI = storageAPI;
        this.initialized = true;
    }

    @Override
    public DetectionCheckAPI getDetectionCheckAPI() {
        return detectionCheckAPI;
    }

    @Override
    public AlertAPI getAlertAPI() {
        return alertAPI;
    }

    @Override
    public PlayerAPI getPlayerAPI() {
        return playerAPI;
    }

    @Override
    public StorageAPI getStorageAPI() {
        return storageAPI;
    }

    @Override
    public boolean isInitialized() {
        return initialized;
    }

    @Override
    public JavaPlugin getPlugin() {
        return plugin;
    }
}