package com.starkssecurity.core;

import com.starkssecurity.core.detection.CheckRegistry;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.DetectionManager;
import com.starkssecurity.core.alerts.AlertManager;
import com.starkssecurity.core.permissions.PermissionManager;
import com.starkssecurity.core.protection.ProtectionManager;
import com.starkssecurity.core.network.NetworkManager;
import com.starkssecurity.core.player.PlayerSecurityManager;
import com.starkssecurity.core.storage.StorageManager;
import com.starkssecurity.core.performance.PerformanceManager;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * StarksSecurityCore - Central coordination class holding references to all managers.
 * Provides initConfiguration()/reloadConfigurations() methods and serves as the
 * central hub for the plugin's security systems.
 */
public class StarksSecurityCore {

    private final JavaPlugin plugin;
    private CheckRegistry checkRegistry;
    private DetectionManager detectionManager;
    private AlertManager alertManager;
    private PermissionManager permissionManager;
    private ProtectionManager protectionManager;
    private NetworkManager networkManager;
    private PlayerSecurityManager playerSecurityManager;
    private StorageManager storageManager;
    private PerformanceManager performanceManager;

    // In-memory stores for fast access
    private final Map<String, DetectionResult> recentViolations = new ConcurrentHashMap<>();
    private final Map<String, Long> lastAlertSent = new ConcurrentHashMap<>();

    public StarksSecurityCore(JavaPlugin plugin) {
        this.plugin = plugin;
    }

    /**
     * Initialize all managers and establish dependencies.
     * Called from the main plugin class onEnable().
     */
    public void initialize() {
        // Initialize check registry with built-in checks
        if (checkRegistry == null) {
            checkRegistry = new CheckRegistry(this);
            registerBuiltInChecks();
        }

        // Initialize detection manager
        if (detectionManager == null) {
            detectionManager = new DetectionManager(this, checkRegistry, playerSecurityManager);
            setDetectionManager(detectionManager);
        }

        // Initialize alert manager
        if (alertManager == null) {
            alertManager = new AlertManager(this, playerSecurityManager, checkRegistry, storageManager);
            setAlertManager(alertManager);
        }

        // Initialize permission manager
        if (permissionManager == null) {
            permissionManager = new PermissionManager(this, storageManager);
            setPermissionManager(permissionManager);
        }

        // Initialize protection manager
        if (protectionManager == null) {
            protectionManager = new ProtectionManager(this, playerSecurityManager, permissionManager, alertManager);
            setProtectionManager(protectionManager);
        }

        // Initialize network manager
        if (networkManager == null) {
            networkManager = new NetworkManager(this);
            setNetworkManager(networkManager);
        }

        // Initialize player security manager
        if (playerSecurityManager == null) {
            playerSecurityManager = new PlayerSecurityManager(this);
            setPlayerSecurityManager(playerSecurityManager);
        }

        // Initialize storage manager
        if (storageManager == null) {
            storageManager = new StorageManager(this);
            setStorageManager(storageManager);
        }

        // Initialize performance manager
        if (performanceManager == null) {
            performanceManager = new PerformanceManager(this);
            setPerformanceManager(performanceManager);
        }

        getLogger().info("StarksSecurityCore initialized with all managers.");
    }

    /**
     * Register built-in detection checks.
     * Called during core initialization to populate the check registry.
     */
    private void registerBuiltInChecks() {
        // Movement checks
        checkRegistry.registerCheckClass(MovementCheck.class);
        checkRegistry.registerCheckClass(CombatCheck.class);
        checkRegistry.registerCheckClass(PacketCheck.class);
        checkRegistry.registerCheckClass(ExploitCheck.class);
        checkRegistry.registerCheckClass(BotCheck.class);
        checkRegistry.registerCheckClass(ChatCheck.class);
        checkRegistry.registerCheckClass(ServersCheck.class);
        checkRegistry.registerCheckClass(WarningCheck.class);

        getLogger().info("§7Built-in checks registered: " + checkRegistry.getCheckCount() + " total");
    }

    // Getters and setters for all managers

    public CheckRegistry getCheckRegistry() {
        return checkRegistry;
    }

    public void setCheckRegistry(CheckRegistry checkRegistry) {
        this.checkRegistry = checkRegistry;
    }

    public DetectionManager getDetectionManager() {
        return detectionManager;
    }

    public void setDetectionManager(DetectionManager detectionManager) {
        this.detectionManager = detectionManager;
    }

    public AlertManager getAlertManager() {
        return alertManager;
    }

    public void setAlertManager(AlertManager alertManager) {
        this.alertManager = alertManager;
    }

    public PermissionManager getPermissionManager() {
        return permissionManager;
    }

    public void setPermissionManager(PermissionManager permissionManager) {
        this.permissionManager = permissionManager;
    }

    public ProtectionManager getProtectionManager() {
        return protectionManager;
    }

    public void setProtectionManager(ProtectionManager protectionManager) {
        this.protectionManager = protectionManager;
    }

    public NetworkManager getNetworkManager() {
        return networkManager;
    }

    public void setNetworkManager(NetworkManager networkManager) {
        this.networkManager = networkManager;
    }

    public PlayerSecurityManager getPlayerSecurityManager() {
        return playerSecurityManager;
    }

    public void setPlayerSecurityManager(PlayerSecurityManager playerSecurityManager) {
        this.playerSecurityManager = playerSecurityManager;
    }

    public StorageManager getStorageManager() {
        return storageManager;
    }

    public void setStorageManager(StorageManager storageManager) {
        this.storageManager = storageManager;
    }

    public PerformanceManager getPerformanceManager() {
        return performanceManager;
    }

    public void setPerformanceManager(PerformanceManager performanceManager) {
        this.performanceManager = performanceManager;
    }

    /**
     * Initialize configurations for all checks.
     * Sets up default configurations for all registered checks if not already configured.
     */
    public void initConfiguration() {
        if (checkRegistry == null) {
            return;
        }

        // Initialize default configurations for all checks
        String[] checkIds = checkRegistry.getCheckIds();
        for (String checkId : checkIds) {
            // Check if configuration exists, if not create default
            CheckConfiguration config = checkRegistry.getConfiguration(checkId);
            if (config == null) {
                // Create default configuration
                config = new CheckConfiguration(checkId, "Default Configuration", checkId);
                checkRegistry.registerConfiguration(checkId, config);
                getLogger().info("§7Default configuration created for check: " + checkId);
            }
        }

        getLogger().info("§7Configurations initialized for " + checkRegistry.getCheckCount() + " checks.");
    }

    /**
     * Reload all configurations from YAML files.
     * Reloads check configurations, alert settings, permissions, and storage data.
     */
    public void reloadConfigurations() {
        if (checkRegistry == null) {
            return;
        }

        // Reload check configurations
        checkRegistry.reloadChecks();

        // Reload alert manager configuration
        if (alertManager != null) {
            alertManager.reloadConfig();
        }

        // Reload permissions
        if (permissionManager != null) {
            permissionManager.reloadPermissions();
        }

        // Reload storage data
        if (storageManager != null) {
            storageManager.reload();
        }

        getLogger().info("§7StarksSecurity configurations reloaded.");
    }

    /**
     * Get a detection check by ID.
     *
     * @param checkId the check ID to look up
     * @return the DetectionCheck, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        if (checkRegistry == null) {
            return null;
        }
        return checkRegistry.getCheck(checkId);
    }

    /**
     * Get all registered detection checks.
     *
     * @return list of all DetectionCheck instances
     */
    public List<DetectionCheck> getAllChecks() {
        if (checkRegistry == null) {
            return new java.util.ArrayList<>();
        }
        return checkRegistry.getAllChecks();
    }

    /**
     * Get all check IDs.
     *
     * @return list of check IDs
     */
    public List<String> getCheckIds() {
        if (checkRegistry == null) {
            return new java.util.ArrayList<>();
        }
        return checkRegistry.getCheckIds();
    }

    /**
     * Get the count of all registered checks.
     *
     * @return total check count
     */
    public int getCheckCount() {
        if (checkRegistry == null) {
            return 0;
        }
        return checkRegistry.getCheckCount();
    }

    /**
     * Get the count of enabled checks.
     *
     * @return enabled check count
     */
    public int getEnabledCheckCount() {
        if (checkRegistry == null) {
            return 0;
        }
        return checkRegistry.getEnabledCheckCount();
    }

    /**
     * Record a detection violation in memory and storage.
     *
     * @param result the DetectionResult to record
     */
    public void recordViolation(DetectionResult result) {
        if (result == null || result.getOriginatingCheck() == null) {
            return;
        }

        String key = result.getOriginatingCheck().getCheckId() + ":" + result.getPlayerUniqueId();
        recentViolations.put(key, result);

        // Keep only recent violations (limit map size)
        if (recentViolations.size() > 10000) {
            // Remove oldest entries
            int removeCount = recentViolations.size() - 5000;
            int removed = 0;
            for (Map.Entry<String, DetectionResult> entry : recentViolations.entrySet()) {
                if (removed >= removeCount) break;
                recentViolations.remove(entry.getKey());
                removed++;
            }
        }

        // Also record in storage
        if (storageManager != null) {
            storageManager.recordViolation(
                    result.getPlayerName(),
                    result.getCheckId(),
                    result.getConfidence(),
                    result.getSeverity()
            );
        }

        // Check if alert should be generated
        checkAndGenerateAlert(result);
    }

    /**
     * Check if an alert should be generated for this violation and generate it if appropriate.
     */
    private void checkAndGenerateAlert(DetectionResult result) {
        if (result == null || alertManager == null) {
            return;
        }

        // Check cooldown - don't flood staff with alerts
        String alertKey = result.getPlayerUniqueId() + ":" + result.getCheckId();
        Long lastSent = lastAlertSent.get(alertKey);
        if (lastSent != null) {
            long cooldown = getCooldownDuration(result.getCheckId());
            if (System.currentTimeMillis() - lastSent < cooldown) {
                return; // Still on cooldown
            }
        }

        // Check permission - ensure staff can receive this type of alert
        if (!alertManager.hasStaffPermission(result.getCheckId())) {
            return;
        }

        // Generate the alert
        alertManager.sendAlert(result);

        // Update last alert sent time
        lastAlertSent.put(alertKey, System.currentTimeMillis());
    }

    /**
     * Get the cooldown duration for alert filtering based on check type.
     *
     * @param checkId the detection check ID
     * @return cooldown duration in milliseconds
     */
    private long getCooldownDuration(String checkId) {
        switch (checkId) {
            case "flight":
            case "speed":
                return 60_000; // 60 seconds
            case "reach":
            case "invalid-movement":
                return 120_000; // 120 seconds
            default:
                return 300_000; // 300 seconds (5 minutes) default
        }
    }

    /**
     * Get the plugin instance.
     *
     * @return the JavaPlugin instance
     */
    public JavaPlugin getPlugin() {
        return plugin;
    }
}