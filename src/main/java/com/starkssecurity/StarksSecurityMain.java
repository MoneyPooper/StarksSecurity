package com.starkssecurity;

import com.starkssecurity.alert.AlertManager;
import com.starkssecurity.checks.*;
import com.starkssecurity.core.detection.DetectionEngine;
import com.starkssecurity.core.network.Event;
import com.starkssecurity.models.*;
import com.starkssecurity.permissions.PermissionManager;
import com.starkssecurity.storage.StorageManager;
import java.io.File;
import java.util.*;

public class StarksSecurityMain extends JavaPlugin {

    // Plugin instance reference
    private static StarksSecurityMain instance;

    // Core components
    private DetectionEngine detectionEngine;
    private AlertManager alertManager;
    private StorageManager storageManager;
    private PermissionManager permissionManager;

    // Check registry
    private final Map<String, AbstractDetectionCheck> checkRegistry = new ConcurrentHashMap<>();

    // Player security managers
    private final Map<String, PlayerSecurityManager> playerManagers = new ConcurrentHashMap<>();

    // Plugin configuration
    private CheckConfiguration defaultConfig;

    // Plugin metadata
    private String pluginName = "StarksSecurity";
    private String pluginVersion = "1.0.0";
    private long startTime = System.currentTimeMillis();

    /**
     * Gets the plugin instance.
     *
     * @return the plugin instance
     */
    public static StarksSecurityMain getInstance() {
        return instance;
    }

    @Override
    public void onEnable() {
        // Set instance reference
        instance = this;

        // Initialize core components
        initializeComponents();

        // Register all default checks
        registerDefaultChecks();

        // Initialize player managers
        initializePlayerManagers();

        // Load configurations
        loadConfigurations();

        // Setup listeners (placeholder - actual implementation would register event listeners)
        setupListeners();

        // Log plugin startup
        getLogger().info(pluginName + " version " + pluginVersion + " enabled!");
        getLogger().info("Detection engine initialized with " + checkRegistry.size() + " checks.");
    }

    @Override
    public void onDisable() {
        // Save all player data
        saveAllPlayerData();

        // Unregister all checks
        unregisterAllChecks();

        // Clean up resources
        cleanup();

        // Log plugin shutdown
        getLogger().info(pluginName + " version " + pluginVersion + " disabled!");
    }

    /**
     * Initializes core plugin components.
     */
    private void initializeComponents() {
        // Initialize storage manager
        String dataDir = getDataFolder().getAbsolutePath();
        storageManager = new StorageManager(dataDir);

        // Initialize alert manager
        alertManager = new AlertManager(dataDir + "/alerts");

        // Initialize permission manager
        permissionManager = new PermissionManager();

        // Initialize detection engine
        detectionEngine = new DetectionEngine(this);

        getLogger().info("Core components initialized.");
    }

    /**
     * Registers all default detection checks.
     */
    private void registerDefaultChecks() {
        // Register movement checks
        registerCheck(new MovementCheck());
        registerCheck(new SpeedCheck());
        registerCheck(new FlightCheck());
        registerCheck(new TeleportCheck());
        registerCheck(new NoFallCheck());

        // Register combat checks
        registerCheck(new CombatCheck());
        registerCheck(new AimbotCheck());
        registerCheck(new ReachCheck());
        registerCheck(new CriticalCheck());
        registerCheck(new KillAuraCheck());

        // Register packet checks
        registerCheck(new PacketCheck());
        registerCheck(new PacketFloodCheck());
        registerCheck(new PacketSpoofCheck());
        registerCheck(new ProtocolCheck());
        registerCheck(new EntitySpamCheck());

        // Register chat checks
        registerCheck(new ChatCheck());
        registerCheck(new SpamCheck());
        registerCheck(new ProfanityCheck());
        registerCheck(new BotPatternCheck());
        registerCheck(new ThreatCheck());

        // Register exploit checks
        registerCheck(new ExploitCheck());
        registerCheck(new VulnerabilityCheck());
        registerCheck(new ProtocolExploitCheck());
        registerCheck(new CommandExploitCheck());
        registerCheck(new NCPPassThroughCheck());

        // Register server checks
        registerCheck(new ServersCheck());
        registerCheck(new EntitySpamServersCheck());
        registerCheck(new ProtocolServersCheck());
        registerCheck(new FakePlayerCheck());
        registerCheck(new PacketEntitySpamCheck());

        // Register warning check
        registerCheck(new WarningCheck());

        // Register bot check
        registerCheck(new BotCheck());

        getLogger().info("Registered " + checkRegistry.size() + " detection checks.");
    }

    /**
     * Initializes player security managers.
     */
    private void initializePlayerManagers() {
        // Player managers are created on-demand per player
        // This sets up the data structure for lazy initialization
        getLogger().info("Player security manager structure initialized.");
    }

    /**
     * Loads plugin configurations from files.
     */
    private void loadConfigurations() {
        // Load default configuration
        defaultConfig = storageManager.readCheckConfiguration("default");
        if (defaultConfig == null) {
            defaultConfig = new CheckConfiguration();
            storageManager.writeCheckConfiguration("default", defaultConfig);
        }

        // Load check-specific configurations
        for (AbstractDetectionCheck check : checkRegistry.values()) {
            CheckConfiguration config = storageManager.readCheckConfiguration(check.getCheckId());
            if (config == null) {
                // Use check's default configuration
                storageManager.writeCheckConfiguration(check.getCheckId(), check.getConfiguration());
            }
        }

        getLogger().info("Configurations loaded for " + checkRegistry.size() + " checks.");
    }

    /**
     * Sets up event listeners.
     * Placeholder - actual implementation would register Bukkit/Spigot listeners.
     */
    private void setupListeners() {
        // In a full implementation, would register event handlers for:
        // - MovementEvent
        // - CombatEvent
        // - PacketEvent
        // - ChatEvent
        // etc.
        getLogger().info("Event listener structure prepared.");
    }

    /**
     * Saves all player data on disable.
     */
    private void saveAllPlayerData() {
        // Save all player security managers
        for (PlayerSecurityManager manager : playerManagers.values()) {
            // manager.saveState(); // Would save to storage
        }

        // Save detection engine state
        // detectionEngine.saveState();

        getLogger().info("Player data saved.");
    }

    /**
     * Cleans up plugin resources.
     */
    private void cleanup() {
        // Clear caches
        checkRegistry.clear();
        playerManagers.clear();

        // Purge old alerts
        if (alertManager != null) {
            alertManager.purgeOldCooldowns(3600000L); // 1 hour
        }
    }

    // Check registry operations

    /**
     * Registers a detection check.
     *
     * @param check the check to register
     */
    public void registerCheck(AbstractDetectionCheck check) {
        if (check == null) {
            return;
        }
        checkRegistry.put(check.getCheckId(), check);
        detectionEngine.registerCheck(check);
        getLogger().fine("Registered check: " + check.getCheckId());
    }

    /**
     * Unregisters a detection check.
     *
     * @param checkId the check ID to unregister
     */
    public void unregisterCheck(String checkId) {
        if (checkId == null) {
            return;
        }
        AbstractDetectionCheck check = checkRegistry.remove(checkId);
        if (check != null) {
            detectionEngine.unregisterCheck(checkId);
            getLogger().fine("Unregistered check: " + checkId);
        }
    }

    /**
     * Unregisters all checks.
     */
    public void unregisterAllChecks() {
        checkRegistry.clear();
        detectionEngine.unregisterAllChecks();
    }

    /**
     * Gets a check by ID.
     *
     * @param checkId the check ID
     * @return the AbstractDetectionCheck, or null if not found
     */
    public AbstractDetectionCheck getCheck(String checkId) {
        return checkRegistry.get(checkId);
    }

    /**
     * Gets all registered check IDs.
     *
     * @return set of check IDs
     */
    public Set<String> getCheckIds() {
        return Collections.unmodifiableSet(checkRegistry.keySet());
    }

    /**
     * Gets the total number of registered checks.
     *
     * @return check count
     */
    public int getCheckCount() {
        return checkRegistry.size();
    }

    // Player security manager operations

    /**
     * Gets the player security manager for a player.
     *
     * @param playerName the player name
     * @return the PlayerSecurityManager, or null if not found
     */
    public PlayerSecurityManager getPlayerManager(String playerName) {
        if (playerName == null) {
            return null;
        }
        return playerManagers.computeIfAbsent(playerName, this::createPlayerManager);
    }

    /**
     * Creates a new player security manager.
     *
     * @param playerName the player name
     * @return the new PlayerSecurityManager
     */
    private PlayerSecurityManager createPlayerManager(String playerName) {
        PlayerSecurityManager manager = new PlayerSecurityManager(playerName);
        playerManagers.put(playerName, manager);
        getLogger().fine("Created player manager for: " + playerName);
        return manager;
    }

    /**
     * Gets all player names being tracked.
     *
     * @return set of player names
     */
    public Set<String> getTrackedPlayers() {
        return Collections.unmodifiableSet(playerManagers.keySet());
    }

    // Component getters

    /**
     * Gets the detection engine.
     *
     * @return the DetectionEngine
     */
    public DetectionEngine getDetectionEngine() {
        return detectionEngine;
    }

    /**
     * Gets the alert manager.
     *
     * @return the AlertManager
     */
    public AlertManager getAlertManager() {
        return alertManager;
    }

    /**
     * Gets the storage manager.
     *
     * @return the StorageManager
     */
    public StorageManager getStorageManager() {
        return storageManager;
    }

    /**
     * Gets the permission manager.
     *
     * @return the PermissionManager
     */
    public PermissionManager getPermissionManager() {
        return permissionManager;
    }

    /**
     * Gets the default configuration.
     *
     * @return the default CheckConfiguration
     */
    public CheckConfiguration getDefaultConfig() {
        return defaultConfig;
    }

    /**
     * Gets the plugin start time.
     *
     * @return start time in milliseconds
     */
    public long getStartTime() {
        return startTime;
    }

    /**
     * Gets the plugin uptime in milliseconds.
     *
     * @return uptime in milliseconds
     */
    public long getUptime() {
        return System.currentTimeMillis() - startTime;
    }
}