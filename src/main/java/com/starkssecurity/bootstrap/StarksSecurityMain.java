package com.starkssecurity.bootstrap;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.detection.CheckRegistry;
import com.starkssecurity.core.player.PlayerSecurityManager;
import com.starkssecurity.core.storage.StorageManager;
import com.starkssecurity.core.alerts.AlertManager;
import com.starkssecurity.core.permissions.PermissionManager;
import com.starkssecurity.core.protection.ProtectionManager;
import com.starkssecurity.core.network.NetworkManager;
import com.starkssecurity.core.performance.PerformanceManager;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * StarksSecurityMain - Main plugin class that extends JavaPlugin.
 * Registers events, sets up commands, initializes all managers, and starts performance monitoring.
 */
public class StarksSecurityMain extends JavaPlugin {

    private StarksSecurityCore core;
    private CheckRegistry checkRegistry;
    private PlayerSecurityManager playerSecurityManager;
    private StorageManager storageManager;
    private AlertManager alertManager;
    private PermissionManager permissionManager;
    private ProtectionManager protectionManager;
    private NetworkManager networkManager;
    private PerformanceManager performanceManager;

    @Override
    public void onEnable() {
        // Plugin startup logic
        getLogger().info("§eStarksSecurity §7v" + getDescription().getVersion() + " §ais enabled.");

        // Initialize the core coordination class
        core = new StarksSecurityCore(this);

        // Initialize all managers in dependency order
        initializeManagers();

        // Register event listeners
        registerEventListeners();

        // Register command executor and completer
        registerCommands();

        // Start performance monitoring
        startPerformanceMonitoring();

        // Load existing data from storage
        loadData();

        getLogger().info("§eStarksSecurity §ahas been enabled with all security systems active.");
    }

    @Override
    public void onDisable() {
        // Plugin shutdown logic
        getLogger().info("§cStarksSecurity §7v" + getDescription().getVersion() + " §abeing disabled.");

        // Save all data before shutdown
        saveData();

        // Cancel all scheduled tasks
        cancelTasks();

        getLogger().info("§cStarksSecurity §7has been disabled.");
    }

    private void initializeManagers() {
        // Initialize check registry first (needed by other managers)
        checkRegistry = new CheckRegistry(this);
        core.setCheckRegistry(checkRegistry);

        // Initialize player security manager
        playerSecurityManager = new PlayerSecurityManager(this);
        core.setPlayerSecurityManager(playerSecurityManager);

        // Initialize storage manager
        storageManager = new StorageManager(this);
        core.setStorageManager(storageManager);
        storageManager.initializeDefaults();

        // Initialize alert manager
        alertManager = new AlertManager(this, playerSecurityManager, checkRegistry, storageManager);
        core.setAlertManager(alertManager);

        // Initialize permission manager
        permissionManager = new PermissionManager(this, storageManager);
        core.setPermissionManager(permissionManager);

        // Initialize protection manager
        protectionManager = new ProtectionManager(this, playerSecurityManager, permissionManager, alertManager);
        core.setProtectionManager(protectionManager);

        // Initialize network manager
        networkManager = new NetworkManager(this);
        core.setNetworkManager(networkManager);

        // Initialize performance manager
        performanceManager = new PerformanceManager(this);
        core.setPerformanceManager(performanceManager);

        getLogger().info("§7All StarksSecurity managers initialized.");
    }

    private void registerEventListeners() {
        // Register PlayerSecurityListener for player movement, combat, chat, and packet events
        getServer().getPluginManager().registerEvents(
                new com.starkssecurity.core.events.PlayerSecurityListener(this), this);

        // Register DetectionListener for detection event processing
        getServer().getPluginManager().registerEvents(
                new com.starkssecurity.core.detection.DetectionListener(this), this);

        getLogger().info("§7Event listeners registered.");
    }

    private void registerCommands() {
        // Register the main /starkssecurity command
        SecurityCommandExecutor commandExecutor = new SecurityCommandExecutor(
                this, permissionManager, checkRegistry,
                detectionManager, alertManager, storageManager, playerSecurityManager);

        getCommand("starkssecurity").setExecutor(commandExecutor);

        // Set up tab completer
        SecurityCommandCompleter commandCompleter = new SecurityCommandCompleter();
        getCommand("starkssecurity").setCompleter(commandCompleter);

        getLogger().info("§7Command /starkssecurity registered with executor and completer.");
    }

    private void startPerformanceMonitoring() {
        // Start the performance monitoring task
        if (performanceManager != null) {
            performanceManager.startMonitoring();
            getLogger().info("§7Performance monitoring started.");
        }
    }

    private void loadData() {
        // Load all data from storage files
        if (storageManager != null) {
            storageManager.load();
            getLogger().info("§7Storage data loaded.");
        }

        // Load permissions
        if (permissionManager != null) {
            permissionManager.loadPermissions();
            getLogger().info("§7Permission data loaded.");
        }
    }

    private void saveData() {
        // Save all data before shutdown
        if (storageManager != null) {
            storageManager.saveAllStorage();
            getLogger().info("§7Storage data saved.");
        }
    }

    private void cancelTasks() {
        // Cancel all scheduled decay tasks and monitoring tasks
        if (performanceManager != null) {
            performanceManager.stopMonitoring();
        }
    }

    // Getters for managers (used by other classes)
    public CheckRegistry getCheckRegistry() {
        return checkRegistry;
    }

    public PlayerSecurityManager getPlayerSecurityManager() {
        return playerSecurityManager;
    }

    public StorageManager getStorageManager() {
        return storageManager;
    }

    public AlertManager getAlertManager() {
        return alertManager;
    }

    public PermissionManager getPermissionManager() {
        return permissionManager;
    }

    public ProtectionManager getProtectionManager() {
        return protectionManager;
    }

    public NetworkManager getNetworkManager() {
        return networkManager;
    }

    public PerformanceManager getPerformanceManager() {
        return performanceManager;
    }

    public StarksSecurityCore getCore() {
        return core;
    }
}