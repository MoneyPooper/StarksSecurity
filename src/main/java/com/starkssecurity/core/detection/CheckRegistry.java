package com.starkssecurity.core.detection;

import com.starkssecurity.core.checks.CheckRegistry;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * CheckRegistry - Manages registration and lookup of all detection checks.
 * Supports modular check loading and configuration.
 */
public class CheckRegistry {

    private final JavaPlugin plugin;
    private final Map<String, DetectionCheck> registeredChecks = new ConcurrentHashMap<>();
    private final Map<String, CheckConfiguration> checkConfigs = new ConcurrentHashMap<>();
    private final List<Class<? extends DetectionCheck>> checkClasses = new ArrayList<>();
    private boolean initialized = false;

    public CheckRegistry(JavaPlugin plugin) {
        this.plugin = plugin;
    }

    /**
     * Register a check class for automatic instantiation
     */
    public void registerCheckClass(Class<? extends DetectionCheck> checkClass) {
        checkClasses.add(checkClass);
        plugin.getLogger().info("§aRegistered check class: §6" + checkClass.getSimpleName());
    }

    /**
     * Initialize all default checks
     */
    public void initializeDefaultChecks() {
        if (initialized) return;

        // Register all built-in checks
        registerBuiltInChecks();

        // Instantiate and register each check
        for (Class<? extends DetectionCheck> checkClass : checkClasses) {
            try {
                DetectionCheck check = checkClass.getDeclaredConstructor()
                        .newInstance();
                registerCheck(check);
            } catch (Exception e) {
                plugin.getLogger().severe(
                        "§cFailed to instantiate check: §6" + checkClass.getSimpleName());
                e.printStackTrace();
            }
        }

        initialized = true;
        plugin.getLogger().info(
                "§aInitialized §6" + registeredChecks.size() + "§a detection checks");
    }

    /**
     * Register a fully constructed check
     */
    public void registerCheck(DetectionCheck check) {
        String checkId = check.getCheckId();
        if (!registeredChecks.containsKey(checkId)) {
            registeredChecks.put(checkId, check);
            checkConfigs.put(checkId, check.getConfiguration());
            plugin.getLogger().info(
                    "§aRegistered check: §6" + checkId + " (§7" + check.getCategory() + "§r)");
        }
    }

    /**
     * Get a registered check by ID
     */
    public DetectionCheck getCheck(String checkId) {
        return registeredChecks.get(checkId);
    }

    /**
     * Get all registered checks
     */
    public Collection<DetectionCheck> getAllChecks() {
        return new ArrayList<>(registeredChecks.values());
    }

    /**
     * Get all check IDs
     */
    public Set<String> getCheckIds() {
        return registeredChecks.keySet();
    }

    /**
     * Get check configuration by ID
     */
    public CheckConfiguration getConfiguration(String checkId) {
        return checkConfigs.get(checkId);
    }

    /**
     * Get violation count for a check
     */
    public int getViolationCount(String checkId) {
        DetectionCheck check = registeredChecks.get(checkId);
        if (check != null) {
            return check.getViolationCount();
        }
        return 0;
    }

    /**
     * Get violation history for a check
     */
    public List<String> getViolationHistory(String checkId) {
        DetectionCheck check = registeredChecks.get(checkId);
        if (check != null) {
            // Would need access to detection manager's violation history
            return Collections.emptyList();
        }
        return Collections.emptyList();
    }

    /**
     * Reload all check configurations
     */
    public void reloadChecks() {
        for (Map.Entry<String, DetectionCheck> entry : registeredChecks.entrySet()) {
            String checkId = entry.getKey();
            DetectionCheck check = entry.getValue();
            CheckConfiguration newConfig = check.reloadConfiguration();
            if (newConfig != null) {
                checkConfigs.put(checkId, newConfig);
            }
        }
        plugin.getLogger().info("§aReloaded §6" + registeredChecks.size() + "§a check configurations");
    }

    /**
     * Get enabled check count
     */
    public int getEnabledCheckCount() {
        return (int) registeredChecks.values().stream()
                .filter(DetectionCheck::isEnabled)
                .count();
    }

    /**
     * Get total check count
     */
    public int getCheckCount() {
        return registeredChecks.size();
    }

    /**
     * Check if a check ID exists
     */
    public boolean checkExists(String checkId) {
        return registeredChecks.containsKey(checkId);
    }

    /**
     * Get all check categories
     */
    public Set<String> getCheckCategories() {
        return registeredChecks.values().stream()
                .map(DetectionCheck::getCategory)
                .collect(Collectors.toSet());
    }

    /**
     * Get checks by category
     */
    public Collection<DetectionCheck> getChecksByCategory(String category) {
        return registeredChecks.values().stream()
                .filter(check -> check.getCategory().equals(category))
                .collect(Collectors.toCollection(ArrayList::new));
    }

    /**
     * Initialize built-in check registrations
     * This will be expanded as checks are created
     */
    private void registerBuiltInChecks() {
        // Base registrations - will be expanded with actual check implementations
        // for now, register the framework checks
        try {
            // Example: registerCheckClass(MovementCheck.class);
            //          registerCheckClass(CombatCheck.class);
            //          etc.
        } catch (Exception e) {
            // Ignore - will be populated as checks are created
        }
    }
}