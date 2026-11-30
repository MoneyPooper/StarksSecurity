package com.starkssecurity.registry;

import com.starkssecurity.checks.AbstractDetectionCheck;
import com.starkssecurity.core.detection.DetectionResult;
import com.starkssecurity.detection.DetectionEngine;
import com.starkssecurity.detection.DetectionCheck;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Registry for checking check existence, registration/unregistration.
 * Manages all registered detection checks and provides lookup capabilities.
 */
public class CheckRegistry {

    private final JavaPlugin plugin;
    private final Map<String, DetectionCheck> checkMap;
    private final Map<Class<? extends DetectionCheck>, DetectionCheck> checkClassMap;
    private int activeCheckCount;

    public CheckRegistry() {
        this.plugin = null;
        this.checkMap = new ConcurrentHashMap<>();
        this.checkClassMap = new ConcurrentHashMap<>();
        this.activeCheckCount = 0;
    }

    public CheckRegistry(JavaPlugin plugin) {
        this.plugin = plugin;
        this.checkMap = new ConcurrentHashMap<>();
        this.checkClassMap = new ConcurrentHashMap<>();
        this.activeCheckCount = 0;
    }

    /**
     * Register a detection check with the registry.
     *
     * @param check the check to register
     */
    public void registerCheck(AbstractDetectionCheck check) {
        String checkId = check.getCheckId();
        if (checkId != null && !checkId.isEmpty()) {
            checkMap.put(checkId, check);
            checkClassMap.put(check.getClass(), check);
            activeCheckCount++;
            if (plugin != null) {
                plugin.getLogger().info("[CheckRegistry] Registered check: " + checkId + " (" + check.getClass().getSimpleName() + ")");
            }
        }
    }

    /**
     * Unregister a detection check from the registry.
     *
     * @param check the check to unregister
     */
    public void unregisterCheck(AbstractDetectionCheck check) {
        String checkId = check.getCheckId();
        if (checkId != null && checkMap.containsKey(checkId)) {
            checkMap.remove(checkId);
            checkClassMap.remove(check.getClass());
            activeCheckCount--;
            if (plugin != null) {
                plugin.getLogger().info("[CheckRegistry] Unregistered check: " + checkId);
            }
        }
    }

    /**
     * Unregister all checks.
     */
    public void unregisterAll() {
        checkMap.clear();
        checkClassMap.clear();
        activeCheckCount = 0;
        if (plugin != null) {
            plugin.getLogger().info("[CheckRegistry] All checks unregistered.");
        }
    }

    /**
     * Get a check by its ID.
     *
     * @param checkId the check ID
     * @return the check, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        return checkMap.get(checkId);
    }

    /**
     * Get all registered check IDs.
     *
     * @return list of check IDs
     */
    public List<String> getCheckIds() {
        return new ArrayList<>(checkMap.keySet());
    }

    /**
     * Get the number of active checks.
     *
     * @return active check count
     */
    public int getActiveCheckCount() {
        return activeCheckCount;
    }

    /**
     * Check if a check exists.
     *
     * @param checkId the check ID to check
     * @return true if the check exists
     */
    public boolean checkExists(String checkId) {
        return checkMap.containsKey(checkId);
    }

    /**
     * Get check by class.
     *
     * @param checkClass the check class
     * @param <T>        the check type
     * @return the check, or null if not found
     */
    @SuppressWarnings("unchecked")
    public <T extends DetectionCheck> T getCheckByClass(Class<T> checkClass) {
        return (T) checkClassMap.get(checkClass);
    }

    /**
     * Get all registered checks as a list.
     *
     * @return list of detection checks
     */
    public List<DetectionCheck> getAllChecks() {
        return new ArrayList<>(checkMap.values());
    }

    /**
     * Reload all checks from configuration.
     */
    public void reloadChecks() {
        checkMap.clear();
        checkClassMap.clear();
        activeCheckCount = 0;

        // Re-register all checks
        for (DetectionCheck check : getAllChecksOriginal()) {
            registerCheck((AbstractDetectionCheck) check);
        }

        if (plugin != null) {
            plugin.getLogger().info("[CheckRegistry] Checks reloaded. Active: " + activeCheckCount);
        }
    }

    /**
     * Get original checks (before reload).
     *
     * @return list of original checks
     */
    private List<DetectionCheck> getAllChecksOriginal() {
        // This would typically load from config, for now return current checks
        return new ArrayList<>(checkMap.values());
    }

    /**
     * Get configuration for a specific check.
     *
     * @param checkId the check ID
     * @return the check configuration, or null if not found
     */
    public DetectionCheck getCheckConfiguration(String checkId) {
        return checkMap.get(checkId);
    }
}