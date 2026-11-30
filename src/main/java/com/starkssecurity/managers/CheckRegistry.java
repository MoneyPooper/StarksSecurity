package com.starkssecurity.managers;

import com.starkssecurity.checks.DetectionCheck;
import java.util.*;

/**
 * CheckRegistry - Registry for checking check existence, registration/unregistration.
 * Provides methods to look up checks by ID, list all registered checks,
 * and manage the check lifecycle.
 */
public class CheckRegistry {

    // Reference to the detection engine for check management
    private final DetectionEngine detectionEngine;

    /**
     * Constructs a new CheckRegistry with the given DetectionEngine.
     *
     * @param detectionEngine the DetectionEngine to register checks with
     */
    public CheckRegistry(DetectionEngine detectionEngine) {
        this.detectionEngine = detectionEngine;
    }

    /**
     * Get a specific check by ID.
     *
     * @param checkId the check ID to look up
     * @return the DetectionCheck, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        return detectionEngine.getCheck(checkId);
    }

    /**
     * Get all registered check IDs.
     *
     * @return set of check IDs
     */
    public java.util.Set<String> getCheckIds() {
        return detectionEngine.getCheckIds();
    }

    /**
     * Get the number of active (registered) checks.
     *
     * @return count of active checks
     */
    public int getActiveCheckCount() {
        return detectionEngine.getCheckIds().size();
    }

    /**
     * Check if a check with the given ID exists in the registry.
     *
     * @param checkId the check ID to check
     * @return true if the check exists, false otherwise
     */
    public boolean checkExists(String checkId) {
        return detectionEngine.getCheck(checkId) != null;
    }

    /**
     * Register a check with the engine.
     *
     * @param check the check to register
     * @return true if registered successfully, false if checkId already exists
     */
    public boolean registerCheck(DetectionCheck check) {
        return detectionEngine.registerCheck(check);
    }

    /**
     * Unregister a check from the engine.
     *
     * @param checkId the check ID to unregister
     * @return true if unregistered successfully, false if not found
     */
    public boolean unregisterCheck(String checkId) {
        return detectionEngine.unregisterCheck(checkId);
    }

    /**
     * Reload all checks from configuration.
     * In a full implementation, this would re-read check configurations from files.
     */
    public void reloadChecks() {
        // In a full implementation, would re-read check configurations
        // and re-register any that were modified or removed
        logger.fine("Reloading checks from registry...");
    }
}