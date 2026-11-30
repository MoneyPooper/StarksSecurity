package com.starkssecurity;

import com.starkssecurity.checks.DetectionCheck;
import java.util.ConcurrentHashMap;
import java.util.HashSet;
import java.util.Set;

/**
 * CheckRegistry - Registry for checking check existence, registration/unregistration.
 * Provides thread-safe check management using ConcurrentHashMap.
 */
public class CheckRegistry {

    // Thread-safe map of registered checks: checkId -> DetectionCheck
    private final ConcurrentHashMap<String, DetectionCheck> checkMap;

    // Set of active check IDs for quick counting
    private final Set<String> activeChecks;

    /**
     * Constructs a new CheckRegistry with empty check maps.
     */
    public CheckRegistry() {
        this.checkMap = new ConcurrentHashMap<>();
        this.activeChecks = ConcurrentHashMap.newKeySet();
    }

    /**
     * Registers a check with the registry.
     *
     * @param check the DetectionCheck to register
     * @return the registered check
     */
    public DetectionCheck registerAndGetCheck(DetectionCheck check) {
        String checkId = check.getCheckId();
        checkMap.put(checkId, check);
        activeChecks.add(checkId);
        return check;
    }

    /**
     * Unregisters a check from the registry.
     *
     * @param checkId the check ID to unregister
     */
    public void unregisterCheck(String checkId) {
        checkMap.remove(checkId);
        activeChecks.remove(checkId);
    }

    /**
     * Retrieves a check by its ID.
     *
     * @param checkId the check ID to look up
     * @return the DetectionCheck, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        return checkMap.get(checkId);
    }

    /**
     * Retrieves all registered check IDs.
     *
     * @return set of check IDs
     */
    public Set<String> getCheckIds() {
        return java.util.Collections.unmodifiableSet(activeChecks);
    }

    /**
     * Retrieves the number of active (registered) checks.
     *
     * @return active check count
     */
    public int getActiveCheckCount() {
        return activeChecks.size();
    }

    /**
     * Checks if a check with the given ID exists in the registry.
     *
     * @param checkId the check ID to check
     * @return true if the check exists, false otherwise
     */
    public boolean checkExists(String checkId) {
        return checkMap.containsKey(checkId);
    }
}