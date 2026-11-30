package com.starkssecurity.detection;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.detection.DetectionEngine;
import java.util.*;

/**
 * Registry for checking check existence, registration/unregistration.
 * Provides methods to manage the lifecycle of detection checks.
 */
public class CheckRegistry {

    private final DetectionEngine engine;

    public CheckRegistry(DetectionEngine engine) {
        this.engine = engine;
    }

    /**
     * Get a check by its ID from the engine.
     *
     * @param checkId the check ID
     * @return the check, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        if (checkId == null || checkId.isEmpty()) {
            return null;
        }
        return engine.getCheck(checkId);
    }

    /**
     * Get all registered check IDs.
     *
     * @return unmodifiable set of check IDs
     */
    public Set<String> getCheckIds() {
        if (engine == null) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(engine.getCheckIds());
    }

    /**
     * Get the count of active checks.
     *
     * @return number of active checks
     */
    public int getActiveCheckCount() {
        if (engine == null) {
            return 0;
        }
        return engine.getActiveCheckCount();
    }

    /**
     * Check if a check exists.
     *
     * @param checkId the check ID to check
     * @return true if the check exists and is registered
     */
    public boolean checkExists(String checkId) {
        if (checkId == null || checkId.isEmpty()) {
            return false;
        }
        return engine.checkExists(checkId);
    }

    /**
     * Register a check with the engine.
     *
     * @param check the check to register
     */
    public void registerCheck(DetectionCheck check) {
        if (check == null) {
            return;
        }
        engine.registerCheck(check);
    }

    /**
     * Unregister a check from the engine.
     *
     * @param checkId the check ID to unregister
     */
    public void unregisterCheck(String checkId) {
        if (checkId == null || checkId.isEmpty()) {
            return;
        }
        engine.unregisterCheck(checkId);
    }

    /**
     * Reload all checks from configuration.
     * Re-reads check configurations and re-registers them.
     */
    public void reloadChecks() {
        // In a full implementation, this would re-read configuration files
        // and re-register any checks that need to be updated
        if (engine != null) {
            // Placeholder for reload logic
        }
    }

    /**
     * Get the detection engine.
     *
     * @return the detection engine
     */
    public DetectionEngine getEngine() {
        return engine;
    }
}