package com.starkssecurity.api;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.detection.DetectionEngine;
import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import java.util.*;

/**
 * Implementation of DetectionCheckAPI delegating to DetectionCheck with full getter delegation
 * and clone() defensive copy.
 * Provides API methods for check management and evaluation.
 */
public class DetectionCheckAPIImpl implements DetectionCheckAPI {

    private final DetectionCheck check;
    private final StorageManager storageManager;
    private final PermissionManager permissionManager;

    /**
     * Constructs a DetectionCheckAPIImpl with the given check.
     *
     * @param check          the detection check
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public DetectionCheckAPIImpl(DetectionCheck check, StorageManager storageManager,
                                  PermissionManager permissionManager) {
        this.check = check;
        this.storageManager = storageManager;
        this.permissionManager = permissionManager;
    }

    @Override
    public String getCheckId() {
        return check.getCheckId();
    }

    @Override
    public String getCategory() {
        return check.getCategory();
    }

    @Override
    public boolean isEnabled() {
        return check.isEnabled();
    }

    @Override
    public void setEnabled(boolean enabled) {
        check.setEnabled(enabled);
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        if (event == null || playerUniqueId == null || playerUniqueId.isEmpty()) {
            return new DetectionResult(false, 0.0f, 0.0f, check.getCheckId(), check.getCategory(),
                    "Invalid event or player ID", new HashMap<>());
        }
        return check.evaluate(event, playerUniqueId);
    }

    @Override
    public void addConfidence(String playerUniqueId, float confidence) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return;
        }
        check.addConfidence(playerUniqueId, confidence);
    }

    @Override
    public float getAverageConfidence(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0.0f;
        }
        return check.getAverageConfidence(playerUniqueId);
    }

    @Override
    public int getViolationCount(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return check.getViolationCount(playerUniqueId);
    }

    @Override
    public long getLastViolationTime(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return check.getLastViolationTime(playerUniqueId);
    }

    @Override
    public long getLastExecutionTime(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return check.getLastExecutionTime(playerUniqueId);
    }

    @Override
    public int getExecutionCount(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return check.getExecutionCount(playerUniqueId);
    }

    @Override
    public DetectionCheck clone() {
        return check.clone();
    }

    @Override
    public DetectionCheck cloneDefensiveCopy() {
        return check.cloneDefensiveCopy();
    }

    @Override
    public boolean appliesTo(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return false;
        }
        return check.appliesTo(playerUniqueId);
    }

    @Override
    public String toString() {
        return check.toString();
    }

    @Override
    public void registerWithEngine(DetectionEngine engine) {
        if (engine != null && check != null) {
            engine.registerCheck(check);
        }
    }

    @Override
    public void unregisterFromEngine() {
        if (check != null) {
            check.setEnabled(false);
        }
    }

    @Override
    public CheckConfiguration getConfiguration() {
        return check.getConfiguration();
    }
}