package com.starkssecurity.api.impl;

import com.starkssecurity.api.PlayerAPI;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.SecurityStatusSummary;
import com.starksstorage.storage.StorageManager;
import java.util.*;

/**
 * Implementation of the PlayerAPI interface.
 * Provides concrete player state retrieval, security status, and management operations.
 */
public class PlayerAPIImpl implements PlayerAPI {

    private final StorageManager storageManager;
    private final Map<String, SecurityStatusSummary> playerStatusCache = new HashMap<>();
    private final Map<String, List<DetectionResult>> violationHistoryCache = new HashMap<>();

    /**
     * Constructs a PlayerAPIImpl with a storage manager.
     *
     * @param storageManager the storage manager for persistent storage
     */
    public PlayerAPIImpl(StorageManager storageManager) {
        this.storageManager = storageManager != null ? storageManager : new StorageManager("storage");
    }

    @Override
    public SecurityStatusSummary getSecurityStatus(String playerName) {
        if (playerName == null) {
            return null;
        }

        // Check cache first
        SecurityStatusSummary cached = playerStatusCache.get(playerName);
        if (cached != null) {
            return cached;
        }

        // Create SecurityStatusSummary from storage
        // In a full implementation, would load from storageManager
        SecurityStatusSummary summary = new SecurityStatusSummary();
        summary.setPlayerName(playerName);
        summary.setStatus(SecurityStatusSummary.Status.HEALTHY);
        summary.setTotalViolations(0);
        summary.setTotalChecks(0);
        summary.setInvestigationTriggers(0);

        // Cache the result
        playerStatusCache.put(playerName, summary);

        return summary;
    }

    @Override
    public List<DetectionResult> getViolationHistory(String playerName) {
        if (playerName == null) {
            return new ArrayList<>();
        }

        // Check cache first
        List<DetectionResult> cached = violationHistoryCache.get(playerName);
        if (cached != null) {
            return new ArrayList<>(cached);
        }

        // In a full implementation, would load from storageManager
        // For now, return empty list as placeholder
        List<DetectionResult> history = new ArrayList<>();
        violationHistoryCache.put(playerName, history);

        return history;
    }

    @Override
    public boolean isUnderInvestigation(String playerName) {
        if (playerName == null) {
            return false;
        }

        SecurityStatusSummary status = getSecurityStatus(playerName);
        return status != null && status.isUnderInvestigation();
    }

    @Override
    public int getTotalViolations(String playerName) {
        if (playerName == null) {
            return 0;
        }

        SecurityStatusSummary status = getSecurityStatus(playerName);
        return status != null ? status.getTotalViolations() : 0;
    }

    @Override
    public List<DetectionResult> getDetectionHistory(String checkId, String playerName) {
        if (checkId == null || playerName == null) {
            return new ArrayList<>();
        }

        // In a full implementation, would load specific check history from storage
        return new ArrayList<>();
    }

    @Override
    public boolean hasActiveViolations(String playerName) {
        if (playerName == null) {
            return false;
        }

        List<DetectionResult> history = getViolationHistory(playerName);
        return history != null && !history.isEmpty();
    }

    @Override
    public DetectionResult getMostRecentViolation(String playerName) {
        if (playerName == null) {
            return null;
        }

        List<DetectionResult> history = getViolationHistory(playerName);
        if (history == null || history.isEmpty()) {
            return null;
        }

        // Return the most recent violation (last in the list, assuming chronological order)
        int lastIndex = history.size() - 1;
        return history.get(lastIndex);
    }
}