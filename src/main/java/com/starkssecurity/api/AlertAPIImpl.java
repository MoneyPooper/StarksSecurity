package com.starkssecurity.api.impl;

import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.models.AlertContext;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.storage.StorageManager;
import java.util.*;

/**
 * Implementation of the AlertAPI interface.
 * Provides concrete alert generation, retrieval, and management operations.
 */
public class AlertAPIImpl implements AlertAPI {

    private final StorageManager storageManager;

    /**
     * Constructs an AlertAPIImpl with a storage manager.
     *
     * @param storageManager the storage manager for persistent storage
     */
    public AlertAPIImpl(StorageManager storageManager) {
        this.storageManager = storageManager != null ? storageManager : new StorageManager("storage");
    }

    @Override
    public AlertContext generateAlert(String checkId, float confidence, PunishmentSeverity severity,
            String playerName) {
        if (checkId == null || playerName == null) {
            return null;
        }

        // Build AlertContext from the parameters
        AlertContext context = new AlertContext();
        context.setCheckId(checkId);
        context.setPlayerName(playerName);
        context.setConfidence(confidence);
        context.setSeverity(severity != null ? severity : PunishmentSeverity.LOW);

        // Determine action based on severity
        if (confidence >= 0.9f) {
            context.setAction(PunishmentAction.BAN);
        } else if (confidence >= 0.7f) {
            context.setAction(PunishmentAction.KICK);
        } else if (confidence >= 0.5f) {
            context.setAction(PunishmentAction.WARNING);
        } else {
            context.setAction(PunishmentAction.NONE);
        }

        // Set description based on check and confidence
        context.setDescription("Alert triggered for check: " + checkId +
                " with confidence: " + String.format("%.2f", confidence));

        // Store the alert
        persistAlert(context);

        return context;
    }

    @Override
    public List<AlertContext> getAlertHistory(String playerName) {
        if (playerName == null) {
            return new ArrayList<>();
        }

        // Load alert history from storage
        // In a full implementation, would use storageManager to load alerts
        // For now, return empty list as placeholder
        return new ArrayList<>();
    }

    @Override
    public Map<String, Object> getAlertStatistics() {
        // Return statistics from storage manager
        if (storageManager != null) {
            return storageManager.getAlertStatistics();
        }
        return new HashMap<>();
    }

    @Override
    public void clearAlerts(String playerName) {
        if (playerName == null) {
            return;
        }
        // Clear alerts for specific player from storage
        // placeholder - actual implementation would remove player alerts
    }

    @Override
    public long getTotalAlerts() {
        // Return total alert count from storage
        // placeholder - actual implementation would count alerts
        return 0;
    }

    /**
     * Persists an alert to storage.
     *
     * @param context the alert context to persist
     */
    private void persistAlert(AlertContext context) {
        if (context == null) {
            return;
        }

        try {
            // Create alert storage directory
            String alertDir = storageManager.getClass().getResource("/").getPath()
                    + "alerts/";

            // Ensure directory exists
            new File(alertDir).mkdirs();

            // Write alert to file (placeholder - actual implementation would use JSON serialization)
            // String alertJson = context.toJson();
            // Path alertPath = Paths.get(alertDir, context.getCheckId() + "_" + context.getPlayerName() + ".json");
            // Files.write(alertPath, alertJson.getBytes(StandardCharsets.UTF_8));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}