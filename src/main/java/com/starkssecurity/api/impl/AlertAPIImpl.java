package com.starkssecurity.api.impl;

import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.core.alerts.AlertContext;
import com.starkssecurity.core.alerts.AlertManager;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AlertAPIImpl - Implementation of AlertAPI that delegates to AlertManager.
 */
public class AlertAPIImpl implements AlertAPI {

    private final AlertManager alertManager;
    private final com.starkssecurity.core.player.PlayerAPI playerAPI;

    public AlertAPIImpl(AlertManager alertManager, com.starkssecurity.core.player.PlayerAPI playerAPI) {
        this.alertManager = alertManager;
        this.playerAPI = playerAPI;
    }

    @Override
    public boolean sendAlert(String playerName, String uniqueId, String checkId,
                             String category, double confidence, double severity,
                             Map<String, Object> evidence, Map<String, Object> metadata) {
        if (alertManager == null) {
            return false;
        }
        // Create AlertContext and send alert
        AlertContext context = new AlertContext(playerName, uniqueId, checkId, category, confidence, severity);
        if (evidence != null) {
            context.addMetadata("evidence", evidence);
        }
        if (metadata != null) {
            context.addMetadata("metadata", metadata);
        }
        return alertManager.sendAlert(context);
    }

    @Override
    public AlertContext getAlertContext(String playerUniqueId, String checkId) {
        if (alertManager == null) {
            return null;
        }
        // AlertManager stores as ConcurrentHashMap<String, List<AlertContext>>
        // We need to look up the key
        String key = playerUniqueId + ":" + checkId;
        @SuppressWarnings("unchecked")
        List<AlertContext> alerts = (List<AlertContext>) alertManager.getAlertHistory().get(key);
        if (alerts != null && !alerts.isEmpty()) {
            return alerts.get(alerts.size() - 1); // Return most recent
        }
        return null;
    }

    @Override
    public List<AlertContext> getPlayerAlerts(String playerUniqueId) {
        if (alertManager == null) {
            return java.util.Collections.emptyList();
        }
        // Return all alerts for this player
        // This is a simplified implementation
        java.util.List<AlertContext> result = java.util.Collections.emptyList();
        for (java.util.Map.Entry<String, java.util.List<AlertContext>> entry :
                alertManager.getAlertHistory().entrySet()) {
            if (entry.getKey().startsWith(playerUniqueId + ":")) {
                result.addAll(entry.getValue());
            }
        }
        return result;
    }

    @Override
    public boolean isOnCooldown(String playerUniqueId, String checkId) {
        if (alertManager == null) {
            return true; // Safe default - assume on cooldown
        }
        String key = playerUniqueId + ":" + checkId;
        Long lastSent = alertManager.getLastAlertSent().get(key);
        if (lastSent == null) {
            return false;
        }
        long cooldown = alertManager.getCooldownDuration(checkId);
        return System.currentTimeMillis() - lastSent < cooldown;
    }

    @Override
    public long getRemainingCooldown(String playerUniqueId, String checkId) {
        if (alertManager == null) {
            return 0;
        }
        String key = playerUniqueId + ":" + checkId;
        Long lastSent = alertManager.getLastAlertSent().get(key);
        if (lastSent == null) {
            return 0;
        }
        long cooldown = alertManager.getCooldownDuration(checkId);
        long elapsed = System.currentTimeMillis() - lastSent;
        if (elapsed >= cooldown) {
            return 0;
        }
        return cooldown - elapsed;
    }

    @Override
    public long getTotalAlertsSent() {
        if (alertManager == null) {
            return 0;
        }
        // Count from lastAlertSent map
        return alertManager.getLastAlertSent().size();
    }

    @Override
    public long getAlertsForCheck(String checkId) {
        if (alertManager == null) {
            return 0;
        }
        long count = 0;
        for (java.util.Map.Entry<String, java.util.List<AlertContext>> entry :
                alertManager.getAlertHistory().entrySet()) {
            if (entry.getKey().endsWith(":" + checkId)) {
                count += entry.getValue().size();
            }
        }
        return count;
    }

    @Override
    public void reloadConfig() {
        if (alertManager != null) {
            alertManager.reloadConfig();
        }
    }

    @Override
    public boolean hasStaffPermission(String checkId) {
        if (alertManager == null) {
            return false;
        }
        return alertManager.hasStaffPermission(checkId);
    }
}