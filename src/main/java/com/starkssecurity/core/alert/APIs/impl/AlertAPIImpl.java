package com.starkssecurity.core.alert.APIs.impl;

import com.starkssecurity.core.alert.APIs.AlertAPI;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;

/**
 * AlertAPIImpl - Implementation delegating to AlertManager
 * with sendAlert(), getAlertContext(), getPlayerAlerts(), isOnCooldown(),
 * getRemainingCooldown(), getTotalAlertsSent(), getAlertsForCheck(), reloadConfig(), hasStaffPermission()
 */
public class AlertAPIImpl implements AlertAPI {

    private final com.starkssecurity.core.alert.AlertManager alertManager;

    public AlertAPIImpl(com.starkssecurity.core.alert.AlertManager alertManager) {
        this.alertManager = alertManager;
    }

    @Override
    public void sendAlert(DetectionResult result, Player player) {
        if (alertManager != null) {
            alertManager.sendAlert(result, player);
        }
    }

    @Override
    public AlertContext getAlertContext(String playerUniqueId, String checkId) {
        if (alertManager != null) {
            return alertManager.getAlertContext(playerUniqueId, checkId);
        }
        return null;
    }

    @Override
    public java.util.List<AlertContext> getPlayerAlerts(String playerUniqueId) {
        if (alertManager != null) {
            return alertManager.getPlayerAlerts(playerUniqueId);
        }
        return new java.util.ArrayList<>();
    }

    @Override
    public boolean isOnCooldown(String playerUniqueId, String checkId) {
        if (alertManager != null) {
            return alertManager.isOnCooldown(playerUniqueId, checkId);
        }
        return false;
    }

    @Override
    public long getRemainingCooldown(String playerUniqueId, String checkId) {
        if (alertManager != null) {
            return alertManager.getRemainingCooldown(playerUniqueId, checkId);
        }
        return 0;
    }

    @Override
    public int getTotalAlertsSent() {
        if (alertManager != null) {
            return alertManager.getTotalAlertsSent();
        }
        return 0;
    }

    @Override
    public java.util.List<AlertContext> getAlertsForCheck(String checkId) {
        if (alertManager != null) {
            return alertManager.getAlertsForCheck(checkId);
        }
        return new java.util.ArrayList<>();
    }

    @Override
    public void reloadConfig() {
        if (alertManager != null) {
            alertManager.reloadConfig();
        }
    }

    @Override
    public boolean hasStaffPermission(Player player) {
        if (alertManager != null) {
            return alertManager.hasStaffPermission(player);
        }
        return false;
    }
}