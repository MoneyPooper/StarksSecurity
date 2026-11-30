package com.starkssecurity.core.alert;

import com.starkssecurity.core.detection.results.DetectionResult;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Implementation of AlertAPI delegating to AlertManager with all API methods.
 */
public class AlertAPIImpl implements AlertAPI {

    private final AlertManager alertManager;

    /**
     * Constructs an AlertAPIImpl for the given AlertManager.
     *
     * @param alertManager the AlertManager to delegate to
     */
    public AlertAPIImpl(AlertManager alertManager) {
        this.alertManager = alertManager;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void sendAlert(String playerName, String checkId, double confidence) {
        // Create a simple DetectionResult for the alert
        DetectionResult result = new DetectionResult();
        result.setViolation(true);
        result.setCheckId(checkId);
        result.setConfidence(confidence);
        result.setCategory("general");
        result.setDescription("Alert from API");
        result.setEvidence("API alert");
        result.setMetadata(new HashMap<>());

        // Delegate to AlertManager
        alertManager.sendAlert(result, null);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public AlertContext getAlertContext(String playerUniqueId, String checkId) {
        return alertManager.getAlertContext(playerUniqueId, checkId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public java.util.List<AlertContext> getPlayerAlerts(String playerUniqueId) {
        return alertManager.getPlayerAlerts(playerUniqueId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean isOnCooldown(String playerUniqueId, String checkId) {
        return alertManager.isOnCooldown(playerUniqueId, checkId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long getRemainingCooldown(String playerUniqueId, String checkId) {
        return alertManager.getRemainingCooldown(playerUniqueId, checkId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getTotalAlertsSent() {
        return alertManager.getTotalAlertsSent();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public java.util.List<AlertContext> getAlertsForCheck(String checkId) {
        return alertManager.getAlertsForCheck(checkId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void reloadConfig() {
        alertManager.reloadConfig();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean hasStaffPermission(String playerName) {
        // Create a dummy player object for permission checking
        // In full implementation, would use actual Bukkit Player
        return alertManager.hasStaffPermission(null);
    }
}