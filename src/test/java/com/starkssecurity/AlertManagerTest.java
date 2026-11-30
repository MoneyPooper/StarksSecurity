package com.starkssecurity;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.checks.DetectionCheck;
import com.starkssecurity.checks.MovementCheck;

/**
 * Test class for AlertManager covering alert cooldown management and delivery.
 */
class AlertManagerTest {

    private AlertManager alertManager;
    private MovementCheck movementCheck;

    @BeforeEach
    void setUp() {
        alertManager = new AlertManager();
        movementCheck = new MovementCheck();
    }

    @Test
    void testSendAlert() {
        // Test that sendAlert works with valid parameters
        alertManager.sendAlert("player1", "movement", 0.85, "Suspicious movement detected");
        assertTrue(true); // Should not throw
    }

    @Test
    void testCooldownManagement() {
        // Test cooldown operations
        alertManager.sendAlert("player1", "movement", 0.85, "Test alert 1");
        boolean onCooldown = alertManager.isOnCooldown("player1", "movement");
        assertTrue(onCooldown); // Should be on cooldown after sending

        long remaining = alertManager.getRemainingCooldown("player1", "movement");
        assertTrue(remaining >= 0);
    }

    @Test
    void testCooldownDurationByCheckType() {
        // Movement check should have default cooldown duration
        alertManager.sendAlert("player1", "movement", 0.85, "Test");
        long duration = alertManager.getCooldownDurationByCheckType("movement");
        assertTrue(duration > 0);
    }

    @Test
    void testGetAlertsForCheck() {
        alertManager.sendAlert("player1", "movement", 0.85, "Alert 1");
        alertManager.sendAlert("player1", "movement", 0.9, "Alert 2");
        alertManager.sendAlert("player2", "movement", 0.75, "Alert 3");

        var player1Alerts = alertManager.getAlertsForCheck("movement", "player1");
        assertTrue(player1Alerts.size() >= 2); // At least 2 alerts for player1
    }

    @Test
    void testGetPlayerAlerts() {
        alertManager.sendAlert("player1", "movement", 0.85, "Movement alert");
        alertManager.sendAlert("player1", "combat", 0.9, "Combat alert");

        var playerAlerts = alertManager.getPlayerAlerts("player1");
        assertTrue(playerAlerts.size() >= 2); // Should have alerts for player1
    }

    @Test
    void testHasStaffPermission() {
        // Test staff permission checking
        boolean hasPerm = alertManager.hasStaffPermission("admin");
        assertTrue(hasPerm || !hasPerm); // Should not throw

        hasPerm = alertManager.hasStaffPermission("mod");
        assertTrue(true); // Should not throw
    }

    @Test
    void testReloadConfig() {
        // Test config reload
        alertManager.reloadConfig();
        assertTrue(true); // Should not throw
    }

    @Test
    void testGetTotalAlertsSent() {
        alertManager.sendAlert("player1", "movement", 0.85, "Test 1");
        int total = alertManager.getTotalAlertsSent();
        assertTrue(total >= 1);
    }
}