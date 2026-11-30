package com.starkssecurity.managers;

import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.models.AlertContext;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class AlertManagerTest {

    private AlertManager alertManager;

    @BeforeEach
    void setUp() {
        alertManager = new AlertManager();
    }

    @Test
    void testSendAlert() {
        // Test sending an alert
        Map<String, Object> evidence = new HashMap<>();
        evidence.put("modifier", "is_flying");
        alertManager.sendAlert("TestPlayer", "player_123", "movement", "movement_violation", 0.8, evidence);

        // Verify alert was sent (increment counter)
        assertEquals(1, alertManager.getTotalAlertsSent(),
                "Total alerts sent should be 1 after sending one alert");
    }

    @Test
    void testCooldownManagement() {
        // Send first alert - should not be on cooldown
        alertManager.sendAlert("Player1", "player_1", "movement", "test_violation", 0.5, new HashMap<>());

        // Immediately send another - should be on cooldown
        alertManager.sendAlert("Player1", "player_1", "movement", "test_violation", 0.5, new HashMap<>());

        // Player should be on cooldown for movement check
        assertTrue(alertManager.isOnCooldown("Player1", "player_1", "movement"),
                "Player should be on cooldown after first alert");

        // Get remaining cooldown
        long remaining = alertManager.getRemainingCooldown("Player1", "player_1", "movement");
        assertTrue(remaining > 0, "Should have remaining cooldown time");
    }

    @Test
    void testCooldownDurationByCheckType() {
        // Movement check should have half duration
        alertManager.sendAlert("Player1", "player_1", "movement", "test", 0.5, new HashMap<>());
        long movementCooldown = alertManager.getCooldownDurationByCheckType("movement");
        // Default movement cooldown is 30s, so half is 15s
        assertTrue(movementCooldown <= 15_000, "Movement cooldown should be half of default 30s");

        // Chat check should have double duration
        alertManager.sendAlert("Player1", "player_1", "chat", "test", 0.5, new HashMap<>());
        long chatCooldown = alertManager.getCooldownDurationByCheckType("chat");
        // Default chat cooldown is 120s, so double is 240s
        assertTrue(chatCooldown >= 240_000, "Chat cooldown should be double of default 120s");
    }

    @Test
    void testGetAlertsForCheck() {
        // Send alerts for different checks
        alertManager.sendAlert("Player1", "player_1", "movement", "test1", 0.5, new HashMap<>());
        alertManager.sendAlert("Player1", "player_1", "combat", "test2", 0.5, new HashMap<>());
        alertManager.sendAlert("Player2", "player_2", "movement", "test3", 0.5, new HashMap<>());

        // Get alerts for movement check
        java.util.List<AlertContext> movementAlerts = alertManager.getAlertsForCheck("movement");
        assertTrue(movementAlerts.size() >= 1, "Should have at least 1 movement alert");

        // Verify one of the alerts is for player_1
        boolean foundPlayer1 = false;
        for (AlertContext alert : movementAlerts) {
            if ("player_1".equals(alert.getPlayerUniqueId())) {
                foundPlayer1 = true;
                break;
            }
        }
        assertTrue(foundPlayer1, "Should find alert for player_1");
    }

    @Test
    void testGetPlayerAlerts() {
        // Send alerts for player_1
        alertManager.sendAlert("Player1", "player_1", "movement", "test1", 0.5, new HashMap<>());
        alertManager.sendAlert("Player1", "player_1", "combat", "test2", 0.5, new HashMap<>());

        // Get player alerts
        java.util.List<AlertContext> playerAlerts = alertManager.getPlayerAlerts("Player1", "player_1");
        assertTrue(playerAlerts.size() >= 1, "Should have alerts for player_1");
    }

    @Test
    void testHasStaffPermission() {
        // Test staff permission checking
        boolean hasPermission = alertManager.hasStaffPermission("AdminPlayer");
        // Admin player should have staff permission (as operator simulation)
        assertTrue(hasPermission, "Admin player should have staff permission");
    }

    @Test
    void testReloadConfig() {
        // Test config reload
        alertManager.reloadConfig();
        // Should not throw exception
        assertTrue(true, "reloadConfig should not throw exception");
    }

    @Test
    void testTotalAlertsSent() {
        // Initially 0
        assertEquals(0, alertManager.getTotalAlertsSent(),
                "Total alerts should be 0 initially");

        // Send an alert
        alertManager.sendAlert("Player1", "player_1", "movement", "test", 0.5, new HashMap<>());

        // Should be 1
        assertEquals(1, alertManager.getTotalAlertsSent(),
                "Total alerts should be 1 after sending one");
    }
}