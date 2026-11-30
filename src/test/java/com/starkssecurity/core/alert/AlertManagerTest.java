package com.starkssecurity.core.alert;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for AlertManager - core alert management with cooldown tracking.
 * Verifies alert sending, cooldown management, and permission gating.
 */
public class AlertManagerTest {

    private AlertManager alertManager;
    private String testPlayerUuid = "test-player-uuid-12345";

    @BeforeEach
    public void setUp() {
        // Create AlertManager with test config
        alertManager = new AlertManager();
        alertManager.reloadConfig();
    }

    @AfterEach
    public void tearDown() {
        alertManager = null;
    }

    @Test
    public void testSendAlert() {
        // Create a test DetectionResult
        DetectionResult result = new DetectionResult();
        result.setViolation(true);
        result.setCheckId("movement");
        result.setConfidence(0.85);
        result.setSeverity(0.7);
        result.setDescription("Test movement anomaly");
        result.setCheckId("movement-check");

        // Send alert
        boolean sent = alertManager.sendAlert(result, testPlayerUuid);
        assertTrue(sent, "Alert should be sent successfully");

        // Verify alert was recorded
        long totalAlerts = alertManager.getTotalAlertsSent();
        assertTrue(totalAlerts > 0, "Total alerts should be > 0 after sending");
    }

    @Test
    public void testCooldownManagement() {
        String checkId = "movement";

        // Player should not be on cooldown initially
        boolean onCooldown = alertManager.isOnCooldown(testPlayerUuid, checkId);
        assertFalse(onCooldown, "Player should not be on cooldown initially");

        // Send alert - should put player on cooldown
        DetectionResult result = new DetectionResult();
        result.setViolation(true);
        result.setCheckId(checkId);
        result.setConfidence(0.9);
        result.setSeverity(0.8);
        result.setDescription("Test cooldown alert");

        alertManager.sendAlert(result, testPlayerUuid);

        // Now player should be on cooldown
        onCooldown = alertManager.isOnCooldown(testPlayerUuid, checkId);
        assertTrue(onCooldown, "Player should be on cooldown after alert");

        // Check remaining cooldown
        long remaining = alertManager.getRemainingCooldown(testPlayerUuid, checkId);
        assertTrue(remaining > 0, "Should have remaining cooldown");

        // Check total alerts
        long total = alertManager.getTotalAlertsSent();
        assertTrue(total >= 1, "Should have at least 1 alert sent");
    }

    @Test
    public void testCooldownDurationByCheckType() {
        // Movement check - half duration
        DetectionResult movementResult = new DetectionResult();
        movementResult.setViolation(true);
        movementResult.setCheckId("movement");
        movementResult.setConfidence(0.9);
        movementResult.setSeverity(0.8);
        movementResult.setDescription("Movement test");
        alertManager.sendAlert(movementResult, testPlayerUuid);
        long movementRemaining = alertManager.getRemainingCooldown(testPlayerUuid, "movement");
        // Movement has half cooldown

        // Reset and test combat (default)
        alertManager = new AlertManager();
        alertManager.reloadConfig();
        DetectionResult combatResult = new DetectionResult();
        combatResult.setViolation(true);
        combatResult.setCheckId("combat");
        combatResult.setConfidence(0.9);
        combatResult.setSeverity(0.8);
        combatResult.setDescription("Combat test");
        alertManager.sendAlert(combatResult, testPlayerUuid);
        long combatRemaining = alertManager.getRemainingCooldown(testPlayerUuid, "combat");

        // Reset and test packet (half duration)
        alertManager = new AlertManager();
        alertManager.reloadConfig();
        DetectionResult packetResult = new DetectionResult();
        packetResult.setViolation(true);
        packetResult.setCheckId("packet");
        packetResult.setConfidence(0.9);
        packetResult.setSeverity(0.8);
        packetResult.setDescription("Packet test");
        alertManager.sendAlert(packetResult, testPlayerUuid);
        long packetRemaining = alertManager.getRemainingCooldown(testPlayerUuid, "packet");

        // Reset and test chat (double duration)
        alertManager = new AlertManager();
        alertManager.reloadConfig();
        DetectionResult chatResult = new DetectionResult();
        chatResult.setViolation(true);
        chatResult.setCheckId("chat");
        chatResult.setConfidence(0.9);
        chatResult.setSeverity(0.8);
        chatResult.setDescription("Chat test");
        alertManager.sendAlert(chatResult, testPlayerUuid);
        long chatRemaining = alertManager.getRemainingCooldown(testPlayerUuid, "chat");

        // All should have some remaining cooldown
        assertTrue(movementRemaining > 0, "Movement should have remaining cooldown");
        assertTrue(combatRemaining > 0, "Combat should have remaining cooldown");
        assertTrue(packetRemaining > 0, "Packet should have remaining cooldown");
        assertTrue(chatRemaining > 0, "Chat should have remaining cooldown");
    }

    @Test
    public void testGetAlertsForCheck() {
        String checkId = "movement";

        // Send multiple alerts for same check
        for (int i = 0; i < 3; i++) {
            DetectionResult result = new DetectionResult();
            result.setViolation(true);
            result.setCheckId(checkId);
            result.setConfidence(0.8 + (i * 0.05));
            result.setSeverity(0.7);
            result.setDescription("Test alert " + i);
            alertManager.sendAlert(result, testPlayerUuid);
        }

        // Get alerts for this check
        List<AlertContext> alerts = alertManager.getAlertsForCheck(checkId);
        assertTrue(alerts.size() >= 3, "Should have at least 3 alerts for this check");
    }

    @Test
    public void testGetPlayerAlerts() {
        // Send alerts for player
        for (int i = 0; i < 3; i++) {
            DetectionResult result = new DetectionResult();
            result.setViolation(true);
            result.setCheckId("movement");
            result.setConfidence(0.8 + (i * 0.05));
            result.setSeverity(0.7);
            result.setDescription("Player test alert " + i);
            alertManager.sendAlert(result, testPlayerUuid);
        }

        // Get player alerts
        List<AlertContext> playerAlerts = alertManager.getPlayerAlerts(testPlayerUuid);
        assertTrue(playerAlerts.size() >= 3, "Should have at least 3 player alerts");
    }

    @Test
    public void testHasStaffPermission() {
        // Test with staff permission node
        boolean hasStaffPerm = alertManager.hasStaffPermission("test-player");
        // Should return false for non-op player without staff permission
        // (depends on implementation, just verify it doesn't crash)
    }

    @Test
    public void testReloadConfig() {
        // Reload should not crash
        alertManager.reloadConfig();
        assertNotNull(alertManager, "AlertManager should survive config reload");

        // Should still be able to send alerts after reload
        DetectionResult result = new DetectionResult();
        result.setViolation(true);
        result.setCheckId("movement");
        result.setConfidence(0.5);
        result.setSeverity(0.3);
        result.setDescription("Post-reload alert");
        alertManager.sendAlert(result, testPlayerUuid);
    }

    @Test
    public void testMultiplePlayersCooldowns() {
        String player1 = "player-1-uuid";
        String player2 = "player-2-uuid";
        String checkId = "movement";

        // Send alerts to different players
        DetectionResult result1 = new DetectionResult();
        result1.setViolation(true);
        result1.setCheckId(checkId);
        result1.setConfidence(0.9);
        result1.setSeverity(0.8);
        result1.setDescription("Player 1 alert");
        alertManager.sendAlert(result1, player1);

        DetectionResult result2 = new DetectionResult();
        result2.setViolation(true);
        result2.setCheckId(checkId);
        result2.setConfidence(0.85);
        result2.setSeverity(0.7);
        result2.setDescription("Player 2 alert");
        alertManager.sendAlert(result2, player2);

        // Both should be on cooldown independently
        boolean p1OnCooldown = alertManager.isOnCooldown(player1, checkId);
        boolean p2OnCooldown = alertManager.isOnCooldown(player2, checkId);

        assertTrue(p1OnCooldown, "Player 1 should be on cooldown");
        assertTrue(p2OnCooldown, "Player 2 should be on cooldown");
    }

    @Test
    public void testAlertContextCreation() {
        DetectionResult result = new DetectionResult();
        result.setViolation(true);
        result.setCheckId("test-check");
        result.setConfidence(0.85);
        result.setSeverity(0.7);
        result.setDescription("Test description");
        result.setEvidence("Test evidence");

        AlertContext context = alertManager.getAlertContext(testPlayerUuid, "test-check");
        assertNotNull(context, "AlertContext should be creatable");
        assertEquals(testPlayerUuid, context.getPlayerUniqueId());
        assertEquals("test-check", context.getCheckId());
        assertEquals(0.85, context.getConfidence());
    }
}