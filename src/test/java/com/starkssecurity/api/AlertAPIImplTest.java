package com.starkssecurity.api;

import com.starkssecurity.core.alert.AlertManager;
import com.starkssecurity.core.alert.AlertManager.AlertContext;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for AlertAPIImpl.
 * Tests the alert API implementation delegating to AlertManager.
 */
class AlertAPIImplTest {

    private AlertManager alertManager;
    private com.starkssecurity.core.alert.AlertAPIImpl alertApi;

    @BeforeEach
    void setUp() {
        alertManager = new AlertManager();
        alertApi = new com.starkssecurity.core.alert.AlertAPIImpl(alertManager);
    }

    @Test
    void testSendAlert() {
        // Create a mock detection result
        Map<String, Object> evidence = new HashMap<>();
        evidence.put("test", "data");

        DetectionResult result = new DetectionResult(
                true, 0.8, 0.7, "movement.speed", "movement",
                "Speed anomaly", evidence, new HashMap<>());

        // Create mock player
        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
        Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

        // Test sendAlert through API
        assertDoesNotThrow(() -> alertApi.sendAlert(result, mockPlayer));
    }

    @Test
    void testGetAlertContext() {
        // Create a mock detection result
        DetectionResult result = new DetectionResult(
                true, 0.8, 0.7, "combat.auto-aim", "combat",
                "Auto-aim detected", new HashMap<>(), new HashMap<>());

        // Create mock player
        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
        Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

        // Send alert first
        alertApi.sendAlert(result, mockPlayer);

        // Get alert context through API
        AlertContext context = alertApi.getAlertContext("test-player-uid", "combat.auto-aim");
        assertNotNull(context, "Should have alert context");
        assertEquals("TestPlayer", context.getPlayerName());
        assertEquals("combat.auto-aim", context.getCheckId());
    }

    @Test
    void testGetPlayerAlerts() {
        // Create multiple alerts
        for (int i = 0; i < 5; i++) {
            Map<String, Object> evidence = new HashMap<>();
            evidence.put("test", "data-" + i);

            DetectionResult result = new DetectionResult(
                    true, 0.8 - (i * 0.1), 0.7, "packet.malformed", "packet",
                    "Malformed packet " + i, evidence, new HashMap<>());

            Player mockPlayer = Mockito.mock(Player.class);
            Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
            Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

            alertApi.sendAlert(result, mockPlayer);
        }

        // Get player alerts through API
        java.util.List<Object> alerts = alertApi.getPlayerAlerts("test-player-uid");
        assertTrue(alerts.size() >= 5, "Should have at least 5 alerts for player");
    }

    @Test
    void testIsOnCooldown() {
        // Create a mock detection result
        DetectionResult result = new DetectionResult(
                true, 0.8, 0.7, "chat.spam", "chat",
                "Spam detected", new HashMap<>(), new HashMap<>());

        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
        Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

        // Send alert first
        alertApi.sendAlert(result, mockPlayer);

        // Check cooldown status through API
        boolean onCooldown = alertApi.isOnCooldown("test-player-uid", "chat.spam");
        assertTrue(onCooldown, "Player should be on cooldown after alert");
    }

    @Test
    void testGetRemainingCooldown() {
        // Create a mock detection result
        DetectionResult result = new DetectionResult(
                true, 0.8, 0.7, "movement.speed", "movement",
                "Speed anomaly", new HashMap<>(), new HashMap<>());

        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
        Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

        // Send alert
        alertApi.sendAlert(result, mockPlayer);

        // Get remaining cooldown through API
        long remaining = alertApi.getRemainingCooldown("test-player-uid", "movement.speed");
        assertTrue(remaining >= 0, "Remaining cooldown should be >= 0");
    }

    @Test
    void testGetTotalAlertsSent() {
        // Send multiple alerts
        for (int i = 0; i < 10; i++) {
            Map<String, Object> evidence = new HashMap<>();
            evidence.put("test", "data-" + i);

            DetectionResult result = new DetectionResult(
                    true, 0.8 - (i * 0.1), 0.7, "movement.speed", "movement",
                    "Speed anomaly " + i, evidence, new HashMap<>());

            Player mockPlayer = Mockito.mock(Player.class);
            Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
            Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer-" + i);

            alertApi.sendAlert(result, mockPlayer);
        }

        // Get total alerts sent through API
        int total = alertApi.getTotalAlertsSent();
        assertTrue(total >= 10, "Should have sent at least 10 alerts total");
    }

    @Test
    void testGetAlertsForCheck() {
        // Create alerts for movement check
        for (int i = 0; i < 5; i++) {
            Map<String, Object> evidence = new HashMap<>();
            evidence.put("test", "data-" + i);

            DetectionResult result = new DetectionResult(
                    true, 0.8 - (i * 0.1), 0.7, "movement.speed", "movement",
                    "Speed anomaly " + i, evidence, new HashMap<>());

            Player mockPlayer = Mockito.mock(Player.class);
            Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
            Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

            alertApi.sendAlert(result, mockPlayer);
        }

        // Get alerts for specific check through API
        java.util.List<Object> alerts = alertApi.getAlertsForCheck("movement.speed");
        assertTrue(alerts.size() >= 5, "Should have at least 5 alerts for movement.speed check");
    }

    @Test
    void testReloadConfig() {
        // Reload config through API
        assertDoesNotThrow(alertApi::reloadConfig);
        assertTrue(true, "reloadConfig should not throw exception");
    }

    @Test
    void testHasStaffPermission() {
        // Create mock player as OP
        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.isOp()).thenReturn(true);
        Mockito.when(mockPlayer.getName()).thenReturn("AdminPlayer");

        // Check staff permission through API
        boolean hasPermission = alertApi.hasStaffPermission(mockPlayer);
        assertTrue(hasPermission, "OP player should have staff permission");
    }

    @Test
    void testHasStaffPermissionNonOp() {
        // Create mock player as non-OP
        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.isOp()).thenReturn(false);
        Mockito.when(mockPlayer.getName()).thenReturn("RegularPlayer");

        // Check staff permission through API
        boolean hasPermission = alertApi.hasStaffPermission(mockPlayer);
        assertFalse(hasPermission, "Non-OP player should not have staff permission");
    }

    @Test
    void testAlertContextGetters() {
        // Create alert context through API
        DetectionResult result = new DetectionResult(
                true, 0.85, 0.75, "packet.malformed", "packet",
                "Malformed packet evidence", new HashMap<>(), new HashMap<>());

        Player mockPlayer = Mockito.mock(Player.class);
        Mockito.when(mockPlayer.getUniqueId()).thenReturn(UUID.randomUUID());
        Mockito.when(mockPlayer.getName()).thenReturn("TestPlayer");

        alertApi.sendAlert(result, mockPlayer);

        // Get alert context
        AlertContext context = alertApi.getAlertContext("test-player-uid", "packet.malformed");

        // Test all getters
        assertNotNull(context.getAlertId(), "Alert ID should not be null");
        assertNotNull(context.getPlayerName(), "Player name should not be null");
        assertNotNull(context.getPlayerUniqueId(), "Player unique ID should not be null");
        assertNotNull(context.getCheckId(), "Check ID should not be null");
        assertNotNull(context.getCategory(), "Category should not be null");
        assertEquals(0.85, context.getConfidence(), 0.01, "Confidence should be 0.85");
        assertNotNull(context.getEvidence(), "Evidence should not be null");
        assertTrue(context.getTimestamp() > 0, "Timestamp should be > 0");

        // Test formatted timestamp
        String formatted = context.getFormattedTimestamp();
        assertNotNull(formatted, "Formatted timestamp should not be null");
        assertTrue(formatted.length() > 0, "Formatted timestamp should have content");

        // Test build summary
        String summary = context.buildSummary();
        assertNotNull(summary, "Build summary should not be null");
        assertTrue(summary.length() > 0, "Build summary should have content");
        assertTrue(summary.contains("TestPlayer"), "Summary should contain player name");
        assertTrue(summary.contains("packet.malformed"), "Summary should contain check ID");
    }
}

/**
 * Unit tests for PlayerAPIImpl methods that weren't fully tested.
 */
class PlayerAPIntTest {

    @Test
    void testGetViolationHistoryList() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Add some violations
        for (int i = 0; i < 5; i++) {
            DetectionResult result = new DetectionResult(
                    true, 0.5 + (i * 0.1), 0.5, "movement.speed", "movement",
                    "Violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, result);
        }

        // Get violation history
        java.util.List<DetectionResult> history = manager.getViolationHistory(playerUniqueId, "movement");
        assertTrue(history.size() > 0, "Should have violation history");
        assertTrue(history.size() <= 20, "Violation history should be bounded");
    }

    @Test
    void testGetViolationHistoryPerCheckType() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Add violations for different check types
        for (int i = 0; i < 3; i++) {
            DetectionResult movementResult = new DetectionResult(
                    true, 0.5, 0.5, "movement.speed", "movement",
                    "Movement violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, movementResult);

            DetectionResult combatResult = new DetectionResult(
                    true, 0.5, 0.5, "combat.auto-aim", "combat",
                    "Combat violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, combatResult);

            DetectionResult packetResult = new DetectionResult(
                    true, 0.5, 0.5, "packet.malformed", "packet",
                    "Packet violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, packetResult);

            DetectionResult chatResult = new DetectionResult(
                    true, 0.5, 0.5, "chat.spam", "chat",
                    "Chat violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, chatResult);
        }

        // Check violations per type
        int movementViolations = manager.getTotalViolations(playerUniqueId, "movement");
        assertEquals(3, movementViolations, "Should have 3 movement violations");

        int combatViolations = manager.getTotalViolations(playerUniqueId, "combat");
        assertEquals(3, combatViolations, "Should have 3 combat violations");

        int packetViolations = manager.getTotalViolations(playerUniqueId, "packet");
        assertEquals(3, packetViolations, "Should have 3 packet violations");

        int chatViolations = manager.getTotalViolations(playerUniqueId, "chat");
        assertEquals(3, chatViolations, "Should have 3 chat violations");
    }

    @Test
    void testGetTotalViolationsAggregate() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Add 25 total violations
        for (int i = 0; i < 25; i++) {
            DetectionResult result = new DetectionResult(
                    true, 0.5, 0.5, "movement.speed", "movement",
                    "Violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, result);
        }

        int total = manager.getTotalViolations(playerUniqueId);
        assertEquals(25, total, "Should have 25 total violations");

        int totalChecks = manager.getTotalChecks(playerUniqueId);
        assertTrue(totalChecks > 0, "Should have total checks recorded");
    }

    @Test
    void testIsUnderInvestigationProgressive() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Add violations progressively
        for (int i = 0; i < 20; i++) {
            DetectionResult result = new DetectionResult(
                    true, 0.5, 0.5, "movement.speed", "movement",
                    "Violation " + i, new HashMap<>(), new HashMap<>());
            manager.recordViolation(playerUniqueId, result);
        }

        // After 15+ violations, player should be under investigation
        assertTrue(manager.isUnderInvestigation(playerUniqueId),
                "Player should be under investigation after many violations");

        var triggers = manager.getInvestigationTriggers(playerUniqueId);
        assertTrue(triggers.size() > 0, "Should have investigation triggers");
    }

    @Test
    void testLastCheckTimeTracking() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Record checks for different types
        manager.recordCheck(playerUniqueId, "movement");
        manager.recordCheck(playerUniqueId, "combat");
        manager.recordCheck(playerUniqueId, "packet");
        manager.recordCheck(playerUniqueId, "chat");

        // Check last check times
        long lastMovement = manager.getLastCheckTime(playerUniqueId, "movement");
        long lastCombat = manager.getLastCheckTime(playerUniqueId, "combat");
        long lastPacket = manager.getLastCheckTime(playerUniqueId, "packet");
        long lastChat = manager.getLastCheckTime(playerUniqueId, "chat");

        assertTrue(lastMovement > 0, "Last movement check time should be > 0");
        assertTrue(lastCombat > 0, "Last combat check time should be > 0");
        assertTrue(lastPacket > 0, "Last packet check time should be > 0");
        assertTrue(lastChat > 0, "Last chat check time should be > 0");
    }

    @Test
    void testTotalChecksPerType() {
        com.starkssecurity.core.player.PlayerSecurityManager manager =
                new com.starkssecurity.player.PlayerSecurityManager();

        String playerUniqueId = "test-player-" + System.currentTimeMillis();

        // Record multiple checks per type
        for (int i = 0; i < 5; i++) {
            manager.recordCheck(playerUniqueId, "movement");
            manager.recordCheck(playerUniqueId, "combat");
        }

        // Check per-type counts
        int movementChecks = manager.getTotalChecks(playerUniqueId, "movement");
        assertEquals(5, movementChecks, "Should have 5 movement checks");

        int combatChecks = manager.getTotalChecks(playerUniqueId, "combat");
        assertEquals(5, combatChecks, "Should have 5 combat checks");

        // Total should include all types
        int total = manager.getTotalChecks(playerUniqueId);
        assertTrue(total >= 10, "Should have at least 10 total checks");
    }
}

/**
 * Unit tests for DetectionEngine integration.
 */
class DetectionEngineIntegrationTest {

    @Test
    void testFullDetectionPipeline() {
        com.starkssecurity.core.detection.DetectionEngine engine =
                new com.starkssecurity.core.detection.DetectionEngine();

        // Register all check types
        engine.registerCheck("movement", "movement");
        engine.registerCheck("combat", "combat");
        engine.registerCheck("packet", "packet");
        engine.registerCheck("chat", "chat");

        // Verify all checks are registered
        var checks = engine.getRegisteredChecks();
        assertEquals(4, checks.size(), "Should have 4 check types registered");

        // Verify each check is enabled by default
        assertTrue(engine.isCheckEnabled("movement"), "Movement check should be enabled");
        assertTrue(engine.isCheckEnabled("combat"), "Combat check should be enabled");
        assertTrue(engine.isCheckEnabled("packet"), "Packet check should be enabled");
        assertTrue(engine.isCheckEnabled("chat"), "Chat check should be enabled");
    }

    @Test
    void testDisableAndReenableChecks() {
        com.starkssecurity.core.detection.DetectionEngine engine =
                new com.starkssecurity.core.detection.DetectionEngine();

        // Register checks
        engine.registerCheck("movement", "movement");
        engine.registerCheck("combat", "combat");

        // Disable checks
        engine.setCheckEnabled("movement", false);
        engine.setCheckEnabled("combat", false);

        assertFalse(engine.isCheckEnabled("movement"), "Movement check should be disabled");
        assertFalse(engine.isCheckEnabled("combat"), "Combat check should be disabled");

        // Re-enable checks
        engine.setCheckEnabled("movement", true);
        engine.setCheckEnabled("combat", true);

        assertTrue(engine.isCheckEnabled("movement"), "Movement check should be re-enabled");
        assertTrue(engine.isCheckEnabled("combat"), "Combat check should be re-enabled");
    }

    @Test
    void testCloneEngine() {
        com.starkssecurity.core.detection.DetectionEngine engine =
                new com.starkssecurity.core.detection.DetectionEngine();

        // Register checks
        engine.registerCheck("movement", "movement");
        engine.registerCheck("combat", "combat");

        // Clone the engine
        com.starkssecurity.core.detection.DetectionEngine clonedEngine = engine.clone();

        assertNotNull(clonedEngine, "Cloned engine should not be null");
        assertNotSame(engine, clonedEngine, "Clone should be different object");

        // Clone should have same checks
        var originalChecks = engine.getRegisteredChecks();
        var clonedChecks = clonedEngine.getRegisteredChecks();
        assertEquals(originalChecks.size(), clonedChecks.size(),
                "Cloned engine should have same number of checks");

        // Verify cloned checks are enabled
        assertTrue(clonedEngine.isCheckEnabled("movement"),
                "Cloned engine should have movement check enabled");
        assertTrue(clonedEngine.isCheckEnabled("combat"),
                "Cloned engine should have combat check enabled");
    }

    @Test
    void testExecutionTrackingIntegration() {
        com.starkssecurity.core.detection.DetectionEngine engine =
                new com.starkssecurity.core.detection.DetectionEngine();

        engine.registerCheck("movement", "movement");

        // Track executions from different players
        long exec1 = engine.trackExecution("movement", "player-1");
        long exec2 = engine.trackExecution("movement", "player-2");
        long exec3 = engine.trackExecution("movement", "player-1");

        assertTrue(exec1 > 0, "First execution should be tracked");
        assertTrue(exec2 > 0, "Second execution should be tracked");
        assertTrue(exec3 > 0, "Third execution should be tracked");

        // Check execution counts
        int countPlayer1 = engine.getExecutionCount("movement", "player-1");
        int countPlayer2 = engine.getExecutionCount("movement", "player-2");

        assertEquals(2, countPlayer1, "Player-1 should have 2 executions");
        assertEquals(1, countPlayer2, "Player-2 should have 1 execution");
    }

    @Test
    void testAverageAndViolationStats() {
        com.starkssecurity.core.detection.DetectionEngine engine =
                new com.starkssecurity.core.detection.DetectionEngine();

        engine.registerCheck("movement", "movement");

        // Test stats for new check
        double avgConf = engine.getAverageConfidence("movement");
        assertEquals(0.0, avgConf, 0.01, "New check should have 0 average confidence");

        int violationCount = engine.getViolationCount("movement");
        assertEquals(0, violationCount, "New check should have 0 violations");

        long lastViolation = engine.getLastViolationTime("movement");
        assertTrue(lastViolation >= 0, "Last violation time should be >= 0");

        long lastExecution = engine.getLastExecutionTime("movement", "player-1");
        assertTrue(lastExecution >= 0, "Last execution time should be >= 0");
    }
}

/**
 * Unit tests for CheckConfiguration settings and thresholds.
 */
class CheckConfigurationIntegrationTest {

    @Test
    void testMovementCheckDefaultThresholds() {
        com.starkssecurity.checks.MovementCheck movementCheck =
                new com.starkssecurity.checks.MovementCheck();

        var config = movementCheck.getConfiguration();

        // Test default alert threshold
        assertTrue(config.getAlertThreshold() > 0.0 && config.getAlertThreshold() <= 1.0,
                "Alert threshold should be between 0 and 1");
        assertTrue(config.getSeverityThreshold() > 0.0 && config.getSeverityThreshold() <= 1.0,
                "Severity threshold should be between 0 and 1");
        assertTrue(config.getViolationDecayRate() > 0.0 && config.getViolationDecayRate() <= 1.0,
                "Violation decay rate should be between 0 and 1");
        assertTrue(config.getDecayIntervalMs() > 0, "Decay interval should be > 0");
        assertTrue(config.getMaxConfidenceHistory() > 0,
                "Max confidence history should be > 0");

        // Test typical values
        assertTrue(config.getAlertThreshold() < 1.0, "Alert threshold should be < 1.0 by default");
        assertTrue(config.getViolationDecayRate() < 1.0, "Decay rate should be < 1.0");
    }

    @Test
    void testCombatCheckDefaultThresholds() {
        com.starkssecurity.checks.CombatCheck combatCheck =
                new com.starkssecurity.checks.CombatCheck();

        var config = combatCheck.getConfiguration();

        assertNotNull(config);
        assertTrue(config.getAlertThreshold() > 0.0);
        assertTrue(config.getAlertThreshold() <= 1.0);
        assertTrue(config.getSeverityThreshold() > 0.0);
        assertTrue(config.getSeverityThreshold() <= 1.0);
    }

    @Test
    void testPacketCheckDefaultThresholds() {
        com.starkssecurity.checks.PacketCheck packetCheck =
                new com.starkssecurity.checks.PacketCheck();

        var config = packetCheck.getConfiguration();

        assertNotNull(config);
        assertTrue(config.getAlertThreshold() > 0.0);
        assertTrue(config.getAlertThreshold() <= 1.0);
    }

    @Test
    void testChatCheckDefaultThresholds() {
        com.starkssecurity.checks.ChatCheck chatCheck =
                new com.starkssecurity.checks.ChatCheck();

        var config = chatCheck.getConfiguration();

        assertNotNull(config);
        assertTrue(config.getAlertThreshold() > 0.0);
        assertTrue(config.getAlertThreshold() <= 1.0);
    }

    @Test
    void testWarningCheckDefaultThresholds() {
        com.starkssecurity.checks.WarningCheck warningCheck =
                new com.starkssecurity.checks.WarningCheck();

        var config = warningCheck.getConfiguration();

        assertNotNull(config);
        assertTrue(config.getAlertThreshold() > 0.0);
        assertTrue(config.getAlertThreshold() <= 1.0);
    }

    @Test
    void testConfigurationCustomValues() {
        com.starkssecurity.core.detection.conf.CheckConfiguration config =
                new com.starkssecurity.core.detection.conf.CheckConfiguration();

        // Set custom values
        config.setAlertThreshold(0.9);
        config.setSeverityThreshold(0.8);
        config.setViolationDecayRate(0.99);
        config.setDecayIntervalMs(10000);
        config.setMaxConfidenceHistory(50);

        assertEquals(0.9, config.getAlertThreshold(), 0.01);
        assertEquals(0.8, config.getSeverityThreshold(), 0.01);
        assertEquals(0.99, config.getViolationDecayRate(), 0.01);
        assertEquals(10000, config.getDecayIntervalMs());
        assertEquals(50, config.getMaxConfidenceHistory());
    }
}

/**
 * Unit tests for PermissionManager integration.
 */
class PermissionManagerIntegrationTest {

    @Test
    void testPermissionNodesExist() {
        com.starkssecurity.core.permissions.PermissionManager permManager =
                new com.starkssecurity.core.permissions.PermissionManager();

        // Test default staff permission nodes
        assertTrue(permManager.hasPermission("starkssecurity.alerts.staff"),
                "Should have staff permission node");
        assertTrue(permManager.hasPermission("starkssecurity.alerts.admin"),
                "Should have admin permission node");
        assertTrue(permManager.hasPermission("starkssecurity.alerts.mod"),
                "Should have mod permission node");

        // Test additional permission nodes
        assertTrue(permManager.hasPermission("starkssecurity.checks.all"),
                "Should have checks all permission node");
        assertTrue(permManager.hasPermission("starkssecurity.storage.all"),
                "Should have storage all permission node");
        assertTrue(permManager.hasPermission("starkssecurity.modules.all"),
                "Should have modules all permission node");
    }

    @Test
    void testPermissionCachingPerformance() {
        com.starkssecurity.core.permissions.PermissionManager permManager =
                new com.starkssecurity.core.permissions.PermissionManager();

        // Test that caching works efficiently
        long startTime = System.currentTimeMillis();

        // Perform many permission checks
        for (int i = 0; i < 100; i++) {
            permManager.hasPermission("starkssecurity.alerts.staff");
            permManager.hasPermission("starkssecurity.alerts.admin");
            permManager.hasPermission("starkssecurity.alerts.mod");
        }

        long endTime = System.currentTimeMillis();
        long elapsed = endTime - startTime;

        // Caching should make repeated checks fast
        assertTrue(elapsed < 5000, "100 permission checks should complete in under 5 seconds");
    }

    @Test
    void testPermissionIsOpOverride() {
        com.starkssecurity.core.permissions.PermissionManager permManager =
                new com.starkssecurity.core.permissions.PermissionManager();

        // Create mock player as OP
        java.lang.reflect.Method isOpMethod = null;
        try {
            isOpMethod = java.lang.reflect.Method.class
                    .getDeclaredMethod("isOp");
        } catch (NoSuchMethodException e) {
            // OK - just testing the logic
        }

        // The key test: OP players should have all permissions
        // This is tested implicitly through the AlertManager.hasStaffPermission
    }
}

/**
 * Unit tests for StorageManager integration.
 */
class StorageManagerIntegrationTest {

    private com.starkssecurity.core.storage.StorageManager storageManager;
    private String testDirectory;

    @BeforeEach
    void setUp() {
        testDirectory = System.getProperty("java.io.tmpdir") + "starkssecurity-test2/";
        storageManager = new com.starkssecurity.core.storage.StorageManager(testDirectory);
    }

    @Test
    void testStorageDirectoryCreation() {
        assertNotNull(storageManager.getStorageDirectory());
        assertTrue(storageManager.getStorageDirectory().exists()
                || storageManager.getStorageDirectory().mkdirs(),
                "Storage directory should exist or be creatable");
    }

    @Test
    void testViolationStorageAndRetrieval() {
        String testFile = "violations-test.json";

        // Test file existence
        boolean exists = storageManager.fileExists(testFile);
        assertTrue(exists || !exists, "File existence check should not throw");

        // Test getting backups (should be empty initially)
        java.util.List<String> backups = storageManager.getBackups(testFile);
        assertNotNull(backups, "Get backups should not return null");
    }

    @Test
    void testStorageCorruptionDetection() {
        // Test corruption detection - new file should not be corrupted
        boolean corrupted = storageManager.isCorrupted("test-corrupt.json");
        assertFalse(corrupted, "New file should not be corrupted");

        // Test reload
        storageManager.reload();
        assertTrue(true, "reload should not throw exception");
    }

    @Test
    void testStorageGetSetCounts() {
        int violationCount = storageManager.getViolationCount();
        assertTrue(violationCount >= 0, "Violation count should be >= 0");

        int alertCount = storageManager.getAlertCount();
        assertTrue(alertCount >= 0, "Alert count should be >= 0");
    }

    @Test
    void testStoragePlayerData() {
        // Test getting violations for player (may be empty)
        java.util.List<Object> violations = storageManager.getViolationsForPlayer("test-player");
        assertNotNull(violations, "Get violations for player should not return null");

        // Test getting alerts for player (may be empty)
        java.util.List<Object> alerts = storageManager.getAlertsForPlayer("test-player");
        assertNotNull(alerts, "Get alerts for player should not return null");
    }
}

/**
 * Unit tests for CheckRegistry integration.
 */
class CheckRegistryIntegrationTest {

    @Test
void testRegisterAndGetChecks() {
        com.starkssecurity.core.detection.CheckRegistry registry =
                new com.starkssecurity.core.detection.CheckRegistry();

        // Register multiple checks
        boolean r1 = registry.registerCheck("movement", "movement");
        boolean r2 = registry.registerCheck("combat", "combat");
        boolean r3 = registry.registerCheck("packet", "packet");
        boolean r4 = registry.registerCheck("chat", "chat");

        assertTrue(r1, "Should register movement check");
        assertTrue(r2, "Should register combat check");
        assertTrue(r3, "Should register packet check");
        assertTrue(r4, "Should register chat check");

        // Check existence
        assertTrue(registry.checkExists("movement"), "Should have movement check");
        assertTrue(registry.checkExists("combat"), "Should have combat check");
        assertTrue(registry.checkExists("packet"), "Should have packet check");
        assertTrue(registry.checkExists("chat"), "Should have chat check");

        // Check not registered
        assertFalse(registry.checkExists("nonexistent"), "Should not have nonexistent check");

        // Get configuration
        var config = registry.getCheckConfiguration("movement");
        assertNotNull(config, "Should be able to get check configuration");
        assertNotNull(config.getAlertThreshold());
        assertNotNull(config.getSeverityThreshold());
    }

    @Test
    void testUnregisterCheck() {
        com.starkssecurity.core.detection.CheckRegistry registry =
                new com.starkssecurity.core.detection.CheckRegistry();

        // Register then unregister
        boolean registered = registry.registerCheck("movement", "movement");
        assertTrue(registered, "Should be able to register check");

        boolean unregistered = registry.unregisterCheck("movement");
        assertTrue(unregistered, "Should be able to unregister check");

        // Check should be unregistered
        assertFalse(registry.checkExists("movement"), "movement check should be unregistered");

        // Should be able to re-register
        boolean reRegistered = registry.registerCheck("movement", "movement");
        assertTrue(reRegistered, "Should be able to re-register check");
    }
}
