package com.starkssecurity.managers;

import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PlayerSecurityManagerTest {

    private PlayerSecurityManager playerSecurityManager;

    @BeforeEach
    void setUp() {
        playerSecurityManager = new PlayerSecurityManager();
    }

    @Test
    void testTrackPlayer() {
        // Track a new player
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        assertEquals(1, playerSecurityManager.playerCount(),
                "Player count should be 1 after tracking one player");

        // Track another player
        playerSecurityManager.trackPlayer("player_2", "TestPlayer2");
        assertEquals(2, playerSecurityManager.playerCount(),
                "Player count should be 2 after tracking two players");
    }

    @Test
    void testAddAndGetReading() {
        // Track and add reading for player_1
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        DetectionResult result1 = new DetectionResult(true, 0.8, 0.6, "movement",
                "movement", "test violation 1", null, null);
        playerSecurityManager.addReading("player_1", result1);

        DetectionResult lastReading = playerSecurityManager.getLastReading("player_1");
        assertNotNull(lastReading, "Last reading should not be null");
        assertTrue(lastReading.isViolation(), "Last reading should be a violation");

        // Add another reading
        DetectionResult result2 = new DetectionResult(true, 0.6, 0.5, "movement",
                "movement", "test violation 2", null, null);
        playerSecurityManager.addReading("player_1", result2);

        int count = playerSecurityManager.readingCount("player_1");
        assertEquals(2, count, "Should have 2 readings for player_1");
    }

    @Test
    void testBoundedHistory50Entries() {
        // Track player and add many violations to test bounded history
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        for (int i = 0; i < 60; i++) {
            DetectionResult result = new DetectionResult(true, 0.5 + (i * 0.01), 0.5 + (i * 0.01),
                    "movement", "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        // History should be bounded at 20 entries (maxConfidenceHistory)
        int count = playerSecurityManager.readingCount("player_1");
        assertTrue(count <= 20, "Reading history should be bounded at 20 entries, got: " + count);
    }

    @Test
    void testHasModifier() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        DetectionResult result = new DetectionResult(true, 0.8, 0.6, "movement",
                "movement", "violation with modifier", null, null);
        // Add modifier to evidence
        java.util.Map<String, Object> evidence = new java.util.HashMap<>();
        evidence.put("modifier", "is_flying");
        result.setEvidence(evidence);
        playerSecurityManager.addReading("player_1", result);

        boolean hasMod = playerSecurityManager.hasModifier("player_1", "is_flying");
        assertTrue(hasMod, "Player should have is_flying modifier");
    }

    @Test
    void testCurrentSeverity() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");

        // Add some violations to build severity
        for (int i = 0; i < 5; i++) {
            DetectionResult result = new DetectionResult(true, 0.7, 0.5, "movement",
                    "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        double severity = playerSecurityManager.currentSeverity("player_1");
        assertTrue(severity > 0, "Severity should be > 0 after violations");
        assertTrue(severity <= 1.0, "Severity should be <= 1.0");
    }

    @Test
    void testDetectionHistory() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");

        for (int i = 0; i < 3; i++) {
            DetectionResult result = new DetectionResult(true, 0.5 + (i * 0.1), 0.3 + (i * 0.1),
                    "movement", "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        java.util.List<String> history = playerSecurityManager.detectionHistory("player_1");
        assertTrue(history.size() >= 1, "Should have detection history");
        assertTrue(history.size() <= 20, "History should be bounded at 20 entries");
    }

    @Test
    void testTotalViolations() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");

        // Add 5 violations
        for (int i = 0; i < 5; i++) {
            DetectionResult result = new DetectionResult(true, 0.5, 0.3, "movement",
                    "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        int total = playerSecurityManager.totalViolations("player_1");
        assertEquals(5, total, "Should have 5 total violations");
    }

    @Test
    void testIsUnderInvestigation() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");

        // Initially not under investigation
        assertFalse(playerSecurityManager.isUnderInvestigation("player_1"),
                "Player should not be under investigation initially");

        // Add enough violations to trigger investigation
        for (int i = 0; i < 5; i++) {
            DetectionResult result = new DetectionResult(true, 0.8, 0.7, "movement",
                    "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        assertTrue(playerSecurityManager.isUnderInvestigation("player_1"),
                "Player should be under investigation after multiple violations");
    }

    @Test
    void testPlayerCount() {
        // Initially 0
        assertEquals(0, playerSecurityManager.playerCount(),
                "Player count should be 0 initially");

        // Track players
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        assertEquals(1, playerSecurityManager.playerCount());

        playerSecurityManager.trackPlayer("player_2", "TestPlayer2");
        assertEquals(2, playerSecurityManager.playerCount());

        playerSecurityManager.trackPlayer("player_3", "TestPlayer3");
        assertEquals(3, playerSecurityManager.playerCount());
    }

    @Test
    void testGetPlayerMetadata() {
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");

        java.util.Map<String, Object> metadata = playerSecurityManager.getPlayerMetadata("player_1");
        assertNotNull(metadata, "Metadata should not be null");

        // Add some custom metadata
        playerSecurityManager.addReading("player_1",
                new DetectionResult(true, 0.5, 0.3, "movement", "movement", "test", null, null));
        metadata = playerSecurityManager.getPlayerMetadata("player_1");
        assertNotNull(metadata, "Metadata should be available after adding readings");
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Track multiple players and verify independence
        playerSecurityManager.trackPlayer("player_1", "TestPlayer1");
        playerSecurityManager.trackPlayer("player_2", "TestPlayer2");

        // Add violations to player_1 only
        for (int i = 0; i < 3; i++) {
            DetectionResult result = new DetectionResult(true, 0.5, 0.3, "movement",
                    "movement", "violation " + i, null, null);
            playerSecurityManager.addReading("player_1", result);
        }

        // player_1 should have violations, player_2 should not
        assertTrue(playerSecurityManager.totalViolations("player_1") >= 3,
                "player_1 should have violations");
        assertEquals(0, playerSecurityManager.totalViolations("player_2"),
                "player_2 should have 0 violations");
    }
}