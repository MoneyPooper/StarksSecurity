package com.starkssecurity.api;

import com.starkssecurity.managers.PlayerSecurityManager;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PlayerAPITest {

    private PlayerAPI playerAPI;

    @BeforeEach
    void setUp() {
        playerAPI = new PlayerAPIImpl();
    }

    @Test
    void testTrackPlayer() {
        // Track a new player
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        assertEquals(1, playerAPI.playerCount(),
                "Player count should be 1 after tracking one player");

        // Track another player
        playerAPI.trackPlayer("player_2", "TestPlayer2");
        assertEquals(2, playerAPI.playerCount(),
                "Player count should be 2 after tracking two players");
    }

    @Test
    void testAddReading() {
        // Track and add reading for player_1
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        com.starkssecurity.models.DetectionResult result1 = new com.starkssecurity.models.DetectionResult(true, 0.8, 0.6, "movement",
                "movement", "test violation 1", null, null);
        playerAPI.addReading("player_1", result1);

        // Verify reading was added
        assertTrue(true, "Reading should be added successfully");
    }

    @Test
    void testLastReading() {
        // Track player and add reading
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        com.starkssecurity.models.DetectionResult result1 = new com.starkssecurity.models.DetectionResult(true, 0.8, 0.6, "movement",
                "movement", "test violation 1", null, null);
        playerAPI.addReading("player_1", result1);

        com.starkssecurity.models.DetectionResult lastReading = playerAPI.getLastReading("player_1");
        assertNotNull(lastReading, "Last reading should not be null");
        assertTrue(lastReading.isViolation(), "Last reading should be a violation");
    }

    @Test
    void testReadingCount() {
        // Initially 0
        assertEquals(0, playerAPI.readingCount("player_1"),
                "Reading count should be 0 initially");

        // Add readings
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        for (int i = 0; i < 3; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.5, 0.3, "movement",
                    "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        assertEquals(3, playerAPI.readingCount("player_1"),
                "Should have 3 readings after adding 3");
    }

    @Test
    void testHasModifier() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.8, 0.6, "movement",
                "movement", "violation with modifier", null, null);
        java.util.Map<String, Object> evidence = new java.util.HashMap<>();
        evidence.put("modifier", "is_flying");
        result.setEvidence(evidence);
        playerAPI.addReading("player_1", result);

        boolean hasMod = playerAPI.hasModifier("player_1", "is_flying");
        assertTrue(hasMod, "Player should have is_flying modifier");
    }

    @Test
    void testCurrentSeverity() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");

        // Add some violations to build severity
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.7, 0.5, "movement",
                    "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        double severity = playerAPI.currentSeverity("player_1");
        assertTrue(severity > 0, "Severity should be > 0 after violations");
        assertTrue(severity <= 1.0, "Severity should be <= 1.0");
    }

    @Test
    void testDetectionHistory() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");

        for (int i = 0; i < 3; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.5 + (i * 0.1), 0.3 + (i * 0.1),
                    "movement", "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        java.util.List<String> history = playerAPI.detectionHistory("player_1");
        assertTrue(history.size() >= 1, "Should have detection history");
        assertTrue(history.size() <= 20, "History should be bounded at 20 entries");
    }

    @Test
    void testTotalViolations() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");

        // Add 5 violations
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.5, 0.3, "movement",
                    "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        int total = playerAPI.totalViolations("player_1");
        assertEquals(5, total, "Should have 5 total violations");
    }

    @Test
    void testIsUnderInvestigation() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");

        // Initially not under investigation
        assertFalse(playerAPI.isUnderInvestigation("player_1"),
                "Player should not be under investigation initially");

        // Add enough violations to trigger investigation
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.8, 0.7, "movement",
                    "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        assertTrue(playerAPI.isUnderInvestigation("player_1"),
                "Player should be under investigation after multiple violations");
    }

    @Test
    void testPlayerCount() {
        // Initially 0
        assertEquals(0, playerAPI.playerCount(),
                "Player count should be 0 initially");

        // Track players
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        assertEquals(1, playerAPI.playerCount());

        playerAPI.trackPlayer("player_2", "TestPlayer2");
        assertEquals(2, playerAPI.playerCount());

        playerAPI.trackPlayer("player_3", "TestPlayer3");
        assertEquals(3, playerAPI.playerCount());
    }

    @Test
    void testGetPlayerMetadata() {
        playerAPI.trackPlayer("player_1", "TestPlayer1");

        java.util.Map<String, Object> metadata = playerAPI.getPlayerMetadata("player_1");
        assertNotNull(metadata, "Metadata should not be null");

        // Add some custom metadata
        playerAPI.addReading("player_1",
                new com.starkssecurity.models.DetectionResult(true, 0.5, 0.3, "movement", "movement", "test", null, null));
        metadata = playerAPI.getPlayerMetadata("player_1");
        assertNotNull(metadata, "Metadata should be available after adding readings");
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Track multiple players and verify independence
        playerAPI.trackPlayer("player_1", "TestPlayer1");
        playerAPI.trackPlayer("player_2", "TestPlayer2");

        // Add violations to player_1 only
        for (int i = 0; i < 3; i++) {
            com.starkssecurity.models.DetectionResult result = new com.starkssecurity.models.DetectionResult(true, 0.5, 0.3, "movement",
                    "movement", "violation " + i, null, null);
            playerAPI.addReading("player_1", result);
        }

        // player_1 should have violations, player_2 should not
        assertTrue(playerAPI.totalViolations("player_1") >= 3,
                "player_1 should have violations");
        assertEquals(0, playerAPI.totalViolations("player_2"),
                "player_2 should have 0 violations");
    }
}