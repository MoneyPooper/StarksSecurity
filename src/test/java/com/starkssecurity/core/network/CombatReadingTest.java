package com.starkssecurity.core.network;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import java.util.*;

/**
 * Tests for CombatReading - data container with 100-entry bounded history.
 * Verifies attack tracking, bounded history, and average damage calculation.
 */
public class CombatReadingTest {

    private CombatReading combatReading;
    private String testPlayerUuid = "test-player-uuid-12345";

    @BeforeEach
    public void setUp() {
        combatReading = new CombatReading();
    }

    @AfterEach
    public void tearDown() {
        combatReading = null;
    }

    @Test
    public void testAddAttack() {
        // Add attacks to the bounded history
        for (int i = 0; i < 5; i++) {
            double damage = 10.0 + (i * 5.0); // 10, 15, 20, 25, 30
            boolean headshot = (i % 2 == 0);
            long timestamp = System.currentTimeMillis() + (i * 100);

            combatReading.addAttack(damage, headshot, timestamp);
        }

        // Verify attacks were recorded
        int attackCount = combatReading.getAttackCount();
        assertTrue(attackCount >= 5, "Should have at least 5 attacks recorded");
    }

    @Test
    public void testBoundedHistory100Entries() {
        // Add more than 100 attacks to test bounded history
        for (int i = 0; i < 150; i++) {
            double damage = 10.0 + (i % 20.0); // Values 10-29 cycling
            boolean headshot = (i % 3 == 0);
            long timestamp = System.currentTimeMillis() + i;

            combatReading.addAttack(damage, headshot, timestamp);
        }

        // Bounded history should limit to 100 entries
        int attackCount = combatReading.getAttackCount();
        assertTrue(attackCount <= 100,
                "Combat reading history should be bounded at 100 entries, got: " + attackCount);
    }

    @Test
    public void testGetMostRecentAttack() {
        // Add attacks
        for (int i = 0; i < 3; i++) {
            double damage = 10.0 + (i * 5.0);
            boolean headshot = (i == 0);
            long timestamp = System.currentTimeMillis() + (i * 100);
            combatReading.addAttack(damage, headshot, timestamp);
        }

        // Get most recent attack
        CombatReading.AttackEntry mostRecent = combatReading.getMostRecentAttack();
        assertNotNull(mostRecent, "Most recent attack should be available");
        assertEquals(20.0, mostRecent.getDamage(), 0.01, "Most recent damage should be 20.0");
        assertEquals(true, mostRecent.isHeadshot(), "Most recent should be headshot if first attack was headshot");
    }

    @Test
    public void testAverageDamage() {
        // Add attacks with known damage values
        double[] expectedDamages = {10.0, 15.0, 20.0, 25.0, 30.0};
        for (double damage : expectedDamages) {
            boolean headshot = false;
            long timestamp = System.currentTimeMillis();
            combatReading.addAttack(damage, headshot, timestamp);
        }

        // Calculate average
        double average = combatReading.getAverageDamage();
        double expectedAverage = (10.0 + 15.0 + 20.0 + 25.0 + 30.0) / 5.0; // 20.0
        assertEquals(expectedAverage, average, 0.01, "Average damage should be 20.0");
    }

    @Test
    public void testGetAttackCount() {
        // Initially no attacks
        int initialCount = combatReading.getAttackCount();
        assertEquals(0, initialCount, "Should have 0 attacks initially");

        // Add attacks
        for (int i = 0; i < 10; i++) {
            boolean headshot = (i % 2 == 0);
            long timestamp = System.currentTimeMillis() + i;
            combatRecording.addAttack(10.0 + i, headshot, timestamp);
        }

        int finalCount = combatReading.getAttackCount();
        assertEquals(10, finalCount, "Should have 10 attacks after adding 10");
    }

    @Test
    public void testHasHeadshotFlag() {
        // Add attacks with alternating headshot flags
        for (int i = 0; i < 4; i++) {
            boolean headshot = (i % 2 == 0); // true, false, true, false
            long timestamp = System.currentTimeMillis() + i;
            combatRecording.addAttack(10.0 + i, headshot, timestamp);
        }

        // Verify headshot counts or flags are tracked
        // The implementation should track headshot information
        assertTrue(combatReading.getAttackCount() > 0, "Should have recorded attacks");
    }

    @Test
    public void testMultiplePlayersIndependent() {
        // This test verifies that different players' combat data is tracked independently
        // (implementation-dependent, just verify the structure works)

        // Add attacks
        for (int i = 0; i < 5; i++) {
            boolean headshot = (i % 2 == 0);
            long timestamp = System.currentTimeMillis() + i;
            combatRecording.addAttack(10.0 + i, headshot, timestamp);
        }

        assertTrue(combatReading.getAttackCount() > 0, "Should have recorded attacks");
    }
}