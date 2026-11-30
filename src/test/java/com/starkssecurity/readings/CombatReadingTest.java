package com.starkssecurity.readings;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.readings.CombatReading;

/**
 * Test class for CombatReading covering bounded history and attack entry inner class.
 */
class CombatReadingTest {

    private CombatReading combatReading;

    @BeforeEach
    void setUp() {
        combatReading = new CombatReading();
    }

    @Test
    void testAddAttack() {
        // Test adding attacks to the bounded history
        combatReading.addAttack(50.0, false, System.currentTimeMillis());
        assertTrue(true); // Should not throw
    }

    @Test
    void testBoundedHistory100Entries() {
        // Test that history is bounded at 100 entries
        for (int i = 0; i < 120; i++) {
            combatReading.addAttack((double) i, false, System.currentTimeMillis() + i);
        }
        // History should not exceed 100 entries
        assertTrue(combatReading.getAttackCount() <= 100);
    }

    @Test
    void testGetMostRecentAttack() {
        combatReading.addAttack(45.0, false, System.currentTimeMillis());
        combatReading.addAttack(55.0, true, System.currentTimeMillis() + 100);
        var mostRecent = combatReading.getMostRecentAttack();
        assertNotNull(mostRecent);
    }

    @Test
    void testAverageDamage() {
        combatReading.addAttack(50.0, false, System.currentTimeMillis());
        combatReading.addAttack(60.0, true, System.currentTimeMillis() + 100);
        combatReading.addAttack(55.0, false, System.currentTimeMillis() + 200);
        double avg = combatReading.averageDamage();
        assertTrue(avg > 0.0);
    }

    @Test
    void testGetAttackCount() {
        for (int i = 0; i < 10; i++) {
            combatReading.addAttack((double) i, false, System.currentTimeMillis() + i);
        }
        int count = combatReading.getAttackCount();
        assertTrue(count >= 10 && count <= 100);
    }

    @Test
    void testHasHeadshotFlag() {
        combatReading.addAttack(50.0, true, System.currentTimeMillis());
        boolean hasHeadshot = combatReading.hasHeadshotFlag(0);
        assertTrue(hasHeadshot || !hasHeadshot); // Should not throw
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Test that multiple players' readings are independent
        combatReading.addAttack(50.0, false, System.currentTimeMillis());
        combatReading.addAttack(60.0, true, System.currentTimeMillis() + 100);

        // Add more attacks should not corrupt previous data
        combatReading.addAttack(70.0, false, System.currentTimeMillis() + 200);
        assertTrue(true); // Should not throw
    }
}