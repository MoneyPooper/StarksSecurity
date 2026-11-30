package com.starkssecurity.checks;

import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class CombatReadingTest {

    private CombatEvent combatEvent;

    @BeforeEach
    void setUp() {
        combatEvent = new CombatEvent();
    }

    @Test
    void testAddAttack() {
        combatEvent.addAttack(10.0, false); // damage, headshot
        assertEquals(1, combatEvent.getAttackCount(), "Should have 1 attack after adding");
    }

    @Test
    void testBoundedHistory100Entries() {
        // Add more than 100 attacks to test bounded history
        for (int i = 0; i < 110; i++) {
            combatEvent.addAttack(5.0, false);
        }
        // History should be bounded at 100 entries
        assertTrue(combatEvent.getAttackCount() <= 100,
                "History should be bounded at 100 entries, got: " + combatEvent.getAttackCount());
    }

    @Test
    void testGetMostRecentAttack() {
        combatEvent.addAttack(10.0, false);
        combatEvent.addAttack(15.0, true); // headshot
        combatEvent.addAttack(8.0, false);

        var mostRecent = combatEvent.getMostRecentAttack();
        assertNotNull(mostRecent, "Most recent attack should not be null");
        assertEquals(8.0, mostRecent.getDamage(), 0.001, "Damage should be 8.0");
        assertFalse(mostRecent.isHeadshot(), "Most recent should not be headshot");
    }

    @Test
    void testAverageDamage() {
        combatEvent.addAttack(10.0, false);
        combatEvent.addAttack(20.0, true);
        combatEvent.addAttack(15.0, false);

        double avg = combatEvent.averageDamage();
        assertEquals(15.0, avg, 0.001, "Average damage should be 15.0 (10+20+15)/3");
    }

    @Test
    void testGetAttackCount() {
        assertEquals(0, combatEvent.getAttackCount(), "New event should have 0 attacks");

        combatEvent.addAttack(5.0, false);
        assertEquals(1, combatEvent.getAttackCount(), "Should have 1 attack");

        combatEvent.addAttack(5.0, false);
        assertEquals(2, combatEvent.getAttackCount(), "Should have 2 attacks");
    }

    @Test
    void testHasHeadshotFlag() {
        combatEvent.addAttack(5.0, true); // headshot
        assertTrue(combatEvent.hasHeadshotFlag(), "Should have headshot flag");

        combatEvent.addAttack(5.0, false); // not headshot
        assertTrue(combatEvent.hasHeadshotFlag(), "Should still have headshot from previous");
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Test that multiple independent events work correctly
        CombatEvent event1 = new CombatEvent();
        CombatEvent event2 = new CombatEvent();

        event1.addAttack(10.0, false);
        event2.addAttack(20.0, true);

        assertEquals(1, event1.getAttackCount(), "Event 1 should have 1 attack");
        assertEquals(1, event2.getAttackCount(), "Event 2 should have 1 attack");
        assertTrue(event2.hasHeadshotFlag(), "Event 2 should have headshot flag");
        assertFalse(event1.hasHeadshotFlag(), "Event 1 should not have headshot flag");
    }
}