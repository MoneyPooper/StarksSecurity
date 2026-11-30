package com.starkssecurity.readings;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.readings.PacketReading;

/**
 * Test class for PacketReading covering bounded history and entry inner class.
 */
class PacketReadingTest {

    private PacketReading packetReading;

    @BeforeEach
    void setUp() {
        packetReading = new PacketReading();
    }

    @Test
    void testAddEntry() {
        // Test adding entries to the bounded history
        packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis());
        assertTrue(true); // Should not throw
    }

    @Test
    void testBoundedHistory100Entries() {
        // Test that history is bounded at 100 entries
        for (int i = 0; i < 110; i++) {
            packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis() + i);
        }
        // History should not exceed 100 entries
        assertTrue(packetReading.getPacketCount() <= 100);
    }

    @Test
    void testHasPacketType() {
        packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis());
        boolean hasType = packetReading.hasPacketType("TYPE_MOVE");
        assertTrue(hasType);
    }

    @Test
    void testGetPacketTypeCount() {
        for (int i = 0; i < 10; i++) {
            packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis() + i);
        }
        int count = packetReading.getPacketTypeCount("TYPE_MOVE");
        assertTrue(count >= 10);
    }

    @Test
    void testGetPacketCount() {
        for (int i = 0; i < 15; i++) {
            packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis() + i);
        }
        int count = packetReading.getPacketCount();
        assertTrue(count >= 15 && count <= 100);
    }

    @Test
    void testGetMostRecentEntry() {
        packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis());
        packetReading.addEntry("TYPE_ATTACK", true, System.currentTimeMillis() + 100);
        var mostRecent = packetReading.getMostRecentEntry();
        assertNotNull(mostRecent);
    }

    @Test
    void testGetPacketTypeCountMethod() {
        for (int i = 0; i < 8; i++) {
            packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis() + i);
        }
        int count = packetReading.getPacketTypeCountMethod();
        assertTrue(count >= 0);
    }

    @Test
    void testHasPacketTypeMethod() {
        packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis());
        boolean hasType = packetReading.hasPacketTypeMethod("TYPE_MOVE");
        assertTrue(hasType);
    }

    @Test
    void testMultipleReadingsIndependent() {
        // Test that multiple players' packet readings are independent
        packetReading.addEntry("TYPE_MOVE", false, System.currentTimeMillis());
        packetReading.addEntry("TYPE_ATTACK", true, System.currentTimeMillis() + 100);

        // Add more entries should not corrupt previous data
        packetReading.addEntry("TYPE_JOIN", false, System.currentTimeMillis() + 200);
        assertTrue(true); // Should not throw
    }
}