package com.starkssecurity.checks;

import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PacketReadingTest {

    private PacketEvent packetEvent;

    @BeforeEach
    void setUp() {
        packetEvent = new PacketEvent();
    }

    @Test
    void testAddEntry() {
        packetEvent.addEntry("chat");
        assertEquals(1, packetEvent.readingCount());
    }

    @Test
    void testBoundedHistory100Entries() {
        // Add more than 100 entries to test bounded history
        for (int i = 0; i < 110; i++) {
            packetEvent.addEntry("chat");
        }
        // History should be bounded at 100 entries
        assertTrue(packetEvent.readingCount() <= 100,
                "History should be bounded at 100 entries, got: " + packetEvent.readingCount());
    }

    @Test
    void testHasPacketType() {
        packetEvent.addEntry("chat");
        assertTrue(packetEvent.hasPacketType("chat"),
                "Should have chat packet type");
    }

    @Test
    void testGetPacketTypeCount() {
        packetEvent.addEntry("chat");
        packetEvent.addEntry("login");
        packetEvent.addEntry("chat");

        int chatCount = packetEvent.getPacketTypeCount("chat");
        assertEquals(2, chatCount, "Should have 2 chat packets");
    }

    @Test
    void testGetPacketCount() {
        assertEquals(0, packetEvent.getPacketCount(), "New event should have 0 packets");

        packetEvent.addEntry("chat");
        assertEquals(1, packetEvent.getPacketCount(), "Should have 1 packet after add");
    }

    @Test
    void testGetMostRecentEntry() {
        packetEvent.addEntry("login");
        packetEvent.addEntry("chat");

        var mostRecent = packetEvent.getMostRecentEntry();
        assertNotNull(mostRecent, "Most recent entry should not be null");
        assertEquals("chat", mostRecent.getPacketType(), "Most recent should be chat");
    }

    @Test
    void testHasPacketTypeMethod() {
        packetEvent.addEntry("movement");
        assertTrue(packetEvent.hasPacketTypeMethod("movement"),
                "Should have movement packet type method");
    }

    @Test
    void testMultiplePlayersIndependent() {
        // Test that multiple independent events work correctly
        PacketEvent event1 = new PacketEvent();
        PacketEvent event2 = new PacketEvent();

        event1.addEntry("chat");
        event2.addEntry("login");

        assertEquals(1, event1.readingCount(), "Event 1 should have 1 entry");
        assertEquals(1, event2.readingCount(), "Event 2 should have 1 entry");
        assertTrue(event1.hasPacketType("chat"), "Event 1 should have chat");
        assertTrue(event2.hasPacketType("login"), "Event 2 should have login");
    }
}