package com.starkssecurity.readings;

import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class ChatReadingTest {

    private com.starkssecurity.core.network.ChatEvent chatEvent;

    @BeforeEach
    void setUp() {
        chatEvent = new com.starkssecurity.core.network.ChatEvent();
    }

    @Test
    void testAddMessage() {
        com.starkssecurity.core.network.ChatEvent.Entry entry = chatEvent.new Entry();
        entry.setMessage("Hello, world!");
        entry.setMessageType("chat");
        chatEvent.addMessage(entry);

        assertEquals(1, chatEvent.getEntryCount(),
                "Should have 1 entry after adding message");
    }

    @Test
    void testBoundedHistory100Entries() {
        // Add more than 100 entries to test bounded history
        for (int i = 0; i < 110; i++) {
            com.starkssecurity.core.network.ChatEvent.Entry entry = chatEvent.new Entry();
            entry.setMessage("message " + i);
            entry.setMessageType("chat");
            chatEvent.addMessage(entry);
        }
        // History should be bounded at 100 entries
        assertTrue(chatEvent.getEntryCount() <= 100,
                "History should be bounded at 100 entries, got: " + chatEvent.getEntryCount());
    }

    @Test
    void testGetMessageTypes() {
        chatEvent.addMessage("Hello");
        chatEvent.addMessage("World");
        chatEvent.addMessage("Test");

        java.util.List<String> types = chatEvent.getMessageTypes();
        assertNotNull(types, "Message types should not be null");
        assertTrue(types.size() >= 1, "Should have at least 1 message type");
    }

    @Test
    void testGetMessageTypeCount() {
        chatEvent.addMessage("spam");
        chatEvent.addMessage("Hello");
        chatEvent.addMessage("spam");

        int spamCount = chatEvent.getMessageTypeCount("spam");
        assertEquals(2, spamCount, "Should have 2 spam messages");
    }

    @Test
    void testGetPacketCount() {
        assertEquals(0, chatEvent.getMessageCount(), "New event should have 0 messages");

        chatEvent.addMessage("test");
        assertEquals(1, chatEvent.getMessageCount(), "Should have 1 message after add");
    }

    @Test
    void testGetMostRecentEntry() {
        chatEvent.addMessage("first");
        chatEvent.addMessage("second");
        chatEvent.addMessage("third");

        var mostRecent = chatEvent.getMostRecentEntry();
        assertNotNull(mostRecent, "Most recent entry should not be null");
        assertEquals("third", mostRecent.getMessage(), "Most recent should be third");
    }

    @Test
    void testHasPacketTypeMethod() {
        // Note: ChatReading uses message types, not packet types
        // This tests the method exists and works
        java.util.List<String> types = chatEvent.getMessageTypes();
        assertTrue(types.contains("chat"), "Should have chat message type");
    }

    @Test
    void testMultipleReadingsWithModifiers() {
        // Add multiple readings with different message types
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.core.network.ChatEvent.Entry entry = chatEvent.new Entry();
            entry.setMessage("message " + i);
            entry.setMessageType("chat");
            chatEvent.addMessage(entry);
        }

        assertEquals(5, chatEvent.getEntryCount(), "Should have 5 entries");
        assertTrue(chatEvent.hasPacketTypeMethod("chat"),
                "Should have chat message type modifier");
    }

    @Test
    void testAverageMessageLength() {
        chatEvent.addMessage("Hi");
        chatEvent.addMessage("Hello world");
        chatEvent.addMessage("Hey");

        double avgLength = chatEvent.getAverageMessageLength();
        assertTrue(avgLength > 0, "Average message length should be > 0");
        // (2 + 11 + 3) / 3 = 16 / 3 ≈ 5.33
        assertTrue(avgLength >= 5.0 && avgLength <= 6.0,
                "Average message length should be around 5.33, got: " + avgLength);
    }
}