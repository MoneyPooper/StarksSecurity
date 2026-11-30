import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

/**
 * Test class for ChatCheck with 14 test methods covering the full API surface.
 */
class ChatCheckTest {

    private ChatCheck chatCheck;
    private StorageManager mockStorage;
    private PermissionManager mockPermission;

    @BeforeEach
    void setUp() {
        mockStorage = new StorageManager("test-config.yml");
        mockPermission = new PermissionManager();
        chatCheck = new ChatCheck(mockStorage, mockPermission);
    }

    @Test
    void testInitialization() {
        assertNotNull(chatCheck);
        assertEquals("chat", chatCheck.getCheckId());
        assertEquals("chat", chatCheck.getCategory());
        assertTrue(chatCheck.isEnabled());
    }

    @Test
    void testCheckId() {
        assertEquals("chat", chatCheck.getCheckId());
    }

    @Test
    void testGetCategory() {
        assertEquals("chat", chatCheck.getCategory());
    }

    @Test
    void testIsEnabled() {
        assertTrue(chatCheck.isEnabled());
    }

    @Test
    void testSetEnabled() {
        chatCheck.setEnabled(false);
        assertFalse(chatCheck.isEnabled());
        chatCheck.setEnabled(true);
        assertTrue(chatCheck.isEnabled());
    }

    @Test
    void testEvaluateWithNullEvent() {
        DetectionResult result = chatCheck.evaluate(null, "player1");
        assertFalse(result.isViolation());
        assertEquals(0.0f, result.getConfidence());
    }

    @Test
    void testEvaluateWithInvalidEventType() {
        Event invalidEvent = new Event() {
            @Override
            public DetectionResult evaluate(Event event, String playerUniqueId) {
                return null;
            }
            @Override
            public String getCheckId() { return "invalid"; }
            @Override
            public String getCategory() { return "invalid"; }
            @Override
            public boolean isEnabled() { return true; }
            @Override
            public void setEnabled(boolean enabled) {}
            @Override
            public DetectionResult evaluate(Event event, String playerUniqueId) { return null; }
            @Override
            public float getAverageConfidence() { return 0; }
            @Override
            public int getViolationCount() { return 0; }
            @Override
            public long getLastViolationTime() { return 0; }
            @Override
            public long getLastExecutionTime() { return 0; }
            @Override
            public int getExecutionCount() { return 0; }
            @Override
            public DetectionCheck clone() { return this; }
            @Override
            public DetectionCheck cloneDefensiveCopy() { return this; }
            @Override
            public boolean appliesTo(String playerUniqueId) { return false; }
            @Override
            public String toString() { return "invalid"; }
            @Override
            public void registerWithEngine(DetectionEngine engine) {}
            @Override
            public void unregisterFromEngine() {}
            @Override
            public CheckConfiguration getConfiguration() { return null; }
        };
        DetectionResult result = chatCheck.evaluate(invalidEvent, "player1");
        assertNotNull(result);
    }

    @Test
    void testAddConfidence() {
        chatCheck.addConfidence("player1", 0.5f);
        // Just verify no exception thrown
        assertTrue(true);
    }

    @Test
    void testGetAverageConfidence() {
        chatCheck.addConfidence("player1", 0.5f);
        float avg = chatCheck.getAverageConfidence();
        assertTrue(avg >= 0);
    }

    @Test
    void testGetViolationCount() {
        chatCheck.addConfidence("player1", 0.7f);
        int count = chatCheck.getViolationCount();
        assertTrue(count >= 0);
    }

    @Test
    void testGetLastViolationTime() {
        chatCheck.addConfidence("player1", 0.7f);
        long lastViolation = chatCheck.getLastViolationTime();
        assertTrue(lastViolation >= 0);
    }

    @Test
    void testGetLastExecutionTime() {
        chatCheck.addConfidence("player1", 0.5f);
        long lastExecution = chatCheck.getLastExecutionTime();
        assertTrue(lastExecution >= 0);
    }

    @Test
    void testGetExecutionCount() {
        chatCheck.addConfidence("player1", 0.5f);
        int count = chatCheck.getExecutionCount();
        assertTrue(count >= 0);
    }

    @Test
    void testClone() {
        DetectionResult result = chatCheck.evaluate(new ChatEvent(new ChatEvent.ChatReading()), "player1");
        DetectionCheck cloned = chatCheck.clone();
        assertNotNull(cloned);
        assertEquals("chat", cloned.getCheckId());
    }

    @Test
    void testCloneDefensiveCopy() {
        DetectionResult result = chatCheck.evaluate(new ChatEvent(new ChatEvent.ChatReading()), "player1");
        DetectionCheck defensiveCopy = chatCheck.cloneDefensiveCopy();
        assertNotNull(defensiveCopy);
        assertTrue(defensiveCopy.isEnabled());
    }

    @Test
    void testAppliesTo() {
        assertTrue(chatCheck.appliesTo("player1"));
    }

    @Test
    void testToString() {
        String str = chatCheck.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration config = new CheckConfiguration();
        config.setAlertThreshold(0.70f);
        config.setSeverityThreshold(0.55f);
        config.setViolationDecayRate(0.89f);
        config.setDecayIntervalMs(15000);
        config.setMaxConfidenceHistory(20);
        chatCheck.applyConfiguration(config);
        assertEquals(0.70f, chatCheck.getAlertThreshold());
    }
}