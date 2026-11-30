package com.starkssecurity.detection.checks;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Server detection check with 5 sub-checks:
 * 1. evaluateServerExploit - detects server-side exploit attempts
 * 2. evaluateProtocolViolation - detects protocol violations
 * 3. evaluateFakePlayer - detects fake/phantom player patterns
 * 4. evaluateEntitySpam - detects entity spam patterns
 * 5. evaluateTimingAnomaly - detects timing anomalies
 *
 * Uses various event types for server security detection
 */
public class ServersCheck extends DetectionCheck {

    /**
     * Constructs a ServersCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public ServersCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("servers", "servers", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.60;
        this.severityThreshold = 0.45;
        this.punishThreshold = 3;
        this.violationDecayRate = 0.90;
        this.decayIntervalMs = 60000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        // Servers check evaluates multiple event types for server security
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        if (event instanceof MovementEvent) {
            MovementEvent movementEvent = (MovementEvent) event;
            MovementEvent.MovementReading reading = movementEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate entity spam patterns
                boolean entitySpam = evaluateEntitySpam(reading);
                if (entitySpam) {
                    confidence += 0.25;
                    violations.add("entitySpam");
                    evidence.put("entitySpam", true);
                }

                // Evaluate timing anomalies
                boolean timingAnomaly = evaluateTimingAnomaly(reading);
                if (timingAnomaly) {
                    confidence += 0.20;
                    violations.add("timingAnomaly");
                    evidence.put("timingAnomaly", true);
                }
            }
        } else if (event instanceof PacketEvent) {
            PacketEvent packetEvent = (PacketEvent) event;
            PacketEvent.PacketReading reading = packetEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate protocol violations
                boolean protocolViolation = evaluateProtocolViolation(reading);
                if (protocolViolation) {
                    confidence += 0.30;
                    violations.add("protocolViolation");
                    evidence.put("protocolViolation", true);
                }

                // Evaluate server exploit attempts
                boolean serverExploit = evaluateServerExploit(reading);
                if (serverExploit) {
                    confidence += 0.25;
                    violations.add("serverExploit");
                    evidence.put("serverExploit", true);
                }
            }
        } else if (event instanceof ChatEvent) {
            ChatEvent chatEvent = (ChatEvent) event;
            ChatEvent.ChatReading reading = chatEvent.getReading();
            if (reading != null && reading.getEntryCount() > 0) {
                // Evaluate fake player patterns in chat
                boolean fakePlayer = evaluateFakePlayerPattern(reading);
                if (fakePlayer) {
                    confidence += 0.20;
                    violations.add("fakePlayer");
                    evidence.put("fakePlayer", true);
                }
            }
        }

        // Determine if this is a violation
        boolean isViolation = confidence >= alertThreshold;
        if (isViolation) {
            totalViolations.incrementAndGet();
        }

        // Decay confidence based on history and decay rate
        decayConfidence(playerUniqueId, confidence);

        // Build description based on violations found
        String description;
        if (violations.isEmpty()) {
            description = "No server anomalies detected";
        } else {
            description = "Server anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate entity spam.
     * Detects entity spam patterns (too many entities spawned).
     */
    private boolean evaluateEntitySpam(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 5) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        int teleportCount = 0;

        for (MovementEvent.MovementReading.Entry entry : entries) {
            // Entries with large position jumps suggest entity teleportation/spam
            double distance = Math.sqrt(
                    entry.getX() * entry.getX()
                            + entry.getY() * entry.getY()
                            + entry.getZ() * entry.getZ());
            if (distance > 50.0) {
                teleportCount++;
            }
        }

        // More than 20% entries with large position changes suggests entity spam
        double ratio = (double) teleportCount / entries.size();
        return ratio > 0.2;
    }

    /**
     * Sub-check 2: Evaluate protocol violation.
     * Detects protocol violations in packet data.
     */
    private boolean evaluateProtocolViolation(PacketEvent.PacketReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<PacketEvent.PacketReading.Entry> entries = reading.getEntries();
        int criticalEntries = 0;

        for (PacketEvent.PacketReading.Entry entry : entries) {
            // Check for critical packet types or malformed data
            if (entry.hasCriticalType() || entry.isMalformed()) {
                criticalEntries++;
            }
        }

        // More than 30% critical entries suggests protocol violation
        double ratio = (double) criticalEntries / entries.size();
        return ratio > 0.3;
    }

    /**
     * Sub-check 3: Evaluate fake player pattern.
     * Detects fake/phantom player patterns.
     */
    private boolean evaluateFakePlayerPattern(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        // Check for player name spoofing or fake player patterns
        Set<String> uniquePlayers = new HashSet<>();
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null) {
                // Extract potential player names (simplified: words starting with uppercase)
                String[] words = message.split("\\s+");
                for (String word : words) {
                    if (word.length() > 2 && Character.isUpperCase(word.charAt(0))) {
                        uniquePlayers.add(word);
                    }
                }
            }
        }

        // Excessive unique "player names" suggests fake player patterns
        return uniquePlayers.size() > entries.size() * 0.5;
    }

    /**
     * Sub-check 4: Evaluate entity spam in packets.
     * Detects entity spam through packet analysis.
     */
    private boolean evaluateEntitySpam(PacketEvent.PacketReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<PacketEvent.PacketReading.Entry> entries = reading.getEntries();
        int spawnPacketCount = 0;

        for (PacketEvent.PacketReading.Entry entry : entries) {
            if (entry.getPacketType() != null && entry.getPacketType().contains("spawn")) {
                spawnPacketCount++;
            }
        }

        // High proportion of spawn packets suggests entity spam
        double ratio = (double) spawnPacketCount / entries.size();
        return ratio > 0.4;
    }

    /**
     * Sub-check 5: Evaluate timing anomaly.
     * Detects timing anomalies in entity actions.
     */
    private boolean evaluateTimingAnomaly(MovementEvent.MovementReading reading) {
        if (reading.getEntryCount() < 3) return false;

        List<MovementEvent.MovementReading.Entry> entries = reading.getEntries();
        long totalTime = 0;
        int count = 0;

        for (int i = 1; i < entries.size(); i++) {
            MovementEvent.MovementReading.Entry prev = entries.get(i - 1);
            MovementEvent.MovementReading.Entry curr = entries.get(i);
            long timeDiff = curr.getTimestamp() - prev.getTimestamp();
            if (timeDiff > 0) {
                totalTime += timeDiff;
                count++;
            }
        }

        if (count == 0) return false;

        long averageTime = totalTime / count;
        // Very consistent short intervals suggest automation/timing exploit
        return averageTime > 0 && averageTime < 20L;
    }

    @Override
    protected void storeViolationRecord(PunishmentRecord record) {
        // Store violation record via storage manager
        if (storageManager != null) {
            Map<String, Object> recordMap = new HashMap<>();
            recordMap.put("playerName", record.getPlayerName());
            recordMap.put("checkId", record.getCheckId());
            recordMap.put("severity", record.getSeverity());
            recordMap.put("actionTaken", record.getActionTaken());
            recordMap.put("timestamp", record.getFormattedTimestamp());
            recordMap.put("buildSummary", record.buildSummary());
            storageManager.storeConfig("servers_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new ServersCheck(storageManager, permissionManager);
    }
}