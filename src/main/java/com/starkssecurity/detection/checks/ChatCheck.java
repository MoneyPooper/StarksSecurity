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
 * Chat detection check with 5 sub-checks:
 * 1. evaluateSuspiciousLinks - detects links to suspicious websites
 * 2. evaluateSpamDetection - detects chat spam patterns
 * 3. evaluateCommandSpam - detects command spam
 * 4. evaluateThreateningContent - detects threatening or harmful content
 * 5. evaluateEncryptedPatterns - detects encrypted/obfuscated patterns
 *
 * Configuration: alertThreshold 0.65, severityThreshold 0.50, punishThreshold 5,
 * violationDecayRate 0.88, decayIntervalMs 15000
 */
public class ChatCheck extends DetectionCheck {

    /**
     * Constructs a ChatCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public ChatCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("chat", "chat", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.65;
        this.severityThreshold = 0.50;
        this.punishThreshold = 5;
        this.violationDecayRate = 0.88;
        this.decayIntervalMs = 15000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        if (!(event instanceof ChatEvent)) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "Invalid event type: expected ChatEvent, got " + (event != null ? event.getClass().getSimpleName() : "null"), new HashMap<>());
        }

        ChatEvent chatEvent = (ChatEvent) event;
        ChatEvent.ChatReading reading = chatEvent.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "No chat reading available", new HashMap<>());
        }

        incrementEvaluations();
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        // Sub-check 1: evaluateSuspiciousLinks
        boolean suspiciousLinks = evaluateSuspiciousLinks(reading);
        if (suspiciousLinks) {
            confidence += 0.25;
            violations.add("suspiciousLinks");
            evidence.put("suspiciousLinks", true);
        }

        // Sub-check 2: evaluateSpamDetection
        boolean spamDetection = evaluateSpamDetection(reading);
        if (spamDetection) {
            confidence += 0.25;
            violations.add("spamDetection");
            evidence.put("spamDetection", true);
        }

        // Sub-check 3: evaluateCommandSpam
        boolean commandSpam = evaluateCommandSpam(reading);
        if (commandSpam) {
            confidence += 0.2;
            violations.add("commandSpam");
            evidence.put("commandSpam", true);
        }

        // Sub-check 4: evaluateThreateningContent
        boolean threateningContent = evaluateThreateningContent(reading);
        if (threateningContent) {
            confidence += 0.15;
            violations.add("threateningContent");
            evidence.put("threateningContent", true);
        }

        // Sub-check 5: evaluateEncryptedPatterns
        boolean encryptedPatterns = evaluateEncryptedPatterns(reading);
        if (encryptedPatterns) {
            confidence += 0.15;
            violations.add("encryptedPatterns");
            evidence.put("encryptedPatterns", true);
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
            description = "No chat anomalies detected";
        } else {
            description = "Chat anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate suspicious links.
     * Detects links to potentially malicious websites.
     */
    private boolean evaluateSuspiciousLinks(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.isEmpty()) return false;

        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null && (message.contains("http://") || message.contains("https://")
                    || message.contains("discord.gg") || message.contains("bit.ly"))) {
                // Check for known malicious patterns
                if (message.contains("exec") || message.contains("eval")
                        || message.contains("exploit") || message.contains("hack")) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Sub-check 2: Evaluate spam detection.
     * Detects chat spam patterns (repeated messages, rapid firing).
     */
    private boolean evaluateSpamDetection(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        // Count unique messages
        Set<String> uniqueMessages = new HashSet<>();
        for (ChatEvent.ChatReading.Entry entry : entries) {
            uniqueMessages.add(entry.getMessage() != null ? entry.getMessage() : "");
        }

        // If very few unique messages out of many total, it's spam
        double uniquenessRatio = (double) uniqueMessages.size() / entries.size();
        return uniquenessRatio < 0.3;
    }

    /**
     * Sub-check 3: Evaluate command spam.
     * Detects excessive command usage in chat.
     */
    private boolean evaluateCommandSpam(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        int commandCount = 0;
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null && message.startsWith("/")) {
                commandCount++;
            }
        }

        // More than 50% commands suggests command spam
        double ratio = (double) commandCount / entries.size();
        return ratio > 0.5;
    }

    /**
     * Sub-check 4: Evaluate threatening content.
     * Detects threatening or harmful messages.
     */
    private boolean evaluateThreateningContent(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.isEmpty()) return false;

        String threateningKeywords = "kill@die@murder@harm@attack@weapon@bomb@explosive";
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null) {
                String lowerMsg = message.toLowerCase();
                // Check for keywords separated by @
                for (String keyword : threateningKeywords.split("@")) {
                    if (lowerMsg.contains(keyword.toLowerCase())) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Sub-check 5: Evaluate encrypted patterns.
     * Detects obfuscated or encrypted message patterns.
     */
    private boolean evaluateEncryptedPatterns(ChatEvent.ChatReading reading) {
        List<ChatEvent.ChatReading.Entry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        // Check for base64-like patterns or other obfuscation
        int obfuscatedCount = 0;
        for (ChatEvent.ChatReading.Entry entry : entries) {
            String message = entry.getMessage();
            if (message != null) {
                // Base64-like: only alphanumeric + /+= characters, long length
                if (message.length() >= 20 && message.matches("[A-Za-z0-9+/=]+")) {
                    obfuscatedCount++;
                }
                // Unicode escape patterns
                else if (message.contains("\\u") || message.contains("\\x")) {
                    obfuscatedCount++;
                }
            }
        }

        // More than 2 obfuscated messages out of many suggests encryption
        double ratio = (double) obfuscatedCount / entries.size();
        return ratio > 0.2;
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
            storageManager.storeConfig("chat_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new ChatCheck(storageManager, permissionManager);
    }
}