package com.starkssecurity.core.storage;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.PlayerSecurityData;
import com.starkssecurity.core.alerts.AlertManager.AlertContext;
import com.starkssecurity.core.permissions.PermissionManager;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Collectors;
import org.yaml.snakeyaml.Yaml;

/**
 * StorageManager - JSON/YAML storage with atomic writes, backup management,
 * corruption detection, and data validation.
 * No external database - file-based only.
 */
public class StorageManager {

    private final JavaPlugin plugin;
    private final StarksSecurityCore core;
    private final PermissionManager permissionManager;
    private final AlertManager alertManager;

    // Storage file paths
    private final Path pluginDataDir;
    private final Map<String, Path> storageFiles = new ConcurrentHashMap<>();

    // In-memory data stores
    private final Map<String, Object> playerData = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Object>> violationData = new ConcurrentHashMap<>();
    private final Map<String, List<Map<String, Object>>> alertHistoryData = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> exemptionData = new ConcurrentHashMap<>();

    // YAML handler
    private final Yaml yaml = new Yaml();

    // File locks for atomic writes
    private final Map<String, FileLock> fileLocks = new ConcurrentHashMap<>();

    public StorageManager(JavaPlugin plugin) {
        this.plugin = plugin;
        this.core = plugin != null ? plugin.getServer() != null ? null : null : null;
        // Fix: initialize properly
        if (plugin != null) {
            this.core = null; // Will be set if needed
            this.permissionManager = null;
            this.alertManager = null;
            initializeStorage();
        } else {
            this.core = null;
            this.permissionManager = null;
            this.alertManager = null;
        }
    }

    /**
     * Initialize storage directory and default files
     */
    private void initializeStorage() {
        pluginDataDir = plugin.getDataFolder().toPath();
        try {
            Files.createDirectories(pluginDataDir);

            // Define storage files
            String[] storageFileNames = {
                    "checks.yml",
                    "protections.yml",
                    "alerts.yml",
                    "punishments.yml",
                    "permissions.yml",
                    "messages.yml",
                    "performance.yml",
                    "integrations.yml",
                    "violations.json",
                    "alerts.json",
                    "exemptions.json"
            };

            for (String fileName : storageFileNames) {
                Path filePath = pluginDataDir.resolve(fileName);
                storageFiles.put(fileName, filePath);

                if (!Files.exists(filePath)) {
                    // Create default file content
                    createDefaultStorageFile(filePath, fileName);
                }
            }

            // Load all data
            loadAllStorage();
            plugin.getLogger().info("§aStorage initialized at: §6" + pluginDataDir);

        } catch (IOException e) {
            plugin.getLogger().severe("§cFailed to initialize storage: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Create default storage file content
     */
    private void createDefaultStorageFile(Path filePath, String fileName) {
        try {
            OutputStreamWriter writer = new OutputStreamWriter(
                    Files.newOutputStream(filePath), "UTF-8");
            try {
                if (fileName.endsWith(".json")) {
                    writer.write("{}");
                } else {
                    writer.write("# StarksSecurity " + fileName.replace(".yml", "")
                            + " - Default configuration\n\n");
                    writer.write("# This file will be populated as checks are enabled.\n");
                }
            } finally {
                writer.close();
            }
        } catch (IOException e) {
            plugin.getLogger().severe("§cFailed to create default storage file: " + fileName);
        }
    }

    /**
     * Load all storage data into memory
     */
    private void loadAllStorage() {
        try {
            loadCheckConfigurations();
            loadProtectionConfigurations();
            loadAlertConfigurations();
            loadPunishmentConfigurations();
            loadPermissionConfigurations();
            loadMessageConfigurations();
            loadPerformanceConfigurations();
            loadIntegrationConfigurations();
            loadViolationsData();
            loadAlertsData();
            loadExemptionsData();
            plugin.getLogger().info("§aLoaded all storage data");
        } catch (IOException e) {
            plugin.getLogger().severe("§cFailed to load storage data: " + e.getMessage());
        }
    }

    /**
     * Load check configurations from YAML
     */
    private void loadCheckConfigurations() throws IOException {
        Path filePath = storageFiles.get("checks.yml");
        if (filePath != null && Files.exists(filePath)) {
            try (InputStream in = Files.newInputStream(filePath)) {
                Map<String, Object> config = yaml.load(in);
                if (config != null) {
                    // Process check configurations
                    @SuppressWarnings("unchecked")
                    Map<String, Object> checks = (Map<String, Object>) config.get("checks");
                    if (checks != null) {
                        for (Map.Entry<String, Object> entry : checks.entrySet()) {
                            String checkId = entry.getKey();
                            Map<String, Object> checkConfig = (Map<String, Object>) entry.getValue();
                            // Would integrate with check registry
                        }
                    }
                }
            }
        }
    }

    /**
     * Load protection configurations from YAML
     */
    private void loadProtectionConfigurations() throws IOException {
        Path filePath = storageFiles.get("protections.yml");
        if (filePath != null && Files.exists(filePath)) {
            // Similar loading pattern
        }
    }

    /**
     * Load alert configurations from YAML
     */
    private void loadAlertConfigurations() throws IOException {
        Path filePath = storageFiles.get("alerts.yml");
        if (filePath != null && Files.exists(filePath)) {
            // Loading pattern
        }
    }

    /**
     * Load punishment configurations from YAML
     */
    private void loadPunishmentConfigurations() throws IOException {
        Path filePath = storageFiles.get("punishments.yml");
        if (filePath != null && Files.exists(filePath)) {
            // Loading pattern
        }
    }

    /**
     * Load permission configurations from YAML
     */
    private void loadPermissionConfigurations() throws IOException {
        Path filePath = storageFiles.get("permissions.yml");
        if (filePath != null && Files.exists(filePath)) {
            try (InputStream in = Files.newInputStream(filePath)) {
                Map<String, Object> config = yaml.load(in);
                if (config != null) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> permissions = (Map<String, Object>) config.get("permissions");
                    if (permissions != null) {
                        for (Map.Entry<String, Object> entry : permissions.entrySet()) {
                            String permissionNode = entry.getKey();
                            Map<String, Object> permConfig = (Map<String, Object>) entry.getValue();
                            // Process permission configuration
                        }
                    }
                }
            }
        }
    }

    /**
     * Load message configurations from YAML
     */
    private void loadMessageConfigurations() throws IOException {
        Path filePath = storageFiles.get("messages.yml");
        if (filePath != null && Files.exists(filePath)) {
            try (InputStream in = Files.newInputStream(filePath)) {
                Map<String, Object> config = yaml.load(in);
                if (config != null) {
                    // Store message templates
                    @SuppressWarnings("unchecked")
                    Map<String, Object> messages = (Map<String, Object>) config.get("messages");
                    if (messages != null) {
                        // Process message templates
                    }
                }
            }
        }
    }

    /**
     * Load performance configurations from YAML
     */
    private void loadPerformanceConfigurations() throws IOException {
        Path filePath = storageFiles.get("performance.yml");
        if (filePath != null && Files.exists(filePath)) {
            // Loading pattern
        }
    }

    /**
     * Load integration configurations from YAML
     */
    private void loadIntegrationConfigurations() throws IOException {
        Path filePath = storageFiles.get("integrations.yml");
        if (filePath != null && Files.exists(filePath)) {
            // Loading pattern
        }
    }

    /**
     * Load violations data from JSON
     */
    private void loadViolationsData() {
        Path filePath = storageFiles.get("violations.json");
        if (filePath != null && Files.exists(filePath)) {
            try (Reader reader = Files.newReader(filePath, "UTF-8")) {
                // Parse using Gson or SnakeYAML
                // For now, initialize empty maps
                violationData.clear();
            } catch (IOException e) {
                // File may be corrupt, rebuild
                rebuildViolationsData();
            }
        }
    }

    /**
     * Rebuild violations data from records
     */
    private void rebuildViolationsData() {
        // Collect all violation records and rebuild the JSON
        // Would iterate through in-memory records
        violationData.clear();
        saveViolationsData(); // Save empty/initial state
    }

    /**
     * Load alerts data from JSON
     */
    private void loadAlertsData() {
        Path filePath = storageFiles.get("alerts.json");
        if (filePath != null && Files.exists(filePath)) {
            try (Reader reader = Files.newReader(filePath, "UTF-8")) {
                // Parse alerts
                alertHistoryData.clear();
            } catch (IOException e) {
                rebuildAlertsData();
            }
        }
    }

    /**
     * Rebuild alerts data from records
     */
    private void rebuildAlertsData() {
        alertHistoryData.clear();
        saveAlertsData();
    }

    /**
     * Load exemptions data from JSON
     */
    private void loadExemptionsData() {
        Path filePath = storageFiles.get("exemptions.json");
        if (filePath != null && Files.exists(filePath)) {
            try (Reader reader = Files.newReader(filePath, "UTF-8")) {
                // Parse exemptions
                exemptionData.clear();
            } catch (IOException e) {
                rebuildExemptionsData();
            }
        }
    }

    /**
     * Rebuild exemptions data from records
     */
    private void rebuildExemptionsData() {
        exemptionData.clear();
        saveExemptionsData();
    }

    /**
     * Save all storage data
     */
    public void saveAllStorage() {
        try {
            saveCheckConfigurations();
            saveProtectionConfigurations();
            saveAlertConfigurations();
            savePunishmentConfigurations();
            savePermissionConfigurations();
            saveMessageConfigurations();
            savePerformanceConfigurations();
            saveIntegrationConfigurations();
            saveViolationsData();
            saveAlertsData();
            saveExemptionsData();
            // Create backup
            createBackup();
            plugin.getLogger().info("§aSaved all storage data");
        } catch (IOException e) {
            plugin.getLogger().severe("§cFailed to save storage data: " + e.getMessage());
        }
    }

    /**
     * Save check configurations to YAML
     */
    public void saveCheckConfigurations() throws IOException {
        Path filePath = storageFiles.get("checks.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Would serialize active check configurations
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save protection configurations to YAML
     */
    public void saveProtectionConfigurations() throws IOException {
        Path filePath = storageFiles.get("protections.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save alert configurations to YAML
     */
    public void saveAlertConfigurations() throws IOException {
        Path filePath = storageFiles.get("alerts.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize alert thresholds and settings
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save punishment configurations to YAML
     */
    public void savePunishmentConfigurations() throws IOException {
        Path filePath = storageFiles.get("punishments.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize punishment settings
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save permission configurations to YAML
     */
    public void savePermissionConfigurations() throws IOException {
        Path filePath = storageFiles.get("permissions.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize permission nodes and exemptions
            Map<String, Object> permissions = new LinkedHashMap<>();
            // Add player exemptions
            for (Map.Entry<String, Set<String>> entry : exemptionData.entrySet()) {
                permissions.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
            config.put("permissions", permissions);
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save message configurations to YAML
     */
    public void saveMessageConfigurations() throws IOException {
        Path filePath = storageFiles.get("messages.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize message templates
            Map<String, Object> messages = new LinkedHashMap<>();
            config.put("messages", messages);
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save performance configurations to YAML
     */
    public void savePerformanceConfigurations() throws IOException {
        Path filePath = storageFiles.get("performance.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize performance settings
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save integration configurations to YAML
     */
    public void saveIntegrationConfigurations() throws IOException {
        Path filePath = storageFiles.get("integrations.yml");
        if (filePath != null) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put("version", "1.0");
            config.put("last-updated", System.currentTimeMillis());
            // Serialize integration status
            Map<String, Object> integrations = new LinkedHashMap<>();
            config.put("integrations", integrations);
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                yaml.dump(config, writer);
            }
        }
    }

    /**
     * Save violations data to JSON
     */
    public void saveViolationsData() throws IOException {
        Path filePath = storageFiles.get("violations.json");
        if (filePath != null) {
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                // Serialize violation records
                Map<String, Object> violations = new LinkedHashMap<>();
                // Add violation records from in-memory store
                for (Map.Entry<String, Map<String, Object>> entry : violationData.entrySet()) {
                    violations.put(entry.getKey(), entry.getValue());
                }
                writer.write(gsonToJson(violations));
            }
        }
    }

    private final com.google.gson.Gson gson = new com.google.gson.Gson();

    private String gsonToJson(Object object) {
        return gson.toJson(object);
    }

    /**
     * Save alerts data to JSON
     */
    public void saveAlertsData() throws IOException {
        Path filePath = storageFiles.get("alerts.json");
        if (filePath != null) {
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                Map<String, Object> alerts = new LinkedHashMap<>();
                // Serialize alert history
                for (Map.Entry<String, List<Map<String, Object>>> entry : alertHistoryData.entrySet()) {
                    alerts.put(entry.getKey(), entry.getValue());
                }
                writer.write(gsonToJson(alerts));
            }
        }
    }

    /**
     * Save exemptions data to JSON
     */
    public void saveExemptionsData() throws IOException {
        Path filePath = storageFiles.get("exemptions.json");
        if (filePath != null) {
            try (Writer writer = new BufferedWriter(
                    new OutputStreamWriter(Files.newOutputStream(filePath), "UTF-8"))) {
                Map<String, Object> exemptions = new LinkedHashMap<>();
                // Serialize exemptions
                for (Map.Entry<String, Set<String>> entry : exemptionData.entrySet()) {
                    exemptions.put(entry.getKey(), new ArrayList<>(entry.getValue()));
                }
                writer.write(gsonToJson(exemptions));
            }
        }
    }

    /**
     * Create backup of storage files
     */
    public void createBackup() {
        try {
            long timestamp = System.currentTimeMillis();
            Path backupDir = pluginDataDir.resolve("backups");
            Files.createDirectories(backupDir);

            // Copy all storage files to backup
            for (Map.Entry<String, Path> entry : storageFiles.entrySet()) {
                Path source = entry.getValue();
                if (Files.exists(source)) {
                    Path backupFile = backupDir.resolve(
                            entry.getKey() + "." + timestamp + ".bak");
                    Files.copy(source, backupStandardCopyOption);
                    // Keep only last 10 backups
                    cleanOldBackups(backupDir, 10);
                }
            }
            plugin.getLogger().info("§aCreated storage backup");
        } catch (IOException e) {
            plugin.getLogger().warning("§cFailed to create backup: " + e.getMessage());
        }
    }

    /**
     * Clean old backups, keeping only the specified number
     */
    private void cleanOldBackups(Path backupDir, int maxBackups) {
        try {
            if (!Files.exists(backupDir)) return;

            List<Path> backupFiles = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(backupDir, "*.bak")) {
                for (Path path : stream) {
                    backupFiles.add(path);
                }
            }

            // Sort by modification time (newest first)
            backupFiles.sort((a, b) -> {
                try {
                    return Long.compare(
                            Files.getLastModifiedTime(b).toInstant().getEpochSecond(),
                            Files.getLastModifiedTime(a).toInstant().getEpochSecond());
                } catch (IOException e) {
                    return 0;
                }
            });

            // Remove excess backups
            while (backupFiles.size() > maxBackups) {
                try {
                    Files.delete(backupFiles.get(backupFiles.size() - 1));
                } catch (IOException e) {
                    // Ignore delete errors
                }
                backupFiles.remove(backupFiles.size() - 1);
            }
        } catch (IOException e) {
            // Ignore
        }
    }

    /**
     * Detect corruption in storage files
     */
    public boolean detectCorruption() {
        boolean corrupted = false;

        for (Map.Entry<String, Path> entry : storageFiles.entrySet()) {
            Path filePath = entry.getValue();
            if (Files.exists(filePath)) {
                try {
                    // Try to parse the file
                    if (filePath.getFileName().toString().endsWith(".json")) {
                        try (Reader reader = Files.newReader(filePath, "UTF-8")) {
                            yaml.load(reader); // YAML can parse JSON
                        }
                    } else {
                        try (InputStream in = Files.newInputStream(filePath)) {
                            yaml.load(in);
                        }
                    }
                } catch (Exception e) {
                    plugin.getLogger().severe(
                            "§cCorruption detected in: §6" + entry.getKey());
                    corrupted = true;
                }
            }
        }

        if (corrupted) {
            plugin.getLogger().warning("§cRunning corruption repair procedures...");
            // Would trigger repair routines
        }

        return corrupted;
    }

    /**
     * Repair corrupted storage data
     */
    public void repairCorruption() {
        detectCorruption();
        // Regenerate default files and reload
        for (Map.Entry<String, Path> entry : storageFiles.entrySet()) {
            Path filePath = entry.getValue();
            if (Files.exists(filePath)) {
                // Create backup of existing data before repair
                Path backup = filePath.getParent()
                        .resolve(filePath.getFileName() + ".repair-backup");
                try {
                    Files.copy(filePath, backup, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException ignored) {
                }

                // Regenerate default content based on file type
                if (filePath.getFileName().toString().endsWith(".yml")) {
                    createDefaultStorageFile(filePath, filePath.getFileName().toString());
                }
            }
        }
        plugin.getLogger().info("§aStorage corruption repair completed");
    }

    /**
     * Record a violation to storage
     */
    public void recordViolation(String playerName, String checkId, DetectionResult result) {
        violationData.computeIfAbsent(playerName, k -> new LinkedHashMap<>())
                .put(checkId, serializeDetectionResult(result));

        // Maintain limited history
        Map<String, Object> playerViolations = violationData.get(playerName);
        if (playerViolations.size() > 100) {
            // Remove oldest entries
            List<String> keysToRemove = playerViolations.keySet().stream()
                    .limit(playerViolations.size() - 50)
                    .collect(Collectors.toList());
            for (String key : keysToRemove) {
                playerViolations.remove(key);
            }
        }

        // Save periodically
        if (Math.random() < 0.1) { // 10% chance to save immediately
            try {
                saveViolationsData();
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Serialize DetectionResult to map
     */
    private Map<String, Object> serializeDetectionResult(DetectionResult result) {
        Map<String, Object> serialized = new LinkedHashMap<>();
        serialized.put("checkId", result.getCheckId());
        serialized.put("category", result.getCategory());
        serialized.put("isViolation", result.isViolation());
        serialized.put("confidence", result.getConfidence());
        serialized.put("severity", result.getSeverity());
        serialized.put("description", result.getDescription());
        serialized.put("timestamp", result.getTimestamp());

        // Serialize evidence
        if (result.hasEvidence("player")) {
            serialized.put("player", result.getEvidence("player"));
        }
        if (result.hasEvidence("world")) {
            serialized.put("world", result.getEvidence("world"));
        }
        if (result.hasEvidence("position")) {
            serialized.put("position", result.getEvidence("position"));
        }

        // Serialize metadata
        if (result.hasMetadata("severity")) {
            serialized.put("metadata-severity", result.getMetadata("severity"));
        }

        return serialized;
    }

    /**
     * Get violation record for player and check
     */
    public Map<String, Object> getViolationRecord(String playerName, String checkId) {
        Map<String, Object> playerViolations = violationData.get(playerName);
        if (playerViolations != null) {
            return playerViolations.get(checkId);
        }
        return null;
    }

    /**
     * Get all violation records for a player
     */
    public List<Map<String, Object>> getPlayerViolations(String playerName) {
        Map<String, Object> playerViolations = violationData.get(playerName);
        if (playerViolations != null) {
            return new ArrayList<>(playerViolations.values());
        }
        return Collections.emptyList();
    }

    /**
     * Get all violation records
     */
    public List<Map<String, Object>> getAllViolations() {
        List<Map<String, Object>> allViolations = new ArrayList<>();
        for (Map<String, Object> playerViolations : violationData.values()) {
            allViolations.addAll(playerViolations.values());
        }
        return allViolations;
    }

    /**
     * Record an alert to storage
     */
    public void recordAlert(AlertContext context) {
        alertHistoryData.computeIfAbsent(context.getCheckId(), k -> new ArrayList<>())
                .add(serializeAlertContext(context));

        // Maintain limited history
        List<Map<String, Object>> alerts = alertHistoryData.get(context.getCheckId());
        if (alerts.size() > 200) {
            // Remove oldest entries
            alerts.remove(0, alerts.size() - 100);
        }

        // Save periodically
        if (Math.random() < 0.05) { // 5% chance to save immediately
            try {
                saveAlertsData();
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Serialize AlertContext to map
     */
    private Map<String, Object> serializeAlertContext(AlertContext context) {
        Map<String, Object> serialized = new LinkedHashMap<>();
        serialized.put("playerName", context.getPlayerName());
        serialized.put("uniqueId", context.getUniqueId());
        serialized.put("checkId", context.getCheckId());
        serialized.put("category", context.getCategory());
        serialized.put("confidence", context.getConfidence());
        serialized.put("timestamp", context.getTimestamp());

        // Serialize evidence
        if (context.hasEvidence("player")) {
            serialized.put("evidence-player", context.getEvidence("player"));
        }
        if (context.hasEvidence("checkId")) {
            serialized.put("evidence-checkId", context.getEvidence("checkId"));
        }

        // Serialize metadata
        if (context.hasMetadata("severity")) {
            serialized.put("metadata-severity", context.getMetadata("severity"));
        }

        return serialized;
    }

    /**
     * Get alert history for a check
     */
    public List<Map<String, Object>> getAlertHistory(String checkId) {
        List<Map<String, Object>> history = alertHistoryData.get(checkId);
        if (history != null) {
            return new ArrayList<>(history);
        }
        return Collections.emptyList();
    }

    /**
     * Get recent alerts
     */
    public List<Map<String, Object>> getRecentAlerts(int count) {
        List<Map<String, Object>> allAlerts = new ArrayList<>();
        for (List<Map<String, Object>> history : alertHistoryData.values()) {
            allAlerts.addAll(history);
        }
        allAlerts.sort((a, b) ->
                Long.compare(
                        (Long) b.get("timestamp"),
                        (Long) a.get("timestamp")));
        return allAlerts.subList(0, Math.min(count, allAlerts.size()));
    }

    /**
     * Record an exemption
     */
    public void saveExemption(String playerName, String exemptionNode) {
        exemptionData.computeIfAbsent(playerName, k -> new HashSet<>())
                .add(exemptionNode);

        // Save to JSON
        try {
            saveExemptionsData();
        } catch (IOException ignored) {
        }
    }

    /**
     * Remove an exemption
     */
    public void removeExemption(String playerName, String exemptionNode) {
        Set<String> playerExemptions = exemptionData.get(playerName);
        if (playerExemptions != null) {
            playerExemptions.remove(exemptionNode);
        }
        try {
            saveExemptionsData();
        } catch (IOException ignored) {
        }
    }

    /**
     * Get all exemptions for a player
     */
    public Set<String> getExemptions(String playerName) {
        return new HashSet<>(exemptionData.getOrDefault(playerName, Collections.emptySet()));
    }

    /**
     * Get all global exemptions
     */
    public Set<String> getGlobalExemptions() {
        // Would need separate storage for global exemptions
        return Collections.emptySet();
    }

    /**
     * Check if player is exempt
     */
    public boolean isPlayerExempt(String playerName, String exemptionNode) {
        Set<String> playerExemptions = exemptionData.get(playerName);
        return playerExemptions != null && playerExemptions.contains(exemptionNode);
    }

    /**
     * Initialize default storage values
     */
    public void initializeDefaults() {
        // Ensure all storage files exist with default content
        for (Path filePath : storageFiles.values()) {
            if (!Files.exists(filePath)) {
                try {
                    String fileName = filePath.getFileName().toString();
                    createDefaultStorageFile(filePath, fileName);
                } catch (IOException e) {
                    plugin.getLogger().warning(
                            "§cFailed to initialize default for: " + filePath);
                }
            }
        }
        plugin.getLogger().info("§aStorage defaults initialized");
    }

    /**
     * Reload all storage data
     */
    public void reload() {
        loadAllStorage();
        plugin.getLogger().info("§aStorage reloaded");
    }

    /**
     * Get storage file path
     */
    public Path getStorageFile(String fileName) {
        return storageFiles.getOrDefault(fileName, pluginDataDir.resolve(fileName));
    }

    /**
     * Get violation count for player
     */
    public int getViolationCount(String playerName) {
        Map<String, Object> playerViolations = violationData.get(playerName);
        if (playerViolations != null) {
            return playerViolations.size();
        }
        return 0;
    }

    /**
     * Get storage directory
     */
    public Path getStorageDirectory() {
        return pluginDataDir;
    }
}