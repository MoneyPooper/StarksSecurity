package com.starkssecurity.core.detection.conf;

import java.util.*;

/**
 * CheckConfiguration - Configuration model for a single detection check.
 * Supports all check settings including thresholds, enable/disable, and policies.
 */
public class CheckConfiguration {

    // Default configuration values
    public static final double DEFAULT_ALERT_THRESHOLD = 0.65;
    public static final double DEFAULT_SEVERITY_THRESHOLD = 0.5;
    public static final int DEFAULT_PUNISH_THRESHOLD = 5;
    public static final double DEFAULT_VIOLATION_DECAY_RATE = 0.95;
    public static final long DEFAULT_DECAY_INTERVAL_MS = 60000;
    public static final int DEFAULT_MAX_CONFIDENCE_HISTORY = 20;

    // Configuration fields
    private final String checkId;
    private String name;
    private String category;
    private boolean enabled;
    private double alertThreshold;
    private double severityThreshold;
    private int punishThreshold;
    private double violationDecayRate;
    private long decayIntervalMs;
    private int maxConfidenceHistory;
    private Map<String, Object> customSettings;

    public CheckConfiguration(String checkId) {
        this.checkId = checkId;
        this.name = checkId;
        this.category = "general";
        this.enabled = true;
        this.alertThreshold = DEFAULT_ALERT_THRESHOLD;
        this.severityThreshold = DEFAULT_SEVERITY_THRESHOLD;
        this.punishThreshold = DEFAULT_PUNISH_THRESHOLD;
        this.violationDecayRate = DEFAULT_VIOLATION_DECAY_RATE;
        this.decayIntervalMs = DEFAULT_DECAY_INTERVAL_MS;
        this.maxConfidenceHistory = DEFAULT_MAX_CONFIDENCE_HISTORY;
        this.customSettings = new HashMap<>();
    }

    public CheckConfiguration(String checkId, String name, String category) {
        this.checkId = checkId;
        this.name = name;
        this.category = category;
        this.enabled = true;
        this.alertThreshold = DEFAULT_ALERT_THRESHOLD;
        this.severityThreshold = DEFAULT_SEVERITY_THRESHOLD;
        this.punishThreshold = DEFAULT_PUNISH_THRESHOLD;
        this.violationDecayRate = DEFAULT_VIOLATION_DECAY_RATE;
        this.decayIntervalMs = DEFAULT_DECAY_INTERVAL_MS;
        this.maxConfidenceHistory = DEFAULT_MAX_CONFIDENCE_HISTORY;
        this.customSettings = new HashMap<>();
    }

    // Getters
    public String getCheckId() {
        return checkId;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public double getAlertThreshold() {
        return alertThreshold;
    }

    public void setAlertThreshold(double alertThreshold) {
        this.alertThreshold = Math.max(0.0, Math.min(1.0, alertThreshold));
    }

    public double getSeverityThreshold() {
        return severityThreshold;
    }

    public void setSeverityThreshold(double severityThreshold) {
        this.severityThreshold = Math.max(0.0, Math.min(1.0, severityThreshold));
    }

    public int getPunishThreshold() {
        return punishThreshold;
    }

    public void setPunishThreshold(int punishThreshold) {
        this.punishThreshold = Math.max(1, punishThreshold);
    }

    public double getViolationDecayRate() {
        return violationDecayRate;
    }

    public void setViolationDecayRate(double violationDecayRate) {
        this.violationDecayRate = Math.max(0.0, Math.min(1.0, violationDecayRate));
    }

    public long getDecayIntervalMs() {
        return decayIntervalMs;
    }

    public void setDecayIntervalMs(long decayIntervalMs) {
        this.decayIntervalMs = Math.max(0, decayIntervalMs);
    }

    public int getMaxConfidenceHistory() {
        return maxConfidenceHistory;
    }

    public void setMaxConfidenceHistory(int maxConfidenceHistory) {
        this.maxConfidenceHistory = Math.max(1, maxConfidenceHistory);
    }

    /**
     * Get a custom setting value
     */
    @SuppressWarnings("unchecked")
    public <T> T getCustomSetting(String key) {
        return (T) customSettings.get(key);
    }

    /**
     * Set a custom setting value
     */
    public void setCustomSetting(String key, Object value) {
        customSettings.put(key, value);
    }

    /**
     * Get all custom settings
     */
    public Map<String, Object> getCustomSettings() {
        return new HashMap<>(customSettings);
    }

    /**
     * Check if configuration is valid
     */
    public boolean isValid() {
        return checkId != null && !checkId.isEmpty()
                && alertThreshold >= 0.0 && alertThreshold <= 1.0
                && severityThreshold >= 0.0 && severityThreshold <= 1.0
                && punishThreshold >= 1;
    }

    /**
     * Default configuration instance
     */
    public static CheckConfiguration defaultConfiguration() {
        return new CheckConfiguration("DEFAULT");
    }

    /**
     * Create configuration from YAML node
     */
    public static CheckConfiguration fromYaml(String checkId, Map<String, Object> yaml) {
        CheckConfiguration config = new CheckConfiguration(checkId);
        if (yaml != null) {
            Object enabledObj = yaml.get("enabled");
            if (enabledObj instanceof Boolean) {
                config.setEnabled((Boolean) enabledObj);
            }
            Object alertThresholdObj = yaml.get("alert-threshold");
            if (alertThresholdObj instanceof Number) {
                config.setAlertThreshold(((Number) alertThresholdObj).doubleValue());
            }
            Object severityThresholdObj = yaml.get("severity-threshold");
            if (severityThresholdObj instanceof Number) {
                config.setSeverityThreshold(((Number) severityThresholdObj).doubleValue());
            }
            Object punishThresholdObj = yaml.get("punish-threshold");
            if (punishThresholdObj instanceof Number) {
                config.setPunishThreshold(((Number) punishThresholdObj).intValue());
            }
            Object violationDecayRateObj = yaml.get("violation-decay-rate");
            if (violationDecayRateObj instanceof Number) {
                config.setViolationDecayRate(((Number) violationDecayRateObj).doubleValue());
            }
            Object decayIntervalObj = yaml.get("decay-interval-ms");
            if (decayIntervalObj instanceof Number) {
                config.setDecayIntervalMs(((Number) decayIntervalObj).longValue());
            }
            Object maxHistoryObj = yaml.get("max-confidence-history");
            if (maxHistoryObj instanceof Number) {
                config.setMaxConfidenceHistory(((Number) maxHistoryObj).intValue());
            }
            Object categoryObj = yaml.get("category");
            if (categoryObj instanceof String) {
                config.setCategory((String) categoryObj);
            }
            Object nameObj = yaml.get("name");
            if (nameObj instanceof String) {
                config.setName((String) nameObj);
            }
            Object customObj = yaml.get("custom-settings");
            if (customObj instanceof Map) {
                config.setCustomSettings((Map<String, Object>) customObj);
            }
        }
        return config;
    }

    /**
     * Convert to YAML-friendly map
     */
    public Map<String, Object> toYaml() {
        Map<String, Object> yaml = new LinkedHashMap<>();
        yaml.put("name", name);
        yaml.put("category", category);
        yaml.put("enabled", enabled);
        yaml.put("alert-threshold", alertThreshold);
        yaml.put("severity-threshold", severityThreshold);
        yaml.put("punish-threshold", punishThreshold);
        yaml.put("violation-decay-rate", violationDecayRate);
        yaml.put("decay-interval-ms", decayIntervalMs);
        yaml.put("max-confidence-history", maxConfidenceHistory);
        if (!customSettings.isEmpty()) {
            yaml.put("custom-settings", customSettings);
        }
        return yaml;
    }

    /**
     * Set custom settings map
     */
    public void setCustomSettings(Map<String, Object> customSettings) {
        this.customSettings = customSettings != null ? new HashMap<>(customSettings) : new HashMap<>();
    }
}