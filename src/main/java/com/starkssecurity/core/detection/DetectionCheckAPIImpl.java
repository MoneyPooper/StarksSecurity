package com.starkssecurity.core.detection;

import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;
import java.util.*;

/**
 * Implementation of DetectionCheckAPI delegating to DetectionCheck with full getter delegation
 * and clone() defensive copy.
 */
public class DetectionCheckAPIImpl implements DetectionCheckAPI {

    private final DetectionCheck check;

    /**
     * Constructs a DetectionCheckAPIImpl for the given DetectionCheck.
     *
     * @param check the DetectionCheck to delegate to
     */
    public DetectionCheckAPIImpl(DetectionCheck check) {
        this.check = check;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getCheckId() {
        return check.getCheckId();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getCategory() {
        return check.getCategory();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean isEnabled() {
        return check.isEnabled();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void setEnabled(boolean enabled) {
        check.setEnabled(enabled);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DetectionResult evaluate(Object event) {
        return check.evaluate(event);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean appliesTo(Object player) {
        return check.appliesTo(player);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public CheckConfiguration getConfiguration() {
        return check.getConfiguration();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void addConfidence(double confidence) {
        check.addConfidence(confidence);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public double getAverageConfidence() {
        return check.getAverageConfidence();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long getViolationCount() {
        return check.getViolationCount();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long getLastViolationTime() {
        return check.getLastViolationTime();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Deque<Double> getConfidenceHistory() {
        return check.getConfidenceHistory();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long getLastExecutionTime() {
        return check.getLastExecutionTime();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public long getExecutionCount() {
        return check.getExecutionCount();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public DetectionCheckAPI clone() {
        // Defensive copy: create a new DetectionCheckAPIImpl with a cloned check
        DetectionCheck clonedCheck = check.clone();
        return new DetectionCheckAPIImpl(clonedCheck);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String toString() {
        return "DetectionCheckAPI{" +
                "checkId='" + check.getCheckId() + '\'' +
                ", category='" + check.getCategory() + '\'' +
                ", enabled=" + check.isEnabled() +
                '}';
    }
}