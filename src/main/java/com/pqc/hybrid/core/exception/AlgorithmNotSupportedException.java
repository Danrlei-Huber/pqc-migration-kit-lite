package com.pqc.hybrid.core.exception;

/** Thrown when an algorithm or key type is not supported. */
public class AlgorithmNotSupportedException extends PQCHybridException {
    
    private static final long serialVersionUID = 1L;
    
    private final String algorithmName;

    public AlgorithmNotSupportedException(String algorithmName) {
        super("Algorithm not supported: " + algorithmName);
        this.algorithmName = algorithmName;
    }

    public AlgorithmNotSupportedException(String algorithmName, String message) {
        super("Algorithm not supported: " + algorithmName + " - " + message);
        this.algorithmName = algorithmName;
    }

    /** The name of the algorithm that is not supported. */
    public String getAlgorithmName() {
        return algorithmName;
    }
}
