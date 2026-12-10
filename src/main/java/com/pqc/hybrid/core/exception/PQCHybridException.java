package com.pqc.hybrid.core.exception;

/**
 * The parent of every exception in this library. It is unchecked, so you only need to catch it
 * where you want to.
 */
public class PQCHybridException extends RuntimeException {
    
    private static final long serialVersionUID = 1L;

    public PQCHybridException(String message) {
        super(message);
    }

    public PQCHybridException(String message, Throwable cause) {
        super(message, cause);
    }

    public PQCHybridException(Throwable cause) {
        super(cause);
    }
}
