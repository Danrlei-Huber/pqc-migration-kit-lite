package com.pqc.hybrid.core.exception;

/** Thrown when a signature cannot be checked, e.g. because its bytes are broken. */
public class InvalidSignatureException extends PQCHybridException {
    
    private static final long serialVersionUID = 1L;

    public InvalidSignatureException(String message) {
        super(message);
    }

    public InvalidSignatureException(String message, Throwable cause) {
        super(message, cause);
    }
}
