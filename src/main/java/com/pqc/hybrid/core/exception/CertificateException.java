package com.pqc.hybrid.core.exception;

/** Thrown when creating, checking or reading a certificate or CSR fails. */
public class CertificateException extends PQCHybridException {
    
    private static final long serialVersionUID = 1L;

    public CertificateException(String message) {
        super(message);
    }

    public CertificateException(String message, Throwable cause) {
        super(message, cause);
    }
}
