package com.pqc.hybrid.core.certificate.asn1;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.io.IOException;

/**
 * The three post-quantum extensions of a certificate (ML-DSA public key, signature algorithm and
 * signature) kept together as one ASN.1 object.
 */
public class PQCExtensionsStructure extends ASN1Object {

    private final AlgorithmIdentifier altSignatureAlgorithm;
    private final byte[] altSignatureValue;
    private final SubjectPublicKeyInfo subjectAltPublicKeyInfo;

    public PQCExtensionsStructure(AlgorithmIdentifier altSignatureAlgorithm,
                                  byte[] altSignatureValue,
                                  SubjectPublicKeyInfo subjectAltPublicKeyInfo) {
        this.altSignatureAlgorithm = altSignatureAlgorithm;
        this.altSignatureValue = altSignatureValue.clone();
        this.subjectAltPublicKeyInfo = subjectAltPublicKeyInfo;
    }

    public static PQCExtensionsStructure getInstance(Object obj) {
        if (obj instanceof PQCExtensionsStructure) {
            return (PQCExtensionsStructure) obj;
        }
        if (obj != null) {
            return new PQCExtensionsStructure(ASN1Sequence.getInstance(obj));
        }
        return null;
    }

    private PQCExtensionsStructure(ASN1Sequence sequence) {
        if (sequence.size() != 3) {
            throw new IllegalArgumentException("Sequence size must be exactly 3");
        }

        this.altSignatureAlgorithm = AlgorithmIdentifier.getInstance(sequence.getObjectAt(0));
        this.altSignatureValue = DERBitString.getInstance(sequence.getObjectAt(1)).getOctets();
        this.subjectAltPublicKeyInfo = SubjectPublicKeyInfo.getInstance(sequence.getObjectAt(2));
    }

    public AlgorithmIdentifier getAltSignatureAlgorithm() {
        return altSignatureAlgorithm;
    }

    public byte[] getAltSignatureValue() {
        return altSignatureValue.clone();
    }

    public SubjectPublicKeyInfo getSubjectAltPublicKeyInfo() {
        return subjectAltPublicKeyInfo;
    }

    public String getAltSignatureAlgorithmOID() {
        return altSignatureAlgorithm.getAlgorithm().getId();
    }

    @Override
    public ASN1Primitive toASN1Primitive() {
        ASN1EncodableVector v = new ASN1EncodableVector(3);
        v.add(altSignatureAlgorithm);
        v.add(new DERBitString(altSignatureValue));
        v.add(subjectAltPublicKeyInfo);
        return new DERSequence(v);
    }

    public byte[] getEncoded() throws IOException {
        return toASN1Primitive().getEncoded(ASN1Encoding.DER);
    }

    @Override
    public String toString() {
        return "PQCExtensionsStructure{" +
                "altSignatureAlgorithm=" + altSignatureAlgorithm.getAlgorithm().getId() +
                ", altSignatureValue=" + altSignatureValue.length + " bytes" +
                ", subjectAltPublicKeyInfo=" + subjectAltPublicKeyInfo.getAlgorithm().getAlgorithm().getId() +
                '}';
    }
}