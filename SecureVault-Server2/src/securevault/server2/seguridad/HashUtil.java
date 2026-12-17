/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 *
 * @author endri
 */
public final class HashUtil {

    private static final String ALGORITMO_SHA256 = "SHA-256";
    private static final String ALGORITMO_PBKDF2 = "PBKDF2WithHmacSHA256";
    private static final int ITERACIONES = 120_000;
    private static final int LONGITUD_HASH_BITS = 256;
    private static final int TAMANO_SALT_BYTES = 32;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private HashUtil() {
    }

    public static String sha256Hex(String entrada) throws GeneralSecurityException {
        if (entrada == null) {
            throw new IllegalArgumentException("La entrada para SHA-256 no puede ser nula.");
        }
        MessageDigest digest = MessageDigest.getInstance(ALGORITMO_SHA256);
        byte[] hashBytes = digest.digest(entrada.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(hashBytes.length * 2);
        for (byte b : hashBytes) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    public static String generarSaltBase64() {
        byte[] salt = new byte[TAMANO_SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    //No entiendo el propósito de este método ¿Qué es eso de PBKDF2WithHmacSHA256?
    public static String hashPBKDF2(char[] secreto, String saltBase64) throws GeneralSecurityException {
        if (secreto == null || secreto.length == 0 || saltBase64 == null || saltBase64.trim().isEmpty()) {
            throw new IllegalArgumentException("El secreto y el salt no pueden estar vacíos.");
        }
        byte[] salt = Base64.getDecoder().decode(saltBase64.trim());
        byte[] derivado = derivar(secreto, salt);
        try {
            return Base64.getEncoder().encodeToString(derivado);
        } finally {
            Arrays.fill(derivado, (byte) 0);
        }
    }

    public static boolean verificarPBKDF2(
            char[] secreto,
            String hashEsperadoBase64,
            String saltBase64) throws GeneralSecurityException {
        if (secreto == null || secreto.length == 0
                || hashEsperadoBase64 == null || saltBase64 == null) {
            return false;
        }
        byte[] salt;
        byte[] hashEsperado;
        try {
            salt = Base64.getDecoder().decode(saltBase64.trim());
            hashEsperado = Base64.getDecoder().decode(hashEsperadoBase64.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        byte[] hashActual = derivar(secreto, salt);
        try {
            return MessageDigest.isEqual(hashEsperado, hashActual);
        } finally {
            Arrays.fill(hashActual, (byte) 0);
        }
    }
    
    //Este método de derivar ¿Que hace y para que sirve?
    private static byte[] derivar(char[] secreto, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(secreto, salt, ITERACIONES, LONGITUD_HASH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(ALGORITMO_PBKDF2);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            // Limpia la copia interna del char[] dentro de PBEKeySpec
            spec.clearPassword();
        }
    }
}
