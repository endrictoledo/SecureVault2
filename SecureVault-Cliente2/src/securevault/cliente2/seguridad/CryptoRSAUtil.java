/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;

/**
 *
 * @author endri
 */
public final class CryptoRSAUtil {

    public static final int TAMANO_LLAVE_RSA = 2048;

    private static final String ALGORITMO_RSA = "RSA";
    private static final String TRANSFORMACION_RSA = "RSA/ECB/PKCS1Padding";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoRSAUtil() {
    }

    public static KeyPair generarParLlaves() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALGORITMO_RSA);
        kpg.initialize(TAMANO_LLAVE_RSA, SECURE_RANDOM);
        return kpg.generateKeyPair();
    }

    public static byte[] cifrarRSA(byte[] datos, PublicKey publica) throws GeneralSecurityException {
        if (datos == null || publica == null) {
            throw new IllegalArgumentException("Los datos y la llave pública no pueden ser nulos.");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMACION_RSA);
        cipher.init(Cipher.ENCRYPT_MODE, publica, SECURE_RANDOM);
        return cipher.doFinal(datos);
    }

    public static byte[] descifrarRSA(byte[] cifrado, PrivateKey privada) throws GeneralSecurityException {
        if (cifrado == null || privada == null) {
            throw new IllegalArgumentException("El texto cifrado y la llave privada no pueden ser nulos.");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMACION_RSA);
        cipher.init(Cipher.DECRYPT_MODE, privada);
        return cipher.doFinal(cifrado);
    }

    public static String llavePublicaABase64(PublicKey publica) {
        if (publica == null) {
            throw new IllegalArgumentException("La llave pública no puede ser nula.");
        }
        return Base64.getEncoder().encodeToString(publica.getEncoded());
    }

    public static PublicKey base64ALlavePublica(String base64) throws GeneralSecurityException {
        if (base64 == null || base64.trim().isEmpty()) {
            throw new IllegalArgumentException("La llave pública en Base64 no puede estar vacía.");
        }
        byte[] bytes = Base64.getDecoder().decode(base64.trim());
        X509EncodedKeySpec spec = new X509EncodedKeySpec(bytes);
        return KeyFactory.getInstance(ALGORITMO_RSA).generatePublic(spec);
    }

    public static String llavePrivadaABase64(PrivateKey privada) {
        if (privada == null) {
            throw new IllegalArgumentException("La llave privada no puede ser nula.");
        }
        return Base64.getEncoder().encodeToString(privada.getEncoded());
    }

    public static PrivateKey base64ALlavePrivada(String base64) throws GeneralSecurityException {
        if (base64 == null || base64.trim().isEmpty()) {
            throw new IllegalArgumentException("La llave privada en Base64 no puede estar vacía.");
        }
        byte[] bytes = Base64.getDecoder().decode(base64.trim());
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytes);
        return KeyFactory.getInstance(ALGORITMO_RSA).generatePrivate(spec);
    }
}
