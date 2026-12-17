/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Base64;

/**
 *
 * @author endri
 */
public final class FirmaDigitalUtil {

    private static final String ALGORITMO_FIRMA = "SHA256withRSA";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private FirmaDigitalUtil() {
    }

    public static String firmar(byte[] datos, PrivateKey privada) throws GeneralSecurityException {
        if (datos == null || privada == null) {
            throw new IllegalArgumentException("Los datos y la llave privada no pueden ser nulos.");
        }
        Signature firma = Signature.getInstance(ALGORITMO_FIRMA);
        firma.initSign(privada, SECURE_RANDOM);
        firma.update(datos);
        byte[] firmaBytes = firma.sign();
        return Base64.getEncoder().encodeToString(firmaBytes);
    }

    public static boolean verificar(byte[] datos, String firmaBase64, PublicKey publica) throws GeneralSecurityException {
        if (datos == null || publica == null || firmaBase64 == null || firmaBase64.trim().isEmpty()) {
            return false;
        }
        byte[] firmaBytes;
        try {
            firmaBytes = Base64.getDecoder().decode(firmaBase64.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        Signature firma = Signature.getInstance(ALGORITMO_FIRMA);
        firma.initVerify(publica);
        firma.update(datos);
        return firma.verify(firmaBytes);
    }
}
