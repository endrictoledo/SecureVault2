/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.server2.red.Constantes;

/**
 *
 * @author endri
 */
public final class HmacUtil {

    private static final String ALGORITMO_HMAC = "HmacSHA256";
    private static final String SEPARADOR = "|";

    private HmacUtil() {
    }

    public static String calcularHmac(String mensaje, String secreto) throws GeneralSecurityException {
        if (mensaje == null || secreto == null || secreto.trim().isEmpty()) {
            throw new IllegalArgumentException("El mensaje y el secreto HMAC no pueden estar vacíos.");
        }
        byte[] firmaBytes = calcularBytes(mensaje, secreto);
        return Base64.getEncoder().encodeToString(firmaBytes);
    }

    //No entiendo que significa el nombre de las variables de entorno ¿Por qué se llaman como se llaman y ¿que tiene que ver en este proceso?
    public static boolean verificarHmac(
            String accessKeyId,
            long timestamp,
            String mensajeOriginal,
            String firmaRecibida) throws GeneralSecurityException {
        if (accessKeyId == null || mensajeOriginal == null || firmaRecibida == null) {
            return false;
        }
        String secretoPsk = System.getenv(Constantes.ENV_PSK_SECRET);
        if (secretoPsk == null || secretoPsk.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Falta la variable de entorno " + Constantes.ENV_PSK_SECRET);
        }
        String cadenaCanonica = accessKeyId + SEPARADOR + timestamp + SEPARADOR + mensajeOriginal;
        return verificarHmacDirecto(cadenaCanonica, secretoPsk, firmaRecibida);
    }

    //Tampoco entiendo del todo el propósito de este método ya que no me acuerdo como funciona HMAC
    public static boolean verificarHmacDirecto(String mensaje, String secreto, String firmaRecibidaBase64) throws GeneralSecurityException {
        if (mensaje == null || secreto == null || secreto.trim().isEmpty()
                || firmaRecibidaBase64 == null || firmaRecibidaBase64.trim().isEmpty()) {
            return false;
        }
        byte[] firmaRecibidaBytes;
        try {
            firmaRecibidaBytes = Base64.getDecoder().decode(firmaRecibidaBase64.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        byte[] firmaEsperadaBytes = calcularBytes(mensaje, secreto);
        return MessageDigest.isEqual(firmaEsperadaBytes, firmaRecibidaBytes);
    }

    private static byte[] calcularBytes(String mensaje, String secreto) throws GeneralSecurityException {
        byte[] claveBytes = secreto.getBytes(StandardCharsets.UTF_8);
        try {
            Mac mac = Mac.getInstance(ALGORITMO_HMAC);
            mac.init(new SecretKeySpec(claveBytes, ALGORITMO_HMAC));
            return mac.doFinal(mensaje.getBytes(StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(claveBytes, (byte) 0);
        }
    }
}
