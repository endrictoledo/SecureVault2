/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.cliente2.red.Constantes;


/**
 *
 * @author endri
 */
public final class CryptoAESUtil {

    public static final int TAMANO_CLAVE_BITS = 128;
    public static final int TAMANO_CLAVE_BYTES = 16;
    public static final int TAMANO_IV_BYTES = 16;

    private static final String ALGORITMO_AES = "AES";
    private static final String TRANSFORMACION_AES = "AES/CBC/PKCS5Padding";
    private static final String SEPARADOR_REPOSO = ":";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoAESUtil() {
    }

    public static SecretKey generarClaveAES() throws GeneralSecurityException {
        KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITMO_AES);
        keyGen.init(TAMANO_CLAVE_BITS, SECURE_RANDOM);
        return keyGen.generateKey();
    }

    //No entiendo muy bien
    public static SecretKey reconstruirClaveAES(byte[] claveBytes) {
        if (claveBytes == null || claveBytes.length != TAMANO_CLAVE_BYTES) {
            throw new IllegalArgumentException("La clave AES-128 debe medir exactamente 16 bytes.");
        }
        return new SecretKeySpec(claveBytes, ALGORITMO_AES);
    }

    //¿qué es el vector de inicialización?
    public static byte[] generarIV() {
        byte[] iv = new byte[TAMANO_IV_BYTES];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }

    //No entiendo esto bien
    public static String cifrarAES(String textoPlano, SecretKey clave, byte[] iv)
            throws GeneralSecurityException {
        validarParametros(clave, iv);
        if (textoPlano == null) {
            throw new IllegalArgumentException("El texto plano no puede ser nulo.");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMACION_AES);
        cipher.init(Cipher.ENCRYPT_MODE, clave, new IvParameterSpec(iv));
        byte[] cifrado = cipher.doFinal(textoPlano.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(cifrado);
    }

    public static String descifrarAES(String cifradoBase64, SecretKey clave, byte[] iv)
            throws GeneralSecurityException {
        validarParametros(clave, iv);
        if (cifradoBase64 == null || cifradoBase64.trim().isEmpty()) {
            throw new IllegalArgumentException("El texto cifrado no puede estar vacío.");
        }
        byte[] cifradoBytes = Base64.getDecoder().decode(cifradoBase64.trim());
        Cipher cipher = Cipher.getInstance(TRANSFORMACION_AES);
        cipher.init(Cipher.DECRYPT_MODE, clave, new IvParameterSpec(iv));
        byte[] planoBytes = cipher.doFinal(cifradoBytes);
        try {
            return new String(planoBytes, StandardCharsets.UTF_8);
        } finally {
            // Limpiamos los bytes sensibles en memoria inmediatamente después de usarlos
            Arrays.fill(planoBytes, (byte) 0);
        }
    }

    //No entiendo bien como se usa la variable de entorno para este caso o ¿por qué?
    public static String cifrarEnReposo(String dato) throws GeneralSecurityException {
        if (dato == null) {
            throw new IllegalArgumentException("El dato a cifrar en reposo no puede ser nulo.");
        }
        byte[] llaveBytes = obtenerBytesLlaveReposo();
        try {
            SecretKey claveReposo = new SecretKeySpec(llaveBytes, ALGORITMO_AES);
            byte[] iv = generarIV();
            String cifradoB64 = cifrarAES(dato, claveReposo, iv);
            String ivB64 = Base64.getEncoder().encodeToString(iv);
            return ivB64 + SEPARADOR_REPOSO + cifradoB64;
        } finally {
            Arrays.fill(llaveBytes, (byte) 0);
        }
    }

    public static String descifrarEnReposo(String datoCifrado) throws GeneralSecurityException {
        if (datoCifrado == null || !datoCifrado.contains(SEPARADOR_REPOSO)) {
            throw new IllegalArgumentException("Formato de dato cifrado en reposo inválido.");
        }
        String[] partes = datoCifrado.split(SEPARADOR_REPOSO, 2);
        byte[] iv = Base64.getDecoder().decode(partes[0]);
        String cifradoB64 = partes[1];

        byte[] llaveBytes = obtenerBytesLlaveReposo();
        try {
            SecretKey claveReposo = new SecretKeySpec(llaveBytes, ALGORITMO_AES);
            return descifrarAES(cifradoB64, claveReposo, iv);
        } finally {
            Arrays.fill(llaveBytes, (byte) 0);
        }
    }

    //¿Esta clase para que es?
    private static byte[] obtenerBytesLlaveReposo() {
        String llaveEnv = System.getenv(Constantes.ENV_AES_STORAGE_KEY);
        if (llaveEnv == null || llaveEnv.isEmpty()) {
            throw new IllegalStateException(
                    "Falta la variable de entorno " + Constantes.ENV_AES_STORAGE_KEY);
        }
        byte[] bytes = llaveEnv.getBytes(StandardCharsets.UTF_8);
        if (bytes.length != TAMANO_CLAVE_BYTES) {
            Arrays.fill(bytes, (byte) 0);
            throw new IllegalStateException(
                    Constantes.ENV_AES_STORAGE_KEY + " debe medir exactamente 16 bytes (16 caracteres ASCII).");
        }
        return bytes;
    }

    private static void validarParametros(SecretKey clave, byte[] iv) {
        if (clave == null) {
            throw new IllegalArgumentException("La clave AES no puede ser nula.");
        }
        if (iv == null || iv.length != TAMANO_IV_BYTES) {
            throw new IllegalArgumentException("El IV de AES-CBC debe medir exactamente 16 bytes.");
        }
    }
}
