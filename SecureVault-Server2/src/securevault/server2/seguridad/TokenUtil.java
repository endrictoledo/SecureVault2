/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.server2.red.Constantes;

/**
 *
 * @author endri
 */
public final class TokenUtil {

    private static final String ALG_JWT = "HS256";
    private static final String TYP_JWT = "JWT";
    private static final String ALGORITMO_HMAC = "HmacSHA256";
    private static final long DURACION_DEFAULT_MS = 15 * 60 * 1000L; // 15 minutos

    private static final Gson GSON = new Gson();
    private static final String HEADER_JSON = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";

    private TokenUtil() {
    }

    private static final class HeaderToken {

        String alg;
        String typ;
    }

    public static String generarToken(int idUsuario, String username, String rol)
            throws GeneralSecurityException {
        return generarToken(idUsuario, username, rol, DURACION_DEFAULT_MS);
    }

    public static String generarToken(int idUsuario, String username, String rol, long duracionMs)
            throws GeneralSecurityException {
        if (idUsuario <= 0 || esVacio(username) || esVacio(rol) || duracionMs <= 0) {
            throw new IllegalArgumentException("Parámetros inválidos para generar el token.");
        }

        // 1. Header en Base64Url sin relleno '='
        String headerB64 = codificarBase64Url(HEADER_JSON.getBytes(StandardCharsets.UTF_8));

        // 2. Payload con idUsuario, username, rol, jti (para tokens_revocados) y exp (ms)
        String jti = UUID.randomUUID().toString();
        long exp = System.currentTimeMillis() + duracionMs;
        DatosToken payload = new DatosToken(idUsuario, username, rol, jti, exp);
        String payloadJson = GSON.toJson(payload);
        String payloadB64 = codificarBase64Url(payloadJson.getBytes(StandardCharsets.UTF_8));

        // 3. Firma HmacSHA256 sobre "Header.Payload" usando SV_TOKEN_SECRET
        String contenidoAFirmar = headerB64 + "." + payloadB64;
        byte[] firmaBytes = calcularHmacBytes(contenidoAFirmar);
        String firmaB64 = codificarBase64Url(firmaBytes);

        return contenidoAFirmar + "." + firmaB64;
    }

    public static boolean validarToken(String token) {
        return extraerDatosSiEsValido(token) != null;
    }

    public static DatosToken extraerDatosSiEsValido(String token) {
        if (esVacio(token)) {
            return null;
        }

        // -1 conserva partes vacías al final (rechaza tokens malformados como "a.b.")
        String[] partes = token.split("\\.", -1);
        if (partes.length != 3 || partes[0].isEmpty() || partes[1].isEmpty() || partes[2].isEmpty()) {
            return null;
        }

        try {
            // 1. Verificar firma HmacSHA256 en TIEMPO CONSTANTE antes de confiar en el contenido
            String contenidoFirmado = partes[0] + "." + partes[1];
            byte[] firmaEsperada = calcularHmacBytes(contenidoFirmado);
            byte[] firmaRecibida = Base64.getUrlDecoder().decode(partes[2]);
            if (!MessageDigest.isEqual(firmaEsperada, firmaRecibida)) {
                return null;
            }

            // 2. Validar Header (evita ataques clásicos de cambio de algoritmo como alg: "none")
            String headerJson = decodificarBase64UrlUtf8(partes[0]);
            HeaderToken header = GSON.fromJson(headerJson, HeaderToken.class);
            if (header == null || !ALG_JWT.equals(header.alg) || !TYP_JWT.equals(header.typ)) {
                return null;
            }

            // 3. Extraer Payload y validar campos obligatorios + expiración
            String payloadJson = decodificarBase64UrlUtf8(partes[1]);
            DatosToken datos = GSON.fromJson(payloadJson, DatosToken.class);
            if (datos == null || datos.getIdUsuario() <= 0
                    || esVacio(datos.getUsername())
                    || esVacio(datos.getRol())
                    || esVacio(datos.getJti())) {
                return null;
            }

            // 4. Comprobar si ya expiró
            if (System.currentTimeMillis() >= datos.getExp()) {
                return null;
            }

            return datos;
        } catch (IllegalArgumentException | JsonSyntaxException | GeneralSecurityException ex) {
            return null;
        }
    }

    private static byte[] calcularHmacBytes(String datos) throws GeneralSecurityException {
        String secreto = System.getenv(Constantes.ENV_TOKEN_SECRET);
        if (esVacio(secreto)) {
            throw new IllegalStateException(
                    "Falta la variable de entorno " + Constantes.ENV_TOKEN_SECRET);
        }
        byte[] claveBytes = secreto.getBytes(StandardCharsets.UTF_8);
        try {
            Mac mac = Mac.getInstance(ALGORITMO_HMAC);
            mac.init(new SecretKeySpec(claveBytes, ALGORITMO_HMAC));
            return mac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(claveBytes, (byte) 0);
        }
    }
    
    private static String codificarBase64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String decodificarBase64UrlUtf8(String base64Url) {
        return new String(Base64.getUrlDecoder().decode(base64Url), StandardCharsets.UTF_8);
    }

    private static boolean esVacio(String texto) {
        return texto == null || texto.trim().isEmpty();
    }
}
