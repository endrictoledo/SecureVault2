/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKey;
import securevault.server2.red.Constantes;

/**
 *
 * @author endri
 */
public final class TestCrypto {

    private TestCrypto() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("INICIANDO PRUEBAS DEL NUCLEO CRIPTOGRAFICO\n");

        probarCifradoHibrido();
        probarCifradoEnReposo();
        probarFirmaDigitalNoRepudio();
        probarHmacM2M();
        probarPBKDF2();
        probarSha256BitacoraGenesis();

        System.out.println("[EXITO TOTAL] Todas las pruebas del Dia 2 pasaron al 100%");
    }

    private static void probarCifradoHibrido() throws Exception {
        System.out.println("--- Prueba 1: Cifrado Hibrido (RSA-2048 + AES-128/CBC/IV) ---");
        KeyPair parCore = CryptoRSAUtil.generarParLlaves();

        PublicKey pubReconstruida = CryptoRSAUtil.base64ALlavePublica(
                CryptoRSAUtil.llavePublicaABase64(parCore.getPublic()));
        PrivateKey privReconstruida = CryptoRSAUtil.base64ALlavePrivada(
                CryptoRSAUtil.llavePrivadaABase64(parCore.getPrivate()));

        String jsonOriginal = "{\"accion\":\"CREAR_ORDEN\",\"token\":\"hdr.pay.sig\",\"datos\":{\"monto\":\"15000.00\"}}";
        SecretKey claveAesCliente = CryptoAESUtil.generarClaveAES();
        byte[] iv = CryptoAESUtil.generarIV();

        String payloadCifrado = CryptoAESUtil.cifrarAES(jsonOriginal, claveAesCliente, iv);
        byte[] claveAesCifrada = CryptoRSAUtil.cifrarRSA(claveAesCliente.getEncoded(), pubReconstruida);

        byte[] claveAesDescifrada = CryptoRSAUtil.descifrarRSA(claveAesCifrada, privReconstruida);
        SecretKey claveAesCore = CryptoAESUtil.reconstruirClaveAES(claveAesDescifrada);
        String jsonRecuperado = CryptoAESUtil.descifrarAES(payloadCifrado, claveAesCore, iv);

        Arrays.fill(claveAesDescifrada, (byte) 0);

        verificar(!payloadCifrado.contains("15000.00"), "El payload cifrado no debe exponer datos en claro.");
        verificar(jsonOriginal.equals(jsonRecuperado), "El JSON descifrado debe ser idéntico al original.");
        System.out.println("[OK] Ciclo hibrido RSA + AES/IV verificado correctamente.");
    }

    private static void probarCifradoEnReposo() throws Exception {
        System.out.println("--- Prueba 2: Cifrado en Reposo (SV_AES_STORAGE_KEY) ---");
        String monto = "15000.00";
        String cifrado1 = CryptoAESUtil.cifrarEnReposo(monto);
        String cifrado2 = CryptoAESUtil.cifrarEnReposo(monto);

        verificar(cifrado1.contains(":"), "Debe tener formato ivBase64:cifradoBase64.");
        verificar(!cifrado1.equals(cifrado2), "Dos cifrados del mismo dato deben salir distintos (IV aleatorio).");
        verificar(monto.equals(CryptoAESUtil.descifrarEnReposo(cifrado1)), "Debe recuperar el dato exacto.");
        System.out.println("[OK] Cifrado en reposo verificado (ejemplo guardado en BD: " + cifrado1.substring(0, 28) + "...).");
    }

    private static void probarFirmaDigitalNoRepudio() throws Exception {
        System.out.println("--- Prueba 3: Firma Digital SHA256withRSA (No Repudio) ---");
        KeyPair parOperador = CryptoRSAUtil.generarParLlaves();
        byte[] ordenOriginal = "15000.00|Proveedor X|Pago factura 102".getBytes(StandardCharsets.UTF_8);
        byte[] ordenAlterada = "15001.00|Proveedor X|Pago factura 102".getBytes(StandardCharsets.UTF_8);

        String firma = FirmaDigitalUtil.firmar(ordenOriginal, parOperador.getPrivate());

        boolean validaOriginal = FirmaDigitalUtil.verificar(ordenOriginal, firma, parOperador.getPublic());
        verificar(validaOriginal, "La firma con datos intactos debe ser válida.");

        boolean validaDatosAlterados = FirmaDigitalUtil.verificar(ordenAlterada, firma, parOperador.getPublic());
        verificar(!validaDatosAlterados, "Debe fallar al alterar 1 carácter de los datos.");

        char primerChar = firma.charAt(0) == 'A' ? 'B' : 'A';
        String firmaAlterada = primerChar + firma.substring(1);
        boolean validaFirmaAlterada = FirmaDigitalUtil.verificar(ordenOriginal, firmaAlterada, parOperador.getPublic());
        verificar(!validaFirmaAlterada, "Debe fallar al alterar 1 carácter de la firma.");

        System.out.println("[OK] Firma valida aceptada; alteracion de datos y alteracion de firma rechazadas.");
    }

    private static void probarHmacM2M() throws Exception {
        System.out.println("--- Prueba 4: Autenticacion M2M HmacSHA256 (SV_PSK_SECRET) ---");
        String accessKeyId = System.getenv(Constantes.ENV_ACCESS_KEY_ID);
        String pskReal = System.getenv(Constantes.ENV_PSK_SECRET);
        verificar(accessKeyId != null && pskReal != null,
                "Asegúrate de tener SV_ACCESS_KEY_ID y SV_PSK_SECRET cargadas en Windows.");

        long timestamp = System.currentTimeMillis();
        String mensajeOriginal = Base64.getEncoder().encodeToString("{\"trama\":\"simulada\"}".getBytes(StandardCharsets.UTF_8));
        String cadenaCanonica = accessKeyId + "|" + timestamp + "|" + mensajeOriginal;

        String firmaHmac = HmacUtil.calcularHmac(cadenaCanonica, pskReal);

        verificar(HmacUtil.verificarHmac(accessKeyId, timestamp, mensajeOriginal, firmaHmac),
                "El HMAC válido debe ser aceptado.");

        verificar(!HmacUtil.verificarHmac(accessKeyId, timestamp, mensajeOriginal + "X", firmaHmac),
                "El HMAC debe fallar si se altera el mensaje.");

        verificar(!HmacUtil.verificarHmacDirecto(cadenaCanonica, "SecretoIncorrecto123456!", firmaHmac),
                "El HMAC debe fallar con un secreto distinto.");

        System.out.println("[OK] HmacSHA256 M2M valido aceptado; mensaje alterado y secreto erroneo rechazados.");
    }

    private static void probarPBKDF2() throws Exception {
        System.out.println("--- Prueba 5: Hash con Salt PBKDF2WithHmacSHA256 ---");
        char[] passCorrecta = "ClavePrueba#2026".toCharArray();
        char[] passMala = "ClavePrueba#2027".toCharArray();
        try {
            String salt = HashUtil.generarSaltBase64();
            String hash = HashUtil.hashPBKDF2(passCorrecta, salt);

            verificar(HashUtil.verificarPBKDF2(passCorrecta, hash, salt), "Contraseña correcta debe validar.");
            verificar(!HashUtil.verificarPBKDF2(passMala, hash, salt), "Contraseña incorrecta debe fallar.");
            System.out.println("[OK] PBKDF2 con salt aleatorio verificado correctamente.");
        } finally {
            Arrays.fill(passCorrecta, '\0');
            Arrays.fill(passMala, '\0');
        }
    }

    private static void probarSha256BitacoraGenesis() throws Exception {
        System.out.println("--- Prueba 6: SHA-256 Bitacora (compatibilidad con GENESIS de MySQL) ---");
        char[] ceros = new char[64];
        Arrays.fill(ceros, '0');
        String hashAnteriorGenesis = new String(ceros);

        String cadenaGenesis = "1|1765841400000|SYSTEM|GENESIS|"
                + "Inicializacion segura de la bitacora forense SecureVault|"
                + hashAnteriorGenesis;

        String hashCalculado = HashUtil.sha256Hex(cadenaGenesis);
        verificar(hashCalculado.length() == 64, "El hash SHA-256 hexadecimal debe medir 64 caracteres.");
        System.out.println("[OK] Hash GENESIS en Java: " + hashCalculado);
        System.out.println("     (Compáralo con 'hash_actual' de id_evento=1 en MySQL: deben ser IDENTICOS)");
    }

    private static void verificar(boolean condicion, String mensajeError) {
        if (!condicion) {
            throw new AssertionError("[FALLO] " + mensajeError);
        }
    }
}
