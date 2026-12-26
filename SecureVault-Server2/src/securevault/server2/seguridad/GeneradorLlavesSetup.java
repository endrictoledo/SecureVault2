/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Scanner;

/**
 *
 * @author endri
 */
public final class GeneradorLlavesSetup {

    private static final String CARPETA_LLAVES = "llaves_locales";

    private GeneradorLlavesSetup() {
    }

    public static void main(String[] args) throws Exception {
        Path directorio = Paths.get(CARPETA_LLAVES);
        Files.createDirectories(directorio);

        System.out.println("=== 1. Generando par RSA-2048 del Servidor Central (Core) ===");
        KeyPair parCore = CryptoRSAUtil.generarParLlaves();
        guardarArchivo(directorio.resolve("core_privada.key"),
                CryptoRSAUtil.llavePrivadaABase64(parCore.getPrivate()));
        guardarArchivo(directorio.resolve("core_publica.key"),
                CryptoRSAUtil.llavePublicaABase64(parCore.getPublic()));
        System.out.println("[OK] Llaves del Core guardadas en: " + directorio.toAbsolutePath());

        String[] usuarios = {"operador1", "autorizador1", "auditor1"};
        StringBuilder scriptSql = new StringBuilder();
        scriptSql.append("\n-- === PEGAR Y EJECUTAR EN MYSQL WORKBENCH ===\n");
        scriptSql.append("USE securevault2_db;\n\n");

        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("\n=== 2. Generando llaves RSA y hashes PBKDF2 para usuarios ===");
            for (String username : usuarios) {
                System.out.println("\n--- Configurando usuario: " + username + " ---");
                System.out.print("Escribe contraseña para " + username + ": ");
                char[] passwordChars = scanner.nextLine().toCharArray();

                System.out.print("Escribe PIN MFA (ej. 6 dígitos) para " + username + ": ");
                char[] pinChars = scanner.nextLine().toCharArray();

                try {
                    // Generar par RSA-2048 único para el usuario (No Repudio)
                    KeyPair parUsuario = CryptoRSAUtil.generarParLlaves();
                    String privB64 = CryptoRSAUtil.llavePrivadaABase64(parUsuario.getPrivate());
                    String pubB64 = CryptoRSAUtil.llavePublicaABase64(parUsuario.getPublic());

                    // Guardar llave privada local (.key) para usarla en el Cliente JavaFX
                    guardarArchivo(directorio.resolve(username + "_privada.key"), privB64);

                    // Calcular hashes PBKDF2WithHmacSHA256 con salt único
                    String passSalt = HashUtil.generarSaltBase64();
                    String passHash = HashUtil.hashPBKDF2(passwordChars, passSalt);

                    String pinSalt = HashUtil.generarSaltBase64();
                    String pinHash = HashUtil.hashPBKDF2(pinChars, pinSalt);

                    scriptSql.append(String.format(
                            "UPDATE usuarios SET password_hash = '%s', password_salt = '%s', "
                            + "pin_mfa_hash = '%s', pin_mfa_salt = '%s', llave_publica_rsa = '%s' "
                            + "WHERE username = '%s';%n%n",
                            passHash, passSalt, pinHash, pinSalt, pubB64, username));

                    System.out.println("[OK] Llave privada guardada: " + username + "_privada.key");
                } finally {
                    // Limpiar contraseñas y PINs de la memoria inmediatamente
                    Arrays.fill(passwordChars, '\0');
                    Arrays.fill(pinChars, '\0');
                }
            }
        }

        System.out.println(scriptSql.toString());
        System.out.println("NOTA: Anota tus contraseñas/PINs de prueba fuera de GitHub.");
        System.out.println("Los archivos .key en '" + CARPETA_LLAVES + "' están protegidos por .gitignore.");
    }

    private static void guardarArchivo(Path ruta, String contenido) throws IOException {
        Files.write(ruta, contenido.getBytes(StandardCharsets.UTF_8));
    }
}
